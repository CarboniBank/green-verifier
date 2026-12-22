// Package mirror reads a Hedera mirror node's REST API — the only network input of the open verifier (A2 §10.1): one
// message by topic and sequence, a topic's messages in consensus order from an instant, and a topic's keys. Given more
// than one mirror it reads each and requires byte-identical answers; a disagreement is MIRROR_DISAGREES, never a
// choice between them.
package mirror

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Message is one topic message as a mirror serves it.
type Message struct {
	TopicID     string
	Seq         int64
	Consensus   string // the mirror's `seconds.nanoseconds`
	ConsensusAt time.Time
	Bytes       []byte
	// PayerAccountID, RunningHash and RunningHashVersion are the mirror's required `payer_account_id`, `running_hash`
	// and `running_hash_version`: what a stretch's running hash is recomputed from (A2 §10.1).
	PayerAccountID     string
	RunningHash        []byte
	RunningHashVersion int64
}

// TopicInfo is a topic's keys as the mirror reports them: each key's hex and its `_type` (`ED25519`, the raw 32-byte
// key; `ProtobufEncoded`, a HAPI `Key` such as a KeyList; `ECDSA_SECP256K1`), "" where the topic has none.
type TopicInfo struct {
	SubmitKey, AdminKey, Memo   string
	SubmitKeyType, AdminKeyType string
}

// AccountInfo is an account's key as the mirror reports it at an instant (`GET /api/v1/accounts/{id}?timestamp=lte:`):
// the key's hex and its `_type`, as on TopicInfo.
type AccountInfo struct {
	Key, KeyType string
}

// ErrDisagree is two mirrors answering the same read differently.
var ErrDisagree = errors.New("MIRROR_DISAGREES")

// Source is what the walks read.
type Source interface {
	Message(ctx context.Context, topicID string, seq int64) (Message, bool, error)
	// Page lists up to limit messages with sequence > afterSeq and consensus at or after from ("" for any), ascending.
	Page(ctx context.Context, topicID string, afterSeq int64, from string, limit int) ([]Message, error)
	Topic(ctx context.Context, topicID string) (TopicInfo, bool, error)
	// Account reads an account's state as of a consensus instant (`seconds.nanoseconds`; "" for now). found=false where
	// the mirror knows no such account then.
	Account(ctx context.Context, accountID, at string) (AccountInfo, bool, error)
}

// Client is one mirror's REST API.
type Client struct {
	Base string
	HTTP *http.Client
}

// BaseURL is the mirror's base URL, as a run names the mirror it read.
func (c Client) BaseURL() string { return strings.TrimRight(c.Base, "/") }

func (c Client) get(ctx context.Context, path string, out any) (int, error) {
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.Base, "/")+path, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, nil
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("mirror %s answered %d for %s", c.Base, resp.StatusCode, path)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	return resp.StatusCode, json.Unmarshal(b, out)
}

type wire struct {
	TopicID            string `json:"topic_id"`
	SequenceNumber     int64  `json:"sequence_number"`
	ConsensusTimestamp string `json:"consensus_timestamp"`
	Message            string `json:"message"`
	PayerAccountID     string `json:"payer_account_id"`
	RunningHash        string `json:"running_hash"`
	RunningHashVersion int64  `json:"running_hash_version"`
}

func (w wire) message(topicID string) (Message, error) {
	raw, err := base64.StdEncoding.DecodeString(w.Message)
	if err != nil {
		return Message{}, fmt.Errorf("message %d on %s is not base64: %w", w.SequenceNumber, topicID, err)
	}
	at, err := ParseConsensus(w.ConsensusTimestamp)
	if err != nil {
		return Message{}, err
	}
	rh, err := base64.StdEncoding.DecodeString(w.RunningHash)
	if err != nil {
		return Message{}, fmt.Errorf("message %d on %s: running_hash is not base64: %w", w.SequenceNumber, topicID, err)
	}
	return Message{TopicID: topicID, Seq: w.SequenceNumber, Consensus: w.ConsensusTimestamp, ConsensusAt: at, Bytes: raw,
		PayerAccountID: w.PayerAccountID, RunningHash: rh, RunningHashVersion: w.RunningHashVersion}, nil
}

// Message reads GET /api/v1/topics/{id}/messages/{seq}; a 404 is (found=false).
func (c Client) Message(ctx context.Context, topicID string, seq int64) (Message, bool, error) {
	var w wire
	status, err := c.get(ctx, "/api/v1/topics/"+url.PathEscape(topicID)+"/messages/"+strconv.FormatInt(seq, 10), &w)
	if err != nil || status == http.StatusNotFound {
		return Message{}, false, err
	}
	if w.SequenceNumber != seq {
		return Message{}, false, fmt.Errorf("asked %s for message %d on %s, it answered %d", c.Base, seq, topicID, w.SequenceNumber)
	}
	m, err := w.message(topicID)
	return m, err == nil, err
}

// Page reads GET /api/v1/topics/{id}/messages?sequencenumber=gte:{after+1}[&timestamp=gte:{from}]&order=asc&limit=n.
// The bound is written as gte:{after+1}, never gt:{after}: the public mirror refuses a sequence bound below 1, so
// gt:0, the first page of every walk from a topic's start, is answered 400 "Invalid parameter: sequencenumber".
func (c Client) Page(ctx context.Context, topicID string, afterSeq int64, from string, limit int) ([]Message, error) {
	q := url.Values{}
	q.Set("sequencenumber", "gte:"+strconv.FormatInt(afterSeq+1, 10))
	if from != "" {
		q.Set("timestamp", "gte:"+from)
	}
	q.Set("order", "asc")
	q.Set("limit", strconv.Itoa(limit))
	var out struct {
		Messages []wire `json:"messages"`
	}
	status, err := c.get(ctx, "/api/v1/topics/"+url.PathEscape(topicID)+"/messages?"+q.Encode(), &out)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, fmt.Errorf("mirror %s knows no topic %s", c.Base, topicID)
	}
	msgs := make([]Message, 0, len(out.Messages))
	for _, w := range out.Messages {
		m, err := w.message(topicID)
		if err != nil {
			return nil, err
		}
		msgs = append(msgs, m)
	}
	return msgs, nil
}

// Topic reads GET /api/v1/topics/{id}.
func (c Client) Topic(ctx context.Context, topicID string) (TopicInfo, bool, error) {
	var out struct {
		Memo      string   `json:"memo"`
		SubmitKey *wireKey `json:"submit_key"`
		AdminKey  *wireKey `json:"admin_key"`
	}
	status, err := c.get(ctx, "/api/v1/topics/"+url.PathEscape(topicID), &out)
	if err != nil || status == http.StatusNotFound {
		return TopicInfo{}, false, err
	}
	t := TopicInfo{Memo: out.Memo}
	if out.SubmitKey != nil {
		t.SubmitKey, t.SubmitKeyType = out.SubmitKey.Key, out.SubmitKey.Type
	}
	if out.AdminKey != nil {
		t.AdminKey, t.AdminKeyType = out.AdminKey.Key, out.AdminKey.Type
	}
	return t, true, nil
}

// wireKey is the mirror's Key object.
type wireKey struct {
	Type string `json:"_type"`
	Key  string `json:"key"`
}

// Account reads GET /api/v1/accounts/{id}?timestamp=lte:{at}&transactions=false: the account's state as of the instant,
// which the mirror serves from its history (A2 §10.1). A 404 is (found=false).
func (c Client) Account(ctx context.Context, accountID, at string) (AccountInfo, bool, error) {
	q := url.Values{}
	q.Set("transactions", "false")
	if at != "" {
		q.Set("timestamp", "lte:"+at)
	}
	var out struct {
		Account string   `json:"account"`
		Key     *wireKey `json:"key"`
	}
	status, err := c.get(ctx, "/api/v1/accounts/"+url.PathEscape(accountID)+"?"+q.Encode(), &out)
	if err != nil || status == http.StatusNotFound {
		return AccountInfo{}, false, err
	}
	if out.Account != accountID {
		return AccountInfo{}, false, fmt.Errorf("asked %s for account %s, it answered %q", c.Base, accountID, out.Account)
	}
	a := AccountInfo{}
	if out.Key != nil {
		a.Key, a.KeyType = out.Key.Key, out.Key.Type
	}
	return a, true, nil
}

// ParseConsensus reads the mirror's `seconds.nanoseconds` form.
func ParseConsensus(s string) (time.Time, error) {
	sec, frac, ok := strings.Cut(s, ".")
	if !ok || len(frac) != 9 {
		return time.Time{}, fmt.Errorf("consensus timestamp %q is not seconds.nanoseconds", s)
	}
	si, err := strconv.ParseInt(sec, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("consensus timestamp %q: %w", s, err)
	}
	ni, err := strconv.ParseInt(frac, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("consensus timestamp %q: %w", s, err)
	}
	return time.Unix(si, ni).UTC(), nil
}

// Agreeing reads every source and requires the same answer from each (A2 §10.1).
type Agreeing []Source

func same(a, b Message) bool {
	return a.Seq == b.Seq && a.Consensus == b.Consensus && bytes.Equal(a.Bytes, b.Bytes) &&
		a.PayerAccountID == b.PayerAccountID && bytes.Equal(a.RunningHash, b.RunningHash) && a.RunningHashVersion == b.RunningHashVersion
}

// Message reads the message from every mirror.
func (s Agreeing) Message(ctx context.Context, topicID string, seq int64) (Message, bool, error) {
	var first Message
	var found bool
	for i, src := range s {
		m, ok, err := src.Message(ctx, topicID, seq)
		if err != nil {
			return Message{}, false, err
		}
		if i == 0 {
			first, found = m, ok
			continue
		}
		if ok != found || (ok && !same(m, first)) {
			return Message{}, false, fmt.Errorf("%w: mirror %d answered message %d on %s differently from mirror 1", ErrDisagree, i+1, seq, topicID)
		}
	}
	return first, found, nil
}

// Page lists the page from every mirror.
func (s Agreeing) Page(ctx context.Context, topicID string, afterSeq int64, from string, limit int) ([]Message, error) {
	var first []Message
	for i, src := range s {
		p, err := src.Page(ctx, topicID, afterSeq, from, limit)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			first = p
			continue
		}
		if len(p) != len(first) {
			return nil, fmt.Errorf("%w: mirror %d listed %d messages on %s, mirror 1 listed %d", ErrDisagree, i+1, len(p), topicID, len(first))
		}
		for j := range p {
			if !same(p[j], first[j]) {
				return nil, fmt.Errorf("%w: mirror %d's message %d on %s differs from mirror 1's", ErrDisagree, i+1, p[j].Seq, topicID)
			}
		}
	}
	return first, nil
}

// Topic reads the topic's keys from every mirror.
func (s Agreeing) Topic(ctx context.Context, topicID string) (TopicInfo, bool, error) {
	var first TopicInfo
	var found bool
	for i, src := range s {
		t, ok, err := src.Topic(ctx, topicID)
		if err != nil {
			return TopicInfo{}, false, err
		}
		if i == 0 {
			first, found = t, ok
			continue
		}
		if ok != found || t != first {
			return TopicInfo{}, false, fmt.Errorf("%w: mirror %d reports topic %s's keys differently", ErrDisagree, i+1, topicID)
		}
	}
	return first, found, nil
}

// Account reads the account from every mirror.
func (s Agreeing) Account(ctx context.Context, accountID, at string) (AccountInfo, bool, error) {
	var first AccountInfo
	var found bool
	for i, src := range s {
		a, ok, err := src.Account(ctx, accountID, at)
		if err != nil {
			return AccountInfo{}, false, err
		}
		if i == 0 {
			first, found = a, ok
			continue
		}
		if ok != found || a != first {
			return AccountInfo{}, false, fmt.Errorf("%w: mirror %d reports account %s's key differently", ErrDisagree, i+1, accountID)
		}
	}
	return first, found, nil
}
