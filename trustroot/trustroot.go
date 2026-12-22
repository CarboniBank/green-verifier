// Package trustroot is the deployment trust root (A2 §10.1): the one input the open verifier takes on trust — which
// network, which issuer DID, which platform topics, which Topic R genesis epoch and EgyptERA account, whether the
// ERA-custodied shard is the demonstration stand-in, and which mirrors to read. The registry derives it from its
// configuration at every read; the verifier pins it, prints its hash first on every run, and refuses before any check
// a root it cannot rest a verdict on.
package trustroot

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/CarboniBank/green-verifier/canonical"
)

// SV is the trust root's own format version.
const SV = 1

// The letters of the platform topics a root names (A2 §1). Topic R is EgyptERA's, reached from its genesis epoch.
var Letters = []string{"A", "B", "C", "D", "DID"}

// The two custody states of the ERA-custodied shard (A6 §1.3).
const (
	CustodyPlaceholder = "PLACEHOLDER"
	CustodyERA         = "ERA"
)

// Root is the trust root document.
type Root struct {
	SV            int               `json:"sv"`
	SchemeID      string            `json:"scheme_id"`
	Network       string            `json:"network"`
	IssuerDID     string            `json:"issuer_did"`
	Topics        map[string]string `json:"topics"`
	TopicRGenesis string            `json:"topic_r_genesis"`
	ERAAccount    string            `json:"era_account"`
	ERACustody    string            `json:"era_custody"`
	Mirrors       []string          `json:"mirrors"`
}

// The refusals a root earns before any check (A2 §10.1). Each is a code the verifier prints and exits on.
var (
	ErrMock      = errors.New("TRUST_ROOT_MOCK")
	ErrMismatch  = errors.New("TRUST_ROOT_MISMATCH")
	ErrMalformed = errors.New("TRUST_ROOT_MALFORMED")
)

var entityID = regexp.MustCompile(`^0\.0\.[0-9]{1,12}$`)

// Custody is the ERA-custodied shard's state on a network: on mainnet the shard is EgyptERA's; on every other network
// both ERA shards are placeholders in Carboni's own Vaults (A6 §1.3's carve-out).
func Custody(network string) string {
	if network == "mainnet" {
		return CustodyERA
	}
	return CustodyPlaceholder
}

// Check is the shape and the refusals: every member present and well formed, the issuer DID ending in `_` + the DID
// topic (A2 §3.5's identifier shape, the key segment an opaque string), and — named first — a mock network, whose
// messages no mirror holds.
func (r Root) Check() error {
	if r.Network == "mock" && !DemoBuild {
		return fmt.Errorf("%w: the root names the mock network, whose messages no mirror holds", ErrMock)
	}
	if r.Network == "mock" && !mockMirrorsLoopback(r.Mirrors) {
		return fmt.Errorf("%w: a demonstration build reads a mock root only on the mock worker's loopback mirror", ErrMock)
	}
	if r.SV != SV {
		return fmt.Errorf("%w: sv %d is not %d", ErrMalformed, r.SV, SV)
	}
	switch {
	case r.SchemeID == "" || r.Network == "" || r.IssuerDID == "":
		return fmt.Errorf("%w: scheme_id, network and issuer_did are required", ErrMalformed)
	case r.ERACustody != CustodyPlaceholder && r.ERACustody != CustodyERA:
		return fmt.Errorf("%w: era_custody %q is not PLACEHOLDER or ERA", ErrMalformed, r.ERACustody)
	case !entityID.MatchString(r.TopicRGenesis) || !entityID.MatchString(r.ERAAccount):
		return fmt.Errorf("%w: topic_r_genesis and era_account must be Hedera entity ids", ErrMalformed)
	case len(r.Mirrors) == 0:
		return fmt.Errorf("%w: the root names no mirror", ErrMalformed)
	case len(r.Topics) != len(Letters):
		return fmt.Errorf("%w: topics must name exactly %v", ErrMalformed, Letters)
	}
	for _, l := range Letters {
		if !entityID.MatchString(r.Topics[l]) {
			return fmt.Errorf("%w: topics.%s %q is not a Hedera entity id", ErrMalformed, l, r.Topics[l])
		}
	}
	seen := map[string]bool{}
	for _, m := range r.Mirrors {
		if err := CheckMirror(m, r.Network == "local" || r.Network == "mock"); err != nil {
			return fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		// The root names every independent mirror serving the topics' messages, each once (A2 §10.1): one named twice
		// would stand as its own end witness.
		id := MirrorIdentity(m)
		if seen[id] {
			return fmt.Errorf("%w: the root names the mirror %s twice; a mirror is not its own witness", ErrMalformed, id)
		}
		seen[id] = true
	}
	if !strings.HasSuffix(r.IssuerDID, "_"+r.Topics["DID"]) {
		return fmt.Errorf("%w: issuer_did %s does not end in _%s, the root's DID topic", ErrMismatch, r.IssuerDID, r.Topics["DID"])
	}
	return nil
}

// Canonical is the root's JCS bytes (A2 §2), what its hash is taken over.
func (r Root) Canonical() ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	v, err := canonical.Parse(b)
	if err != nil {
		return nil, err
	}
	return canonical.Marshal(v)
}

// Hash is `trust_root_hash`: `sha256:` + the lower-case hex SHA-256 of the root's JCS bytes.
func (r Root) Hash() (string, error) {
	b, err := r.Canonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Parse reads a root file and checks it. A member the format does not name is refused, so a root cannot carry a
// claim the verifier would silently ignore.
func Parse(b []byte) (Root, error) {
	var r Root
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Root{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if dec.More() {
		return Root{}, fmt.Errorf("%w: trailing content after the root", ErrMalformed)
	}
	return r, r.Check()
}

// TopicLetter names the root letter a topic id is, "" when the root does not name it.
func (r Root) TopicLetter(topicID string) string {
	for _, l := range Letters {
		if r.Topics[l] == topicID {
			return l
		}
	}
	return ""
}

// CheckMirror is the rule a trust root's mirror is held to (A2 §10.1): a public endpoint anyone may read and that
// carries nothing secret, because the root is published and pinned in every verifier. https only; no userinfo, no
// query, no fragment and no path beyond "/"; a DNS name, never an IP literal, and never a name that only resolves
// inside a private network (`localhost`, a single label, `.local`, `.internal`, `.lan`, `.home.arpa`). The one
// exception is a local node (`network: local`), whose mirror is by definition the loopback one: there an
// `http://localhost` or `http://127.0.0.1` / `[::1]` address with a port is accepted, and nothing else private is.
func CheckMirror(raw string, localNode bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" {
		return fmt.Errorf("mirror %q is not an absolute URL", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("mirror %q carries userinfo, a query, a fragment or a path: a published root names a bare base URL", redact(u))
	}
	host := u.Hostname()
	loopback := host == "localhost" || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())
	if localNode && loopback && (u.Scheme == "http" || u.Scheme == "https") {
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("mirror %q is not https", redact(u))
	}
	if net.ParseIP(host) != nil {
		return fmt.Errorf("mirror %q names an IP address; a published root names a public DNS name", redact(u))
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if !strings.Contains(h, ".") || h == "localhost" {
		return fmt.Errorf("mirror %q is not a public DNS name", redact(u))
	}
	for _, private := range []string{".localhost", ".local", ".internal", ".lan", ".home.arpa", ".corp", ".intranet"} {
		if strings.HasSuffix(h, private) {
			return fmt.Errorf("mirror %q names a private-network host", redact(u))
		}
	}
	return nil
}

// redact prints a URL without its userinfo or query, so a refusal never repeats a credential it refused.
func redact(u *url.URL) string {
	c := *u
	c.User, c.RawQuery, c.Fragment = nil, "", ""
	return c.String()
}

// MirrorIdentity is the mirror a base URL names, whatever its spelling: scheme, lower-case host, the port only where it
// is not the scheme's default, no trailing slash.
func MirrorIdentity(base string) string {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil {
		return strings.ToLower(strings.TrimRight(base, "/"))
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	}
	return strings.ToLower(u.Scheme) + "://" + host
}
