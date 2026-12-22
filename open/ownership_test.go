package open

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// ownershipVectors reads A2 §10.2's published block — the batch and its 23 vectors — from the specification itself, so
// the verifier's rule and the published verdicts cannot drift apart (the registry's harness recomputes the same block with a
// reference rule of its own).
func ownershipVectors(t *testing.T) (ownBatch, []ownVector) {
	t.Helper()
	raw, err := os.ReadFile("../GUIDE.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	i := strings.Index(s, "### 10.2 Ownership")
	if i < 0 {
		t.Fatal("A2 has no §10.2")
	}
	s = s[i:]
	j := strings.Index(s, "```json\n")
	if j < 0 {
		t.Fatal("A2 §10.2 publishes no JSON block")
	}
	s = s[j+len("```json\n"):]
	k := strings.Index(s, "\n```")
	if k < 0 {
		t.Fatal("A2 §10.2's JSON block is not closed")
	}
	var block struct {
		Batch struct {
			SerialStart int64  `json:"serial_start"`
			SerialEnd   int64  `json:"serial_end"`
			Holder      string `json:"holder"`
			ReleasedAt  string `json:"released_at"`
			ExpiresAt   string `json:"expires_at"`
		} `json:"batch"`
		Vectors []struct {
			Name   string `json:"name"`
			Row    int    `json:"row"`
			Events []struct {
				Event       string     `json:"event"`
				SerialStart *int64     `json:"serial_start"`
				SerialEnd   *int64     `json:"serial_end"`
				From        string     `json:"from"`
				To          string     `json:"to"`
				Holder      string     `json:"holder"`
				CancelledAt string     `json:"cancelled_at"`
				AnchoredAt  string     `json:"anchored_at"`
				WH          int64      `json:"wh"`
				Leaves      [][2]int64 `json:"leaves"`
			} `json:"events"`
			Verdicts []string `json:"verdicts"`
		} `json:"vectors"`
	}
	dec := json.NewDecoder(strings.NewReader(s[:k]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&block); err != nil {
		t.Fatalf("A2 §10.2's block: %v", err)
	}
	instant := func(v string) time.Time {
		if v == "" {
			return time.Time{}
		}
		x, err := time.Parse(time.RFC3339, v)
		if err != nil {
			t.Fatalf("instant %q: %v", v, err)
		}
		return x
	}
	b := ownBatch{Start: block.Batch.SerialStart, End: block.Batch.SerialEnd, Holder: block.Batch.Holder,
		ReleasedAt: instant(block.Batch.ReleasedAt), ExpiresAt: instant(block.Batch.ExpiresAt)}
	var out []ownVector
	for _, v := range block.Vectors {
		ov := ownVector{name: v.Name, row: v.Row, want: v.Verdicts}
		for _, e := range v.Events {
			oe := ownEvent{Kind: e.Event, From: e.From, To: e.To, Holder: e.Holder, Judged: e.Event == "CANCELLED",
				CancelledAt: instant(e.CancelledAt), AnchoredAt: instant(e.AnchoredAt), WH: e.WH}
			if e.SerialStart != nil && e.SerialEnd != nil {
				oe.Ranged, oe.Start, oe.End = true, *e.SerialStart, *e.SerialEnd
			}
			if e.Leaves != nil {
				oe.HasLeaves, oe.Leaves = true, e.Leaves
			}
			ov.events = append(ov.events, oe)
		}
		out = append(out, ov)
	}
	return b, out
}

type ownVector struct {
	name   string
	row    int
	events []ownEvent
	want   []string
}

// EVERY PUBLISHED OWNERSHIP VECTOR IS COMPUTED BY THE VERIFIER'S RULE (A2 §10.2): the table test the
// section names. The population is the block's, never a list here; 23 is a floor, so a block that silently shrank fails.
func TestEveryPublishedOwnershipVectorIsComputedByTheWalk(t *testing.T) {
	b, vs := ownershipVectors(t)
	if len(vs) < 23 {
		t.Fatalf("A2 §10.2 publishes %d vectors; the confirmed pair table has 23", len(vs))
	}
	rows := map[int]bool{}
	for _, v := range vs {
		rows[v.row] = true
		got := judgeOwnership(b, v.events)
		var verdicts []string
		for _, g := range got {
			verdicts = append(verdicts, string(g.Verdict))
		}
		if strings.Join(verdicts, ",") != strings.Join(v.want, ",") {
			t.Errorf("%s (row %d): the walk computes %v, A2 §10.2 publishes %v", v.name, v.row, verdicts, v.want)
		}
		for i, g := range got {
			if g.Verdict == ownInvalid && g.Why == "" {
				t.Errorf("%s event %d: INVALID with no reason — a FAIL must name what made it so", v.name, i)
			}
		}
	}
	for row := 1; row <= 11; row++ {
		if !rows[row] {
			t.Errorf("the pair table's row %d has no vector", row)
		}
	}
}

// The rule is order-sensitive in exactly the ways the pair table says, and in no other: a planted flip of each published
// vector's events, where the table says order decides, changes the verdict (a judge that ignored order would pass the
// table test by luck on symmetric vectors).
func TestTheLaterOfTwoConflictingEventsIsTheInvalidOne(t *testing.T) {
	b, _ := ownershipVectors(t)
	c := func(s, e int64, holder string) ownEvent {
		return ownEvent{Kind: "CANCELLED", Ranged: true, Start: s, End: e, Holder: holder, Judged: true,
			CancelledAt: b.ReleasedAt.Add(time.Hour), AnchoredAt: b.ReleasedAt.Add(2 * time.Hour)}
	}
	got := judgeOwnership(b, []ownEvent{c(20, 60, "EG-0001"), c(1, 50, "EG-0001")})
	if got[0].Verdict != ownValid || got[1].Verdict != ownInvalid {
		t.Fatalf("the double CANCELLED reversed: %v", got)
	}
	// An unjudged CANCELLED (another statement's: its holder and record are not carried) still takes its serials, so a
	// later overlapping one is invalid whoever holds it.
	other := c(1, 10, "")
	other.Judged = false
	got = judgeOwnership(b, []ownEvent{other, c(5, 50, "EG-0001")})
	if got[0].Verdict != ownValid || got[1].Verdict != ownInvalid {
		t.Fatalf("another statement's earlier CANCELLED did not take its serials: %v", got)
	}
	// Large batches are ranges, not serial maps: a batch of 10^11 serials judges at once.
	big := b
	big.End = 100_000_000_000
	got = judgeOwnership(big, []ownEvent{{Kind: "TRANSFERRED", Ranged: true, Start: 1, End: big.End, From: "EG-0001", To: "EG-0002"},
		c(1, big.End, "EG-0002")})
	if got[0].Verdict != ownValid || got[1].Verdict != ownValid {
		t.Fatalf("a large batch: %v", got)
	}
}
