package open

import (
	"fmt"
	"time"

	"github.com/CarboniBank/green-verifier/whsum"
)

// The ownership rule (A2 §10.2, form (C)): who held a cited range when it was retired, judged over the batch's Topic B
// events from its ISSUED up to and including the range's CANCELLED (stretch P8). Of two conflicting events the later on
// Topic B is the invalid one, so no later event can invalidate a CANCELLED and the stretch is finished. The rule is
// implemented once here, over serial ranges — never a map per serial, since one serial is one Wh and a batch runs to
// 10^12 — and table-tested against every vector A2 §10.2 publishes, which the registry's harness recomputes with a reference rule of its own.

type ownVerdict string

// The verdict on one event: VALID; VALID_ON_RECORD, a cancellation that is valid and before expiry on the registry's
// record only (its statement anchored after expiry, limit L12); INVALID.
const (
	ownValid    ownVerdict = "VALID"
	ownOnRecord ownVerdict = "VALID_ON_RECORD"
	ownInvalid  ownVerdict = "INVALID"
)

// ownBatch is the batch the events are judged against: its serial range, its ISSUED holder, the consensus of the
// approval that released it and its `expires_at`.
type ownBatch struct {
	Start, End            int64
	Holder                string
	ReleasedAt, ExpiresAt time.Time
}

// ownEvent is one Topic B event of the batch, in consensus order.
type ownEvent struct {
	Kind       string // TRANSFERRED, CANCELLED, REVOKED, EXPIRED or WITHDRAWN
	Ranged     bool   // the event names [Start, End]
	Start, End int64
	From, To   string // TRANSFERRED
	// Holder, CancelledAt and AnchoredAt judge a CANCELLED whose record the walk holds (Judged). A CANCELLED of another
	// statement or a colouring is not judged — its holder and record instant are not carried — but it still takes the
	// serials it names, so a later event naming one of them is the later of two conflicting events.
	Holder                  string
	Judged                  bool
	CancelledAt, AnchoredAt time.Time
	WH                      int64 // REVOKED and EXPIRED state a size only; a WITHDRAWN without its leaves, its stated size
	// Malformed is why the event's own members are unreadable — a size missing, negative or not an integer, a range that
	// is not two integers. Such an event is INVALID and counts for nothing; it is never read as a zero.
	Malformed string
	HasLeaves bool // a WITHDRAWN whose effects_root leaves are carried and re-hashed
	Leaves    [][2]int64
}

// ownResult is the verdict on one event and, when it is INVALID, what made it so.
type ownResult struct {
	Verdict ownVerdict
	Why     string
}

// span is a run of serials with one holder; holder "" is no holder (cancelled).
type span struct {
	s, e int64
	who  string
}

// holding is the batch's serials partitioned into runs, kept sorted and contiguous over [Start, End].
type holding []span

// holds answers whether who holds every serial of [s, e].
func (h holding) holds(s, e int64, who string) bool {
	for _, x := range h {
		if x.e < s || x.s > e {
			continue
		}
		if x.who != who {
			return false
		}
	}
	return true
}

// set gives [s, e] to who, splitting the runs it cuts.
func (h holding) set(s, e int64, who string) holding {
	var out holding
	for _, x := range h {
		if x.e < s || x.s > e {
			out = append(out, x)
			continue
		}
		if x.s < s {
			out = append(out, span{x.s, s - 1, x.who})
		}
		lo, hi := max(x.s, s), min(x.e, e)
		out = append(out, span{lo, hi, who})
		if next, ok := whsum.Add(e, 1); x.e > e && ok {
			out = append(out, span{next, x.e, x.who})
		}
	}
	return out
}

// taken is a set of serial runs an earlier event consumed, each with the event that took it.
type taken []struct {
	s, e int64
	by   int
}

// overlap answers the first earlier event whose run meets [s, e], or -1.
func (t taken) overlap(s, e int64) int {
	for _, x := range t {
		if x.s <= e && s <= x.e {
			return x.by
		}
	}
	return -1
}

func (t *taken) add(s, e int64, by int) {
	*t = append(*t, struct {
		s, e int64
		by   int
	}{s, e, by})
}

// judgeOwnership is A2 §10.2's verdict on every event, in Topic B order.
func judgeOwnership(b ownBatch, evs []ownEvent) []ownResult {
	out := make([]ownResult, len(evs))
	bad := func(i int, format string, a ...any) { out[i] = ownResult{ownInvalid, fmt.Sprintf(format, a...)} }
	volume, spanOK := whsum.Span(b.Start, b.End)
	if !spanOK {
		for i := range evs {
			bad(i, "the batch's serials %d–%d are not a range", b.Start, b.End)
		}
		return out
	}
	owner := holding{{b.Start, b.End, b.Holder}}
	var cancelled, withdrawn taken
	var total int64
	// fits is total + wh within the batch's volume, by whsum: a sum that would wrap never fits.
	fits := func(wh int64) bool {
		s, ok := whsum.Add(total, wh)
		return ok && s <= volume
	}
	over := func(wh int64) string {
		return fmt.Sprintf("the batch total: %d Wh already cancelled or voided plus this event's %d Wh exceed its volume_wh %d", total, wh, volume)
	}
	for i, e := range evs {
		if e.Malformed != "" {
			bad(i, "%s", e.Malformed)
			continue
		}
		if e.Ranged && (e.Start < b.Start || e.End > b.End || e.Start > e.End) {
			bad(i, "it names serials %d–%d, outside the batch's %d–%d", e.Start, e.End, b.Start, b.End)
			continue
		}
		switch e.Kind {
		case "TRANSFERRED":
			if !owner.holds(e.Start, e.End, e.From) {
				bad(i, "its sender %s does not hold every serial of %d–%d at it (none may be cancelled)", e.From, e.Start, e.End)
				continue
			}
			owner = owner.set(e.Start, e.End, e.To)
			out[i] = ownResult{Verdict: ownValid}
		case "CANCELLED":
			wh, _ := whsum.Span(e.Start, e.End) // within [b.Start, b.End], checked above
			if by := cancelled.overlap(e.Start, e.End); by >= 0 {
				bad(i, "serials of %d–%d were already cancelled by event %d", e.Start, e.End, by)
				continue
			}
			if by := withdrawn.overlap(e.Start, e.End); by >= 0 {
				bad(i, "serials of %d–%d were already withdrawn by event %d", e.Start, e.End, by)
				continue
			}
			if e.Judged {
				switch {
				case !owner.holds(e.Start, e.End, e.Holder):
					bad(i, "its holder %s does not hold every serial of %d–%d at it", e.Holder, e.Start, e.End)
					continue
				case e.CancelledAt.Before(b.ReleasedAt):
					bad(i, "its record's cancelled_at %s is before the releasing approval's consensus %s", stamp(e.CancelledAt), stamp(b.ReleasedAt))
					continue
				case e.CancelledAt.After(e.AnchoredAt):
					bad(i, "its record's cancelled_at %s is after its statement's Topic C consensus %s", stamp(e.CancelledAt), stamp(e.AnchoredAt))
					continue
				case !e.CancelledAt.Before(b.ExpiresAt):
					bad(i, "retired after expiry by its record: cancelled_at %s is not before expires_at %s", stamp(e.CancelledAt), stamp(b.ExpiresAt))
					continue
				}
			}
			if !fits(wh) {
				bad(i, "%s", over(wh))
				continue
			}
			owner = owner.set(e.Start, e.End, "")
			cancelled.add(e.Start, e.End, i)
			total, _ = whsum.Add(total, wh)
			out[i] = ownResult{Verdict: ownValid}
			if e.Judged && !e.AnchoredAt.Before(b.ExpiresAt) {
				out[i].Verdict = ownOnRecord
			}
		case "WITHDRAWN", "REVOKED", "EXPIRED":
			if e.Kind == "WITHDRAWN" && e.HasLeaves {
				var wh int64
				valid := true
				for _, l := range e.Leaves {
					if l[0] < b.Start || l[1] > b.End || l[0] > l[1] {
						bad(i, "a leaf names serials %d–%d, outside the batch's %d–%d", l[0], l[1], b.Start, b.End)
						valid = false
						break
					}
					if by := cancelled.overlap(l[0], l[1]); by >= 0 {
						bad(i, "its leaf %d–%d names serials already cancelled by event %d", l[0], l[1], by)
						valid = false
						break
					}
					n, _ := whsum.Span(l[0], l[1]) // inside the batch's range, checked above
					if wh, valid = whsum.Add(wh, n); !valid {
						bad(i, "its leaves' size overflows")
						break
					}
				}
				if !valid {
					continue
				}
				if !fits(wh) {
					bad(i, "%s", over(wh))
					continue
				}
				for _, l := range e.Leaves {
					withdrawn.add(l[0], l[1], i)
				}
				total, _ = whsum.Add(total, wh)
				out[i] = ownResult{Verdict: ownValid}
				continue
			}
			if e.WH < 0 || e.WH > volume {
				bad(i, "the %s states %d Wh, outside 0–%d, the batch's volume", e.Kind, e.WH, volume)
				continue
			}
			if !fits(e.WH) {
				bad(i, "%s", over(e.WH))
				continue
			}
			total, _ = whsum.Add(total, e.WH)
			out[i] = ownResult{Verdict: ownValid}
		default:
			bad(i, "%s is not a Topic B lifecycle event", e.Kind)
		}
	}
	return out
}

// stamp renders an instant as the line prints it.
func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
