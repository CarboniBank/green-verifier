package open

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// THE PAIR TABLE'S "HONEST BECAUSE" UNDER PARALLEL PUBLISHING (A2 §4.3, §10.2). With several consumers on
// Topic B, two events the registry enqueued in one order may reach consensus in the other: the claim's order is a
// queue order, not a publication order, once more than one consumer publishes. So no honest verdict may rest on the
// order in which the registry enqueued two events — only on what an event's enqueue causally waits for. The registry
// enforces exactly two such waits on a batch's Topic B events, both by the escrow, never by the queue:
//
//   - a TRANSFERRED's recipient cannot pass the range on, or retire it, until that TRANSFERRED has confirmed: the
//     escrow is released DELIVERED only by the TRANSFERRED confirmation, and until then the range is encumbered, so it
//     is neither offerable nor matchable (rows 1 and 2);
//   - so every later event that names the range in the recipient's hands is enqueued after the TRANSFERRED is on
//     Topic B, whatever the number of consumers.
//
// Every other pair the table judges honest is honest in either order: two retirements and a void never name a serial
// in common (rows 6–8, 10, sized and leafed from the database), and a void never invalidates a transfer by its
// position (row 9). This test enumerates every Topic B order the two waits admit, over the honest scenarios the table
// rests on, and requires the same verdicts in each; and it shows the one wait is load-bearing, by the order it forbids.

// scenario is one batch's honest events and the waits the registry enforces between them: before[i] lists the events
// that must reach consensus before event i can be enqueued.
type scenario struct {
	name   string
	events []ownEvent
	before map[int][]int
}

func honestScenarios() []scenario {
	day := func(d int) time.Time {
		return time.Date(2026, 8, 1, 9, 0, 0, 0, time.UTC).Add(time.Duration(d) * 24 * time.Hour)
	}
	c := func(s, e int64, holder string, at int) ownEvent {
		return ownEvent{Kind: "CANCELLED", Ranged: true, Start: s, End: e, Holder: holder, Judged: true,
			CancelledAt: day(at), AnchoredAt: day(at).Add(time.Minute)}
	}
	t := func(s, e int64, from, to string) ownEvent {
		return ownEvent{Kind: "TRANSFERRED", Ranged: true, Start: s, End: e, From: from, To: to}
	}
	return []scenario{
		{name: "a chain of transfers, each recipient retiring what it kept",
			events: []ownEvent{t(1, 50, "EG-0001", "EG-0002"), t(1, 20, "EG-0002", "EG-0003"), c(1, 20, "EG-0003", 3),
				c(21, 50, "EG-0002", 3), c(51, 100, "EG-0001", 2)},
			before: map[int][]int{1: {0}, 2: {1}, 3: {0}}},
		{name: "one statement's many ranges and a sender's own retirement",
			events: []ownEvent{t(1, 60, "EG-0001", "EG-0002"), c(1, 10, "EG-0002", 4), c(11, 30, "EG-0002", 4),
				c(31, 60, "EG-0002", 4), c(61, 100, "EG-0001", 4)},
			before: map[int][]int{1: {0}, 2: {0}, 3: {0}}},
		{name: "a revocation sized from the database beside retirements recorded before it",
			events: []ownEvent{c(1, 30, "EG-0001", 2), {Kind: "REVOKED", WH: 70}},
			before: map[int][]int{}},
		{name: "an expiry of the live remainder, a transfer confirmed before it still queued",
			events: []ownEvent{c(1, 25, "EG-0001", 2), t(26, 60, "EG-0001", "EG-0002"), {Kind: "EXPIRED", WH: 75}},
			before: map[int][]int{}},
		// A statement's drain overtaken: its CANCELLED events wait behind nothing but the TRANSFERRED that gave
		// the consumer the ranges, so an event enqueued after all of them — the sender's next transfer, the batch's
		// expiry — may reach Topic B before every one of them, at any distance.
		{name: "a statement's CANCELLED overtaken by a later transfer and the batch's expiry",
			events: []ownEvent{t(1, 40, "EG-0001", "EG-0002"), c(1, 10, "EG-0002", 3), c(11, 20, "EG-0002", 3),
				c(21, 30, "EG-0002", 3), c(31, 40, "EG-0002", 3), t(41, 70, "EG-0001", "EG-0003"), {Kind: "EXPIRED", WH: 60}},
			before: map[int][]int{1: {0}, 2: {0}, 3: {0}, 4: {0}}},
		{name: "a withdrawal whose leaves avoid every retired serial, a transfer of the rest",
			events: []ownEvent{c(1, 40, "EG-0001", 2), {Kind: "WITHDRAWN", HasLeaves: true, Leaves: [][2]int64{{41, 70}}},
				t(71, 100, "EG-0001", "EG-0002"), c(71, 100, "EG-0002", 5)},
			before: map[int][]int{3: {2}}},
	}
}

// orders is every permutation of n events in which each event comes after the events before[i] names.
func orders(n int, before map[int][]int) [][]int {
	var out [][]int
	var walk func(done []int, used []bool)
	walk = func(done []int, used []bool) {
		if len(done) == n {
			out = append(out, append([]int(nil), done...))
			return
		}
		for i := 0; i < n; i++ {
			if used[i] {
				continue
			}
			ready := true
			for _, j := range before[i] {
				if !used[j] {
					ready = false
				}
			}
			if !ready {
				continue
			}
			used[i] = true
			walk(append(done, i), used)
			used[i] = false
		}
	}
	walk(nil, make([]bool, n))
	return out
}

func testBatch() ownBatch {
	return ownBatch{Start: 1, End: 100, Holder: "EG-0001", ReleasedAt: time.Date(2026, 8, 1, 9, 0, 0, 0, time.UTC),
		ExpiresAt: time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)}
}

// orderVerdicts judges the events in the given consensus order and returns each event's verdict by its original index.
func orderVerdicts(b ownBatch, evs []ownEvent, order []int) []ownResult {
	seq := make([]ownEvent, len(order))
	for k, i := range order {
		seq[k] = evs[i]
	}
	res := judgeOwnership(b, seq)
	out := make([]ownResult, len(evs))
	for k, i := range order {
		out[i] = res[k]
	}
	return out
}

func TestEveryOrderSeveralConsumersCanPublishJudgesAnHonestBatchTheSame(t *testing.T) {
	b := testBatch()
	overtaken := false
	for _, sc := range honestScenarios() {
		all := orders(len(sc.events), sc.before)
		for _, o := range all {
			// An order in which the last-enqueued event precedes every CANCELLED: overtaking at full distance.
			last, firstC := -1, len(o)
			for k, i := range o {
				if i == len(sc.events)-1 {
					last = k
				}
				if sc.events[i].Kind == "CANCELLED" && k < firstC {
					firstC = k
				}
			}
			if last >= 0 && last < firstC && firstC < len(o) {
				overtaken = true
			}
		}
		if len(all) < 2 {
			t.Fatalf("%s: %d admissible orders — the scenario does not exercise parallel publishing", sc.name, len(all))
		}
		for _, o := range all {
			for i, r := range orderVerdicts(b, sc.events, o) {
				if r.Verdict == ownInvalid {
					t.Errorf("%s: in Topic B order %v, event %d (%s) is INVALID: %s", sc.name, o, i, sc.events[i].Kind, r.Why)
				}
			}
		}
	}
	if !overtaken {
		t.Fatal("no admitted order has a later event overtaking every CANCELLED: the drain's overtaking is not exercised")
	}
}

// THE WAIT IS LOAD-BEARING: a recipient's retirement ahead of the TRANSFERRED that gave it the range is INVALID. The
// registry never enqueues that order — the escrow holds the range until the TRANSFERRED confirms — and a test of
// parallel publishing that could not see it would prove nothing.
func TestTheEscrowWaitIsTheOrderTheRuleNeeds(t *testing.T) {
	b := testBatch()
	sc := honestScenarios()[0]
	forbidden := []int{2, 0, 1, 3, 4} // the third party's retirement before either transfer reached it
	res := orderVerdicts(b, sc.events, forbidden)
	if res[2].Verdict != ownInvalid || !strings.Contains(res[2].Why, "does not hold") {
		t.Fatalf("a recipient's retirement ahead of its TRANSFERRED was judged %v (%s); the escrow's wait would not be load-bearing",
			res[2].Verdict, res[2].Why)
	}
	for _, o := range orders(len(sc.events), sc.before) {
		if fmt.Sprint(o) == fmt.Sprint(forbidden) {
			t.Fatal("the enumeration admitted an order the escrow forbids")
		}
	}
}
