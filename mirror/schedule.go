package mirror

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

// A scheduled message's hashed instant (A2 §10.1, decision-log E346). A consensus node computes a topic's running hash
// in the submit handler from handleContext.consensusNow(); a HIP-423 scheduled submit is a child dispatch of the
// ScheduleSign or ScheduleCreate that collected its last signature, and a child dispatch is built with its parent's
// consensusNow, while the child's record is stamped afterwards at the parent's instant plus its offset in the stack
// (github.com/hiero-ledger/hiero-consensus-node at 51e42c3d: ConsensusSubmitMessageHandler.updateRunningHashAndSequenceNumber;
// AbstractScheduleHandler dispatching the scheduled body as a subDispatch; DispatchHandleContext.dispatch passing its own
// consensusNow to ChildDispatchFactory.createChildDispatch; SavepointStackImpl.buildHandleOutput stamping each record
// consensusTime.plusNanos(i − indexOfParentBuilder)). So
// the instant a scheduled message's running hash commits to is its triggering transaction's consensus instant, and the
// instant the mirror serves for the message is the child's own, TriggerOffset after it. Execution reads the trigger from
// the ledger's records, and the stretch holds it to that offset (stretch.go).

// Execution is how the ledger recorded the transaction that wrote a topic message.
type Execution struct {
	// Scheduled is the mirror's `scheduled` on the message's transaction record.
	Scheduled bool
	// Trigger is the consensus instant (`seconds.nanoseconds`) of the SCHEDULESIGN or SCHEDULECREATE whose handling
	// executed the schedule — the instant the running hash was computed at; "" where Scheduled is false.
	Trigger string
	// Schedule is the schedule the trigger names and whose executed_timestamp is the message's instant.
	Schedule string
}

// ScheduleReader is a mirror that answers how a message's transaction executed. A Source that is not one cannot place a
// scheduled message's hashed instant, and its stretch through one fails.
type ScheduleReader interface {
	Execution(ctx context.Context, topicID, consensus string) (Execution, error)
}

// triggerScan is how many records before a scheduled message the trigger is looked for in. The trigger and its scheduled
// child are one stack, its records at consecutive nanoseconds, so the trigger is the nearest schedule act before the
// message; a stack longer than this is not one this verifier places, and the stretch fails rather than guess.
const triggerScan = 10

type wireTxn struct {
	ConsensusTimestamp string `json:"consensus_timestamp"`
	Name               string `json:"name"`
	Result             string `json:"result"`
	Scheduled          bool   `json:"scheduled"`
	EntityID           string `json:"entity_id"`
	TransactionID      string `json:"transaction_id"`
}

func (c Client) transactions(ctx context.Context, q url.Values) ([]wireTxn, error) {
	var out struct {
		Transactions []wireTxn `json:"transactions"`
	}
	status, err := c.get(ctx, "/api/v1/transactions?"+q.Encode(), &out)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	return out.Transactions, nil
}

// Execution reads the message's transaction record (GET /api/v1/transactions?timestamp={consensus}); where it is
// scheduled, the nearest SUCCESS SCHEDULESIGN or SCHEDULECREATE before it (…?timestamp=lt:{consensus}&order=desc), and
// that act's schedule (GET /api/v1/schedules/{id}), which must record its execution at exactly the message's instant and
// not wait for expiry. Any answer short of that is an error: the message is not placed, and its stretch fails.
func (c Client) Execution(ctx context.Context, topicID, consensus string) (Execution, error) {
	recs, err := c.transactions(ctx, url.Values{"timestamp": {consensus}})
	if err != nil {
		return Execution{}, err
	}
	var rec *wireTxn
	for i := range recs {
		if recs[i].ConsensusTimestamp == consensus {
			if rec != nil {
				return Execution{}, fmt.Errorf("mirror %s lists two transactions at %s", c.Base, consensus)
			}
			rec = &recs[i]
		}
	}
	if rec == nil {
		return Execution{}, fmt.Errorf("mirror %s lists no transaction at %s, where it serves topic %s's message", c.Base, consensus, topicID)
	}
	if rec.Name != "CONSENSUSSUBMITMESSAGE" || rec.EntityID != topicID || rec.Result != "SUCCESS" {
		return Execution{}, fmt.Errorf("mirror %s records the transaction at %s as %s %s on %s, not the successful submit to %s it serves there",
			c.Base, consensus, rec.Result, rec.Name, rec.EntityID, topicID)
	}
	if !rec.Scheduled {
		return Execution{}, nil
	}
	before, err := c.transactions(ctx, url.Values{"timestamp": {"lt:" + consensus}, "order": {"desc"}, "limit": {strconv.Itoa(triggerScan)}})
	if err != nil {
		return Execution{}, err
	}
	for _, t := range before {
		if (t.Name != "SCHEDULESIGN" && t.Name != "SCHEDULECREATE") || t.Result != "SUCCESS" {
			continue
		}
		var sc struct {
			ScheduleID        string `json:"schedule_id"`
			ExecutedTimestamp string `json:"executed_timestamp"`
			WaitForExpiry     bool   `json:"wait_for_expiry"`
		}
		status, err := c.get(ctx, "/api/v1/schedules/"+url.PathEscape(t.EntityID), &sc)
		if err != nil {
			return Execution{}, err
		}
		if status == http.StatusNotFound || sc.ScheduleID != t.EntityID {
			return Execution{}, fmt.Errorf("mirror %s lists no schedule %s, which the %s at %s names", c.Base, t.EntityID, t.Name, t.ConsensusTimestamp)
		}
		if sc.ExecutedTimestamp != consensus {
			return Execution{}, fmt.Errorf("the nearest schedule act before topic %s's scheduled message at %s is the %s at %s, whose schedule %s records its execution at %q, not at the message's instant",
				topicID, consensus, t.Name, t.ConsensusTimestamp, t.EntityID, sc.ExecutedTimestamp)
		}
		if sc.WaitForExpiry {
			return Execution{}, fmt.Errorf("topic %s's message at %s executed schedule %s, which waits for expiry; this verifier does not place such a schedule's hashed instant",
				topicID, consensus, t.EntityID)
		}
		return Execution{Scheduled: true, Trigger: t.ConsensusTimestamp, Schedule: t.EntityID}, nil
	}
	return Execution{}, fmt.Errorf("mirror %s lists no successful schedule act in the %d transactions before topic %s's scheduled message at %s",
		c.Base, triggerScan, topicID, consensus)
}

// Execution reads the execution from every mirror and requires the same answer from each.
func (s Agreeing) Execution(ctx context.Context, topicID, consensus string) (Execution, error) {
	var first Execution
	for i, src := range s {
		r, ok := src.(ScheduleReader)
		if !ok {
			return Execution{}, fmt.Errorf("mirror %d cannot say how topic %s's message at %s executed", i+1, topicID, consensus)
		}
		e, err := r.Execution(ctx, topicID, consensus)
		if err != nil {
			return Execution{}, err
		}
		if i == 0 {
			first = e
			continue
		}
		if e != first {
			return Execution{}, fmt.Errorf("%w: mirror %d records how topic %s's message at %s executed differently from mirror 1", ErrDisagree, i+1, topicID, consensus)
		}
	}
	return first, nil
}
