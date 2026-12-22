// Package summary is the evidence bundle's human summary (A4 §3.3, BR-CBAM-03, decision-log E310, E312): ONE function,
// Summarize, reads a bundle alone and returns its facts — each taken from a named member of the bundle, never computed
// from anything outside it. The bundle is served as JSON only, so this is its human view: the open verifier prints it
// from the holder's file beside each figure's verdict. Headings and connective sentences are not here: they are the
// verifier's, neutral, and the page's framing sentences are the CEO's (open question #64).
package summary

import (
	"fmt"
	"sort"
	"strings"
	"time"
	_ "time/tzdata" // Africa/Cairo, whatever the host's zone database holds

	"github.com/CarboniBank/green-verifier/bundlefmt"
	"github.com/CarboniBank/green-verifier/stmt"
)

// Summary is the bundle's summary facts, in A4 §3.3's order.
type Summary struct {
	// 1. What the bundle is and is not: regulatory_standing, verbatim.
	StandingIs, StandingIsNot, StandingStatement string
	// 2. The statement.
	StatementID, Purpose, BeneficiaryName, ConsumerAccountID, ClaimScope, IssuedAt string
	// 3. The claim period: the frozen UTC instants, and Cairo civil time beside them (A3 §6.4).
	PeriodStart, PeriodEnd, PeriodStartCairo, PeriodEndCairo string
	// 4. Energy and match.
	TotalConsumptionWh, TotalCancelledWh int64
	MatchPct                             string
	Hours                                int
	// 5. The certificates, one per gc_batches node.
	Certificates []Certificate
	// 6. The meters.
	ProductionMeters []ProductionMeter
	Consumption      ConsumptionMeter
	// 7. Accreditation, rule set, emission factors and the contract.
	Accreditations []Accreditation
	RuleSets       []RuleSet
	GridFactors    []GridFactor
	PPA            bool
	// 8. The Claim Verifier's basis, as the document names it; its words are the template's (#64).
	ClaimVerifierName, ClaimVerifierBasis string
	// 9. How to check.
	BundleHash, StatementHash          string
	AnchorTopicID, AnchorNetwork       string
	AnchorSeq                          int64
	AnchorConsensus, AnchorConsensusAt string // the mirror's form, and the instant in UTC
}

// Certificate is one cited certificate.
type Certificate struct {
	GCID, ProductionHour, Technology, EnergySource, DeviceName string
	CitedWh                                                    int64
	EmissionFactorMethod, EmissionFactorSource                 string
	// IsStorage is a storage certificate, which carries no emission factor (decision-log E224 (4)).
	IsStorage bool
}

// ProductionMeter is one cited certificate's meter and the operator whose signed readings it rests on.
type ProductionMeter struct {
	GCID, DeviceID, DeviceName, ReadingFrom, ReadingTo string
	Operators                                          []string
	// Custodies are the operators' key custodies the ingest nodes state (C1.3).
	Custodies []string
}

// ConsumptionMeter is the statement's consumption evidence.
type ConsumptionMeter struct {
	DeviceID, Position, ReadBy string
	Independent                bool
}

// Accreditation is one accreditation act node.
type Accreditation struct{ OrderRef, Status, EffectiveFrom string }

// RuleSet is one policy version node.
type RuleSet struct{ Version, RulesEngineBuild string }

// GridFactor is one grid emission factor node; Method is "" where the rung is not stated (open question #53).
type GridFactor struct{ Value, Unit, Source, Method string }

// cairo is the zone the period's civil rendering reads (A3 §6.4).
var cairo = func() *time.Location {
	l, err := time.LoadLocation("Africa/Cairo")
	if err != nil {
		panic("summary: the embedded zone database has no Africa/Cairo: " + err.Error())
	}
	return l
}()

// CairoTime renders an RFC 3339 instant as Cairo civil time with its offset — Egypt observes daylight saving time, and
// an autumn hour repeats on Cairo's clock, so the offset is printed (A3 §6.4). A display derivation beside the UTC
// instant, never in its place.
func CairoTime(instant string) (string, error) {
	t, err := time.Parse(time.RFC3339, instant)
	if err != nil {
		return "", fmt.Errorf("the instant %q is not RFC 3339", instant)
	}
	return t.In(cairo).Format("2006-01-02 15:04 (UTC-07:00)"), nil
}

// Summarize reads the served bundle (the JSON its route serves, or the file a holder handed over) and returns its
// summary. It refuses a document that is not a bundle — one whose member set is not A2 §11.2's — because a summary of
// something else would read as a bundle's.
func Summarize(served []byte) (Summary, error) {
	_, doc, err := bundlefmt.HashedOf(served)
	if err != nil {
		return Summary{}, err
	}
	for _, m := range bundlefmt.MemberSet {
		if _, ok := doc[m]; !ok {
			return Summary{}, fmt.Errorf("%w: the document carries no %s, so it is not A2 §11.2's bundle", bundlefmt.ErrBundle, m)
		}
	}
	var s Summary
	st := stmt.Obj(doc, "regulatory_standing")
	s.StandingIs, s.StandingIsNot, s.StandingStatement = stmt.Str(st, "is"), stmt.Str(st, "is_not"), stmt.Str(st, "statement")
	d := stmt.Obj(stmt.Obj(doc, "statement"), "document")
	if d == nil {
		return Summary{}, fmt.Errorf("%w: statement.document is not an object", bundlefmt.ErrBundle)
	}
	s.StatementID, s.Purpose, s.BeneficiaryName = stmt.Str(d, "statement_id"), stmt.Str(d, "cancellation_purpose"), stmt.Str(d, "beneficiary_name")
	s.ConsumerAccountID, s.ClaimScope, s.IssuedAt = stmt.Str(d, "consumer_account_id"), stmt.Str(d, "claim_scope"), stmt.Str(d, "issued_at")
	s.PeriodStart, s.PeriodEnd = stmt.Str(d, "reporting_period_start"), stmt.Str(d, "reporting_period_end")
	if s.PeriodStartCairo, err = CairoTime(s.PeriodStart); err != nil {
		return Summary{}, fmt.Errorf("%w: reporting_period_start: %v", bundlefmt.ErrBundle, err)
	}
	if s.PeriodEndCairo, err = CairoTime(s.PeriodEnd); err != nil {
		return Summary{}, fmt.Errorf("%w: reporting_period_end: %v", bundlefmt.ErrBundle, err)
	}
	s.TotalConsumptionWh, _ = stmt.Int(d, "total_consumption_wh")
	s.TotalCancelledWh, _ = stmt.Int(d, "total_cancelled_wh")
	s.MatchPct = stmt.Str(d, "match_pct")
	s.Hours = len(arr(d["per_hour_match"]))

	cited := map[string]int64{}
	for _, r := range arr(d["cancelled_serials"]) {
		m := obj(r)
		wh, _ := stmt.Int(m, "wh")
		cited[stmt.Str(m, "gc_id")] += wh
	}
	operators := map[string][]string{} // Topic A sequence → operator, read from the ingest nodes
	custody := map[string]string{}     // Topic A sequence → the operator's key custody
	for _, n := range nodes(doc, "ingest_batches") {
		seq := fmt.Sprint(stmt.Obj(n.checks, "mirror_seq")["seq"])
		operators[seq] = append(operators[seq], stmt.Str(n.pre, "operator_id"))
		custody[seq] = stmt.Str(n.node, "operator_key_custody")
	}
	for _, n := range nodes(doc, "gc_batches") {
		p := n.pre
		gc := stmt.Str(p, "gc_id")
		s.Certificates = append(s.Certificates, Certificate{GCID: gc, ProductionHour: stmt.Str(p, "production_hour"),
			Technology: stmt.Str(p, "technology"), EnergySource: stmt.Str(p, "energy_source"), DeviceName: stmt.Str(p, "device_name"),
			CitedWh: cited[gc], EmissionFactorMethod: stmt.Str(p, "emission_factor_method"),
			EmissionFactorSource: stmt.Str(p, "emission_factor_source"), IsStorage: p["is_storage_gc"] == true})
		pm := ProductionMeter{GCID: gc, DeviceID: stmt.Str(p, "device_id"), DeviceName: stmt.Str(p, "device_name"),
			ReadingFrom: stmt.Str(p, "source_reading_from"), ReadingTo: stmt.Str(p, "source_reading_to")}
		seen := map[string]bool{}
		for _, q := range arr(p["source_topic_a_seqs"]) {
			if c, ok := custody[fmt.Sprint(q)]; ok {
				pm.Custodies = append(pm.Custodies, c)
			}
			for _, op := range operators[fmt.Sprint(q)] {
				if !seen[op] {
					seen[op] = true
					pm.Operators = append(pm.Operators, op)
				}
			}
		}
		sort.Strings(pm.Operators)
		s.ProductionMeters = append(s.ProductionMeters, pm)
	}
	ev := stmt.Obj(d, "consumption_evidence")
	ind := ev["consumption_meter_independent_of_consumer"] == true
	s.Consumption = ConsumptionMeter{DeviceID: stmt.Str(ev, "device_id"), Position: stmt.Str(ev, "consumption_meter_position"),
		ReadBy: stmt.Str(ev, "consumption_meter_read_by"), Independent: ind}
	for _, n := range nodes(doc, "accreditation_acts") {
		s.Accreditations = append(s.Accreditations, Accreditation{OrderRef: stmt.Str(n.pre, "order_ref"),
			Status: stmt.Str(n.pre, "accreditation_status"), EffectiveFrom: stmt.Str(n.pre, "effective_from")})
	}
	builds := map[string]bool{}
	for _, c := range nodes(doc, "gc_batches") {
		builds[stmt.Str(c.pre, "rules_engine_build")] = true
	}
	for _, n := range nodes(doc, "policy_versions") {
		var used []string
		for b := range builds {
			used = append(used, b)
		}
		sort.Strings(used)
		s.RuleSets = append(s.RuleSets, RuleSet{Version: stmt.Str(n.pre, "version"), RulesEngineBuild: strings.Join(used, ", ")})
	}
	for _, n := range nodes(doc, "grid_emission_factors") {
		s.GridFactors = append(s.GridFactors, GridFactor{Value: stmt.Str(n.pre, "factor_value"), Unit: stmt.Str(n.pre, "unit"),
			Source: stmt.Str(n.pre, "source"), Method: stmt.Str(n.pre, "method")})
	}
	s.PPA = len(stmt.Obj(doc, "ppa")) > 0
	cv := stmt.Obj(d, "claim_verifier")
	s.ClaimVerifierName, s.ClaimVerifierBasis = stmt.Str(cv, "name"), stmt.Str(cv, "basis")
	s.BundleHash, s.StatementHash = stmt.Str(doc, "bundle_hash"), stmt.Str(d, "statement_hash")
	a := stmt.Obj(d, "hcs_anchor")
	s.AnchorTopicID, s.AnchorNetwork, s.AnchorConsensus = stmt.Str(a, "topic_id"), stmt.Str(a, "network"), stmt.Str(a, "consensus_timestamp")
	s.AnchorSeq, _ = stmt.Int(a, "seq")
	if at, err := consensusInstant(s.AnchorConsensus); err == nil {
		s.AnchorConsensusAt = at
	}
	return s, nil
}

// consensusInstant renders the mirror's `seconds.nanoseconds` form as an RFC 3339 UTC instant to the second.
func consensusInstant(c string) (string, error) {
	sec, _, ok := strings.Cut(c, ".")
	if !ok {
		return "", fmt.Errorf("%q is not seconds.nanoseconds", c)
	}
	var n int64
	if _, err := fmt.Sscan(sec, &n); err != nil {
		return "", err
	}
	return time.Unix(n, 0).UTC().Format(time.RFC3339), nil
}

type node struct{ pre, checks, node map[string]any }

func nodes(doc map[string]any, g string) []node {
	var out []node
	for _, x := range arr(doc[g]) {
		m := obj(x)
		out = append(out, node{pre: stmt.Obj(m, "pre_image"), checks: stmt.Obj(m, "checks"), node: m})
	}
	return out
}

func arr(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

func obj(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}
