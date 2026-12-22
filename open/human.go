package open

import (
	"fmt"
	"strings"

	"github.com/CarboniBank/green-verifier/summary"

	"github.com/CarboniBank/green-verifier/safetext"
)

// Section is one group of a bundle's summary as the human view prints it: the CLI as indented lines, the page as a
// heading and a list. The evidence bundle has no registry rendering (decision-log E312): this IS its human view, read
// from the holder's file by Summarize, so every fact Summarize returns appears in exactly one section, in A4 §3.3's
// order. Titles and connective words are neutral; the page's framing sentences are open question #64's.
type Section struct {
	Title string   `json:"title"`
	Lines []string `json:"lines"`
}

// SummarySections lays a summary out in A4 §3.3's nine groups. It adds no fact: each line restates named members of
// the bundle, and the verdicts printed beside it say which of them were held to the ledger. Every line quotes the
// file, so every line passes through safetext.Escape: no member can start a line, erase one or reorder what follows.
func SummarySections(s summary.Summary) []Section {
	out := sections(s)
	for i := range out {
		out[i].Title = safetext.Escape(out[i].Title)
		for j := range out[i].Lines {
			out[i].Lines[j] = safetext.Escape(out[i].Lines[j])
		}
	}
	return out
}

func sections(s summary.Summary) []Section {
	yesNo := map[bool]string{true: "yes", false: "no"}
	var certs, meters, acts []string
	for _, c := range s.Certificates {
		certs = append(certs, fmt.Sprintf("%s · production hour %s UTC · %s / %s · %s · %s cited · %s",
			c.GCID, c.ProductionHour, c.Technology, c.EnergySource, c.DeviceName, energy(c.CitedWh), factorLine(c)))
	}
	for _, m := range s.ProductionMeters {
		meters = append(meters, fmt.Sprintf("production meter %s (%s) for %s · readings %s to %s · operator %s · operator key custody %s",
			m.DeviceName, m.DeviceID, m.GCID, m.ReadingFrom, m.ReadingTo, list(m.Operators), list(m.Custodies)))
	}
	meters = append(meters, fmt.Sprintf("consumption meter %s · position %s · read by %s · read independently of the consumer: %s",
		s.Consumption.DeviceID, s.Consumption.Position, s.Consumption.ReadBy, yesNo[s.Consumption.Independent]))
	for _, a := range s.Accreditations {
		acts = append(acts, fmt.Sprintf("accreditation act %s · %s from %s", a.OrderRef, a.Status, a.EffectiveFrom))
	}
	for _, r := range s.RuleSets {
		acts = append(acts, fmt.Sprintf("rule set %s · rules engine build %s", r.Version, r.RulesEngineBuild))
	}
	for _, g := range s.GridFactors {
		rung := g.Method
		if rung == "" {
			rung = "not stated (open question #53)"
		}
		acts = append(acts, fmt.Sprintf("grid emission factor %s %s — %s · rung %s", g.Value, g.Unit, g.Source, rung))
	}
	ppa := "none — direct technical link or no PPA cited"
	if s.PPA {
		ppa = "present"
	}
	acts = append(acts, "contract (PPA): "+ppa)
	return []Section{
		{"What the bundle is", []string{s.StandingIs + " — not a " + s.StandingIsNot, s.StandingStatement}},
		{"Statement", []string{"statement " + s.StatementID, "purpose " + s.Purpose, "beneficiary " + s.BeneficiaryName,
			"cancelling account " + s.ConsumerAccountID, "claim scope " + s.ClaimScope, "issued " + s.IssuedAt + " UTC"}},
		{"Claim period", []string{s.PeriodStart + " to " + s.PeriodEnd + " UTC, end excluded",
			"Cairo " + s.PeriodStartCairo + " to " + s.PeriodEndCairo}},
		{"Energy and match", []string{"measured consumption " + energy(s.TotalConsumptionWh),
			"certificates cancelled " + energy(s.TotalCancelledWh), "matched " + s.MatchPct + " %",
			fmt.Sprintf("hours matched %d", s.Hours)}},
		{"Certificates", certs},
		{"Meters", meters},
		{"Accreditation, rules, factors and contract", acts},
		{"Claim Verifier", []string{s.ClaimVerifierName + " · basis " + s.ClaimVerifierBasis}},
		{"How to check", []string{"bundle_hash " + s.BundleHash, "statement_hash " + s.StatementHash,
			fmt.Sprintf("Topic C anchor %s #%d on %s, consensus %s (%s)", s.AnchorTopicID, s.AnchorSeq, s.AnchorNetwork,
				s.AnchorConsensus, s.AnchorConsensusAt)}},
	}
}

// energy prints a Wh figure with its exact MWh rendering beside it (A4 §3.3): integer arithmetic, so no figure is
// rounded on its way to the reader.
func energy(wh int64) string {
	sign := ""
	if wh < 0 {
		sign, wh = "-", -wh
	}
	mwh := fmt.Sprintf("%d", wh/1_000_000)
	if frac := wh % 1_000_000; frac != 0 {
		mwh += "." + strings.TrimRight(fmt.Sprintf("%06d", frac), "0")
	}
	return fmt.Sprintf("%s%d Wh (%s%s MWh)", sign, wh, sign, mwh)
}

func list(xs []string) string {
	if len(xs) == 0 {
		return "none named"
	}
	return strings.Join(xs, ", ")
}

// factorLine is a certificate's emission-factor clause. It is never blank: a certificate that carries no factor says so
// in the storage line's words, and a rung stated with no source says the source is missing, so no
// figure's rung is printed as if it had one.
func factorLine(c summary.Certificate) string {
	switch {
	case c.IsStorage:
		// A storage certificate carries no emission factor (decision-log E224 (4)).
		return "emission factor: none carried (a storage certificate carries no emission factor)"
	case c.EmissionFactorMethod == "":
		return "emission factor: none carried"
	case c.EmissionFactorSource == "":
		return "emission factor " + c.EmissionFactorMethod + " — no source stated"
	}
	return "emission factor " + c.EmissionFactorMethod + " — " + c.EmissionFactorSource
}
