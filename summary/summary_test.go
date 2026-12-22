package summary

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/CarboniBank/green-verifier/bundlefmt"
)

// servedVector is A2 §11.3's published bundle with its two excluded members added, as the route serves it.
func servedVector(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../testdata/bundle-hashed.json")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	d["bundle_hash"], d["bundle_sig"] = bundlefmt.Hash(b), "ed25519:x"
	out, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// THE SUMMARY IS THE BUNDLE'S OWN FACTS (A4 §3.3, BR-CBAM-03): every figure from a named member of A2 §11.3's vector —
// the standing verbatim, the period in UTC with Cairo civil time beside it, the energy, each certificate with the Wh the
// statement cites from it, the meters with the operator the ingest node names, the acts, the rule set, the grid factor
// with its rung unstated, no contract, and the anchor to check it by.
func TestTheSummaryIsTheVectorsOwnFacts(t *testing.T) {
	s, err := Summarize(servedVector(t))
	if err != nil {
		t.Fatal(err)
	}
	if s.StandingStatement != bundlefmt.StandingStatement || s.StandingIs != bundlefmt.StandingIs || s.Purpose != "CBAM" {
		t.Fatalf("standing %+v", s)
	}
	if s.PeriodStart == "" || !strings.HasSuffix(s.PeriodStart, "Z") || !strings.Contains(s.PeriodStartCairo, "(UTC+0") {
		t.Errorf("period %q / Cairo %q", s.PeriodStart, s.PeriodStartCairo)
	}
	if s.TotalCancelledWh <= 0 || s.TotalConsumptionWh < s.TotalCancelledWh || s.MatchPct == "" || s.Hours == 0 {
		t.Errorf("energy %+v", s)
	}
	var cited int64
	for _, c := range s.Certificates {
		cited += c.CitedWh
		if c.GCID == "" || c.DeviceName == "" || c.ProductionHour == "" || c.EmissionFactorMethod == "" {
			t.Errorf("certificate %+v", c)
		}
	}
	if len(s.Certificates) == 0 || cited != s.TotalCancelledWh {
		t.Errorf("the certificates cite %d Wh of the statement's %d", cited, s.TotalCancelledWh)
	}
	for _, m := range s.ProductionMeters {
		if len(m.Operators) == 0 || m.ReadingFrom == "" {
			t.Errorf("production meter %+v names no operator or reading", m)
		}
	}
	if s.Consumption.DeviceID != "EG-0002-F01-M01" || s.Consumption.Position != "CONNECTION_POINT" || !s.Consumption.Independent {
		t.Errorf("consumption %+v", s.Consumption)
	}
	if len(s.Accreditations) == 0 || s.Accreditations[0].OrderRef != "ERA-ACC-2026-011" || len(s.RuleSets) == 0 {
		t.Errorf("acts %+v rules %+v", s.Accreditations, s.RuleSets)
	}
	if len(s.GridFactors) != 1 || s.GridFactors[0].Method != "" || s.GridFactors[0].Value != "0.3870" || s.PPA {
		t.Errorf("factor %+v ppa %v", s.GridFactors, s.PPA)
	}
	if s.AnchorTopicID != "0.0.5091936" || s.AnchorSeq != 44171 || s.AnchorConsensusAt == "" || s.BundleHash == "" || s.StatementHash == "" {
		t.Errorf("anchor %+v", s)
	}
}

// A document that is not a bundle earns no summary: a summary of something else would read as a bundle's.
func TestADocumentThatIsNotABundleIsRefused(t *testing.T) {
	for _, b := range []string{`{}`, `{"sv":1}`, `not json`, `[]`} {
		if _, err := Summarize([]byte(b)); err == nil {
			t.Errorf("%s was summarised", b)
		}
	}
}

func TestCairoTimeCarriesTheOffsetAcrossDaylightSaving(t *testing.T) {
	summer, err := CairoTime("2026-07-01T10:00:00Z")
	if err != nil || summer != "2026-07-01 13:00 (UTC+03:00)" {
		t.Errorf("summer %q %v", summer, err)
	}
	winter, err := CairoTime("2026-01-15T10:00:00Z")
	if err != nil || winter != "2026-01-15 12:00 (UTC+02:00)" {
		t.Errorf("winter %q %v", winter, err)
	}
}
