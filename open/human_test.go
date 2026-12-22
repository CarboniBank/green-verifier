package open

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/stmt"
	"github.com/CarboniBank/green-verifier/summary"
)

// pdfCarrying wraps one attachment the way the registry's writer embeds one (pdfattach's reading), so the verifier is
// handed a PDF whose attachment is the given bytes.
func pdfCarrying(attached []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%%PDF-1.7\n1 0 obj\n<<>>\nendobj\n9 0 obj\n<</Type /EmbeddedFile /Subtype /application#2Fjson /Params <</Size %d>> /Length %d>>\nstream\n",
		len(attached), len(attached))
	b.Write(attached)
	b.WriteString("\nendstream\nendobj\n%%EOF\n")
	return b.Bytes()
}

func runOn(t *testing.T, w *world, file []byte) Output {
	t.Helper()
	root, err := w.root.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return Run(context.Background(), "test", root, file, "", []mirror.Source{w.m, w.m}, nil)
}

// THE EVIDENCE BUNDLE IS JSON ONLY (decision-log E312): the registry renders no bundle PDF, so a PDF is read only as a
// statement PDF, whose attachment is the statement's signed bytes (A3 §6.4). A PDF that carries a bundle is refused by
// name before any check, and no summary is printed from it: a summary page beside a bundle is not something the
// registry issues, and the verifier must not lend one its verdicts.
func TestAPDFCarryingAnEvidenceBundleIsRefusedByName(t *testing.T) {
	w := newWorld(t, "CBAM")
	served := bundleOf(t, w)
	out := runOn(t, w, pdfCarrying(served))
	if out.Exit != 1 || out.Summary != nil || len(out.SummarySections) != 0 || !hasLine(out.Report, "P1", Fail) ||
		!strings.Contains(verdicts(out.Report), "JSON") {
		t.Fatalf("a PDF carrying a bundle: exit %d, summary %v, kind %q:\n%s", out.Exit, out.Summary != nil, out.Kind, verdicts(out.Report))
	}
	// The same bundle as its JSON file walks, and carries its summary.
	out = runOn(t, w, served)
	if out.Kind != "bundle" || out.Summary == nil || len(out.SummarySections) == 0 {
		t.Fatalf("the bundle's JSON: kind %q, summary %v:\n%s", out.Kind, out.Summary != nil, verdicts(out.Report))
	}
	// A statement PDF still reads (C-J.6): its attachment is the statement's hashed bytes.
	hashed, err := stmt.HashedOf(w.statementBytes)
	if err != nil {
		t.Fatal(err)
	}
	if out := runOn(t, w, pdfCarrying(hashed)); out.Kind != "statement-pdf" || hasLine(out.Report, "P1", Fail) {
		t.Fatalf("a statement PDF: kind %q:\n%s", out.Kind, verdicts(out.Report))
	}
}

// THE HUMAN VIEW IS THE VERIFIER'S RUN (A2 §10.1, A4 §3.3): every fact Summarize reads from the bundle reaches what the
// CLI prints and the page shows, in A4 §3.3's order, and the run says when it ran, against which root and which
// mirrors — so a printed run is the reader's own record, not a registry document.
func TestTheRunPrintsTheWholeSummaryBesideItsInstantRootAndMirrors(t *testing.T) {
	defer func(c func() time.Time) { clock = c }(clock)
	clock = func() time.Time { return time.Date(2026, 11, 17, 9, 30, 0, 0, time.FixedZone("x", 2*3600)) }
	w := newWorld(t, "CBAM")
	out := runOn(t, w, bundleOf(t, w))
	if out.RunAt != "2026-11-17T07:30:00Z" {
		t.Errorf("run_at %q, want the run's instant in UTC", out.RunAt)
	}
	var b strings.Builder
	if err := out.Print(&b); err != nil {
		t.Fatal(err)
	}
	printed := b.String()
	s := *out.Summary
	want := []string{"run at 2026-11-17T07:30:00Z", out.TrustRootHash, w.root.Mirrors[0],
		s.StandingIs, s.StandingIsNot, s.StandingStatement, s.StatementID, s.Purpose, s.BeneficiaryName, s.ConsumerAccountID,
		s.ClaimScope, s.IssuedAt, s.PeriodStart, s.PeriodEnd, s.PeriodStartCairo, s.PeriodEndCairo,
		fmt.Sprint(s.TotalConsumptionWh), fmt.Sprint(s.TotalCancelledWh), s.MatchPct, s.Consumption.DeviceID,
		s.ClaimVerifierName, s.ClaimVerifierBasis, s.BundleHash, s.StatementHash, s.AnchorTopicID, fmt.Sprint(s.AnchorSeq),
		s.AnchorConsensus}
	for _, c := range s.Certificates {
		want = append(want, c.GCID, c.ProductionHour, c.Technology, c.EnergySource, c.DeviceName, fmt.Sprint(c.CitedWh))
	}
	for _, m := range s.ProductionMeters {
		want = append(want, m.DeviceID, m.ReadingFrom, m.ReadingTo)
		want = append(want, m.Operators...)
	}
	for _, a := range s.Accreditations {
		want = append(want, a.OrderRef, a.Status)
	}
	for _, r := range s.RuleSets {
		want = append(want, r.Version)
	}
	for _, g := range s.GridFactors {
		want = append(want, g.Value, g.Unit)
	}
	if len(s.Certificates) == 0 || len(s.ProductionMeters) == 0 || len(s.Accreditations) == 0 || len(s.RuleSets) == 0 ||
		len(s.GridFactors) == 0 {
		t.Fatalf("the world's bundle summarises too little to test against: %+v", s)
	}
	for _, f := range want {
		if f == "" || !strings.Contains(printed, f) {
			t.Errorf("the printed run lacks %q", f)
		}
	}
	// The page renders the same sections from the JSON it is handed; each names a group of A4 §3.3's order.
	titles := []string{}
	for _, sec := range out.SummarySections {
		titles = append(titles, sec.Title)
	}
	if len(titles) != len(SummarySections(summary.Summary{})) || len(titles) < 8 {
		t.Errorf("sections %q", titles)
	}
}

// A STORAGE CERTIFICATE'S LINE SAYS IT CARRIES NO EMISSION FACTOR: the summary never
// renders a blank factor for one; an ordinary certificate's line names its rung and source as before.
func TestAStorageCertificatesSummaryLineSaysItCarriesNoFactor(t *testing.T) {
	s := summary.Summary{Certificates: []summary.Certificate{
		{GCID: "EG-0001-F02-M01-SOLAR-20260701T18-B01", IsStorage: true, CitedWh: 900},
		{GCID: "EG-0001-F01-M01-SOLAR-20260701T10-B01", CitedWh: 100, EmissionFactorMethod: "ACTUAL_D41", EmissionFactorSource: "operator fuel records"},
	}}
	var lines []string
	for _, sec := range SummarySections(s) {
		lines = append(lines, sec.Lines...)
	}
	all := strings.Join(lines, "\n")
	if !strings.Contains(all, "EG-0001-F02-M01-SOLAR-20260701T18-B01") ||
		!strings.Contains(all, "emission factor: none carried (a storage certificate carries no emission factor)") ||
		strings.Contains(all, "emission factor  — ") {
		t.Errorf("the storage certificate's line:\n%s", all)
	}
	if !strings.Contains(all, "emission factor ACTUAL_D41 — operator fuel records") {
		t.Errorf("the ordinary certificate's line:\n%s", all)
	}
}

// AN ORDINARY CERTIFICATE WITH NO EMISSION FACTOR SAYS SO: its line reads "emission factor:
// none carried", the storage line's lead, never a blank method and source; and a rung stated with no source says the
// source is missing rather than printing nothing after the dash.
func TestACertificatesFactorLineIsNeverBlank(t *testing.T) {
	s := summary.Summary{Certificates: []summary.Certificate{
		{GCID: "EG-0001-F01-M01-SOLAR-20260701T10-B01", CitedWh: 100},
		{GCID: "EG-0001-F01-M01-SOLAR-20260701T11-B01", CitedWh: 100, EmissionFactorMethod: "ACTUAL_D41"},
		{GCID: "EG-0001-F01-M01-SOLAR-20260701T12-B01", CitedWh: 100, EmissionFactorMethod: "GRID_DEFAULT", EmissionFactorSource: "IR (EU) 2025/2621 Annex II"},
	}}
	var certs []string
	for _, sec := range SummarySections(s) {
		if sec.Title == "Certificates" {
			certs = sec.Lines
		}
	}
	if len(certs) != 3 {
		t.Fatalf("certificate lines %q", certs)
	}
	if !strings.HasSuffix(certs[0], " · emission factor: none carried") {
		t.Errorf("a certificate with no factor: %q", certs[0])
	}
	if !strings.HasSuffix(certs[1], " · emission factor ACTUAL_D41 — no source stated") {
		t.Errorf("a rung with no source: %q", certs[1])
	}
	if !strings.HasSuffix(certs[2], " · emission factor GRID_DEFAULT — IR (EU) 2025/2621 Annex II") {
		t.Errorf("a stated factor: %q", certs[2])
	}
	for _, l := range certs {
		if strings.Contains(l, "factor  —") || strings.HasSuffix(l, "— ") || strings.HasSuffix(l, "—") {
			t.Errorf("a blank factor rendered: %q", l)
		}
	}
}
