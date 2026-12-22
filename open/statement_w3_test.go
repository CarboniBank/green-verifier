package open

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// S11's RULE IS A2 §10.1's PUBLISHED VECTORS: every vector the specification pins, judged by the verifier's own
// rule, gives the verdict the reference judge gives — an appointment not yet on the ledger UNVERIFIABLE, a term ending
// between issued_at and the Topic C consensus PASS on the registry's record.
func TestS11JudgesEveryPublishedVector(t *testing.T) {
	b, err := os.ReadFile("../GUIDE.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, "S11's verdict for each honest order")
	if i < 0 {
		t.Fatal("A2 publishes no S11 vectors")
	}
	s = s[i:]
	s = s[strings.Index(s, "```json")+len("```json"):]
	s = s[:strings.Index(s, "```")]
	var vs []struct {
		Name      string `json:"name"`
		Statement struct {
			Account, Basis, Purpose string
			IssuedAt                string `json:"issued_at"`
			AnchoredAt              string `json:"anchored_at"`
		} `json:"statement"`
		Appointment struct {
			VerifierAccount string   `json:"verifier_account"`
			Basis           string   `json:"basis"`
			Purposes        []string `json:"purposes"`
			ValidFrom       string   `json:"valid_from"`
			ValidUntil      *string  `json:"valid_until"`
			AnchoredAt      *string  `json:"anchored_at"`
		} `json:"appointment"`
		Verdict string `json:"verdict"`
	}
	raw := strings.NewReplacer(`"claim_verifier_account"`, `"account"`, `"claim_verifier_basis"`, `"basis"`).Replace(s)
	if err := json.Unmarshal([]byte(raw), &vs); err != nil || len(vs) < 8 {
		t.Fatalf("the vectors do not parse (%d): %v", len(vs), err)
	}
	ts := func(x string) time.Time {
		v, err := time.Parse(time.RFC3339, x)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, v := range vs {
		a := s11Appointment{account: v.Appointment.VerifierAccount, basis: v.Appointment.Basis, purposes: v.Appointment.Purposes, from: ts(v.Appointment.ValidFrom)}
		if v.Appointment.ValidUntil != nil {
			u := ts(*v.Appointment.ValidUntil)
			a.until = &u
		}
		if v.Appointment.AnchoredAt != nil {
			x := ts(*v.Appointment.AnchoredAt)
			a.anchored = &x
		}
		got := judgeS11(v.Statement.Account, v.Statement.Basis, v.Statement.Purpose, ts(v.Statement.IssuedAt), ts(v.Statement.AnchoredAt), a)
		if got != v.Verdict {
			t.Errorf("%s: %s, A2 publishes %s", v.Name, got, v.Verdict)
		}
	}
}

// THE STATEMENT'S CLAIMS ARE HELD TO THE LEDGER (A2 §10.1 S1, S2, S4, S6, S6c, S10, S11): a registry that states one of
// them falsely, and hashes, signs and anchors the statement to agree, fails the step that recomputes it.
func TestAStatementsFalseClaimFailsItsStep(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		step   string
		stated func(d map[string]any)
	}{
		{"S1", func(d map[string]any) { d["scheme_id"] = "CARBONI-EG-C2" }},
		{"S2", func(d map[string]any) { d["issued_at"] = "2027-01-01T00:00:00Z" }},
		{"S4", func(d map[string]any) { d["match_pct"] = "98.85" }},
		{"S6c", func(d map[string]any) { obj(d["matching_framework"])["geographic"] = "EG-SINAI" }},
		{"S10", func(d map[string]any) { obj(d["consumption_evidence"])["consumption_meter_read_by"] = "OP-EG-0099" }},
		{"S11", func(d map[string]any) { obj(d["claim_verifier"])["basis"] = "ISO_IEC_17065" }},
	} {
		w := buildWorldStated(t, "SCOPE2", true, nil, c.stated)
		r := w.open().Statement(ctx, w.statementBytes)
		if r.Exit() != 1 || !hasLine(r, c.step, Fail) {
			t.Errorf("a false %s claim: exit %d %s", c.step, r.Exit(), stepLine(r, c.step))
		}
	}
}

// S11 READS THE AUTHORITATIVE APPOINTMENT, NOT THE MOST FAVOURABLE ONE: a successor row closes its predecessor from its
// valid_from, so a statement after it is judged by the successor alone — here one that no longer covers SCOPE2.
func TestS11JudgesTheAppointmentInForceNotTheBestOne(t *testing.T) {
	w := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
		cv := map[string]any{"event_type": "CLAIM_VERIFIER_APPOINTED", "roster_id": "aaaaaaaa-0000-4000-8000-000000000002", "verifier_account": "EG-PLATFORM",
			"basis": "SCHEME_APPOINTED", "basis_ref": "SCHEME-RULE-2", "public_key": nil, "valid_from": "2026-07-01T00:00:00Z", "valid_until": nil,
			"purposes": []any{"CFE_24_7", "INTERNAL_ESG", "P2P_DELIVERY", "VOLUNTARY"}, "independence_declaration_hash": hashOf([]byte("declaration"))}
		w.envelope(t, w.root.Topics["D"], "D", "0.0.1234", w.issuer, cv, hashOf(jcs(t, cv)))
	}})
	if r := w.open().Statement(context.Background(), w.statementBytes); r.Exit() != 1 || !hasLine(r, "S11", Fail) {
		t.Errorf("a statement after the successor that closed SCOPE2: exit %d %s", r.Exit(), stepLine(r, "S11"))
	}
}

// A TIE ANYWHERE AT OR BEFORE THE BOUND DECIDES NOTHING: two appointments of one verifier taking effect at one instant
// before the statement — the chosen act and the one before it — fail S11 rather than letting either answer.
func TestS11FailsATieBeforeTheChosenAppointment(t *testing.T) {
	w := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
		cv := map[string]any{"event_type": "CLAIM_VERIFIER_APPOINTED", "roster_id": "aaaaaaaa-0000-4000-8000-000000000003", "verifier_account": "EG-PLATFORM",
			"basis": "SCHEME_APPOINTED", "basis_ref": "SCHEME-RULE-3", "public_key": nil, "valid_from": "2026-06-01T00:00:00Z", "valid_until": nil,
			"purposes": []any{"SCOPE2"}, "independence_declaration_hash": hashOf([]byte("declaration"))}
		w.envelope(t, w.root.Topics["D"], "D", "0.0.1234", w.issuer, cv, hashOf(jcs(t, cv)))
	}})
	if r := w.open().Statement(context.Background(), w.statementBytes); r.Exit() != 1 || !hasLine(r, "S11", Fail) || !strings.Contains(stepLine(r, "S11"), "two appointments") {
		t.Errorf("a tie before the chosen appointment: exit %d %s", r.Exit(), stepLine(r, "S11"))
	}
}

// S11 HAS NO CLEARING STATE, AND AN APPOINTMENT'S ANCHORED END CLOSES ITS TERM: a statement whose
// only appointment anchored after its own consensus FAILs, and so does one issued after its appointment's end.
func TestS11NeedsAnAppointmentAnchoredBeforeItAndInForce(t *testing.T) {
	ctx := context.Background()
	other := map[string]any{"event_type": "CLAIM_VERIFIER_APPOINTED", "roster_id": "aaaaaaaa-0000-4000-8000-000000000009", "verifier_account": "EG-0099",
		"basis": "SCHEME_APPOINTED", "basis_ref": "SCHEME-RULE-9", "public_key": nil, "valid_from": "2026-06-01T00:00:00Z", "valid_until": nil,
		"purposes": []any{"SCOPE2"}, "independence_declaration_hash": hashOf([]byte("declaration"))}
	late := buildWorldStated(t, "SCOPE2", true, nil, func(d map[string]any) { obj(d["claim_verifier"])["account_id"] = "EG-0099" })
	late.envelope(t, late.root.Topics["D"], "D", "0.0.1234", late.issuer, other, hashOf(jcs(t, other)))
	if r := late.open().Statement(ctx, late.statementBytes); r.Exit() != 1 || !hasLine(r, "S11", Fail) {
		t.Errorf("an appointment anchored after the statement: exit %d %s", r.Exit(), stepLine(r, "S11"))
	}
	ended := buildWorldWith(t, "SCOPE2", true, worldOpts{beforeIssue: func(w *world) {
		end := map[string]any{"event_type": "CLAIM_VERIFIER_APPOINTMENT_ENDED", "roster_id": "aaaaaaaa-0000-4000-8000-000000000001",
			"verifier_account": "EG-PLATFORM", "valid_until": "2026-07-01T00:00:00Z"}
		w.envelope(t, w.root.Topics["D"], "D", "0.0.1234", w.issuer, end, hashOf(jcs(t, end)))
	}})
	if r := ended.open().Statement(ctx, ended.statementBytes); r.Exit() != 1 || !hasLine(r, "S11", Fail) {
		t.Errorf("a statement after its appointment's anchored end: exit %d %s", r.Exit(), stepLine(r, "S11"))
	}
}
