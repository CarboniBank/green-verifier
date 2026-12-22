// Package open is the open verifier's walks (A2 §10.1): a statement, an evidence bundle or a certificate checked from
// the holder's file, a public mirror and a pinned trust root — no Carboni route, database, archive or credential. Every
// verdict line is PASS, FAIL, UNVERIFIABLE or UNDETERMINED, with a code where the specification names one, and the
// exit status is that of the registry's own check (A2 §10): 0 when every line passes, 1 on any FAIL, 2 otherwise.
package open

import (
	"fmt"
	"io"

	"github.com/CarboniBank/green-verifier/safetext"
)

// Verdict is one line's outcome.
type Verdict string

// The verdict vocabulary (A2 §10.1): the PASS, FAIL and UNVERIFIABLE of the registry's own check, and UNDETERMINED, which only this
// verifier states — for an input that is not public — and INCOMPLETE: data the walk needs that the
// holder's file does not carry, named, which never passes (A2 §10.1).
const (
	Pass         Verdict = "PASS"
	Fail         Verdict = "FAIL"
	Unverifiable Verdict = "UNVERIFIABLE"
	Undetermined Verdict = "UNDETERMINED"
	// Incomplete is required data the holder did not supply: the line names the item. It never passes (A2 §10.1).
	Incomplete Verdict = "INCOMPLETE"
	// PassOnRecord is a pass whose last part rests on the registry's record rather than the ledger, the line naming
	// that part and the gap (A2 §10.1 L12, L17). It is never printed or counted as a plain PASS, and a
	// run holding one exits 3, never 0.
	PassOnRecord Verdict = "PASS_ON_RECORD"
)

// The codes the verifier names (A2 §10.1; requirements US-11a): three refusals before any check, a stretch's end that
// its independent witness contradicts (MIRROR_DISAGREES), and an input that is not public. There is no scan cap: a
// stretch is read whole (A2 §10.1).
const (
	CodeTrustRootMock     = "TRUST_ROOT_MOCK"
	CodeTrustRootMismatch = "TRUST_ROOT_MISMATCH"
	CodeAnchorOffRoot     = "ANCHOR_OFF_ROOT"
	CodeMirrorDisagrees   = "MIRROR_DISAGREES"
	CodeNotPublic         = "NOT_PUBLIC"
)

// Line is one verdict.
type Line struct {
	Step    string  `json:"step"`
	Verdict Verdict `json:"verdict"`
	Code    string  `json:"code,omitempty"`
	Text    string  `json:"text"`
}

// Report is a walk's lines in order. Refused is set when the walk refused before any check.
type Report struct {
	Lines   []Line `json:"lines"`
	Refused bool   `json:"refused"`
	// Notes are the file's own statements the walk could not hold to the ledger, printed after the verdicts and never
	// inside a verdict line: they move no exit status and are labelled unverified.
	Notes []string `json:"unverified_statements"`
}

func (r *Report) add(step string, v Verdict, code, format string, a ...any) {
	// Every verdict line is composed here, by the verifier; a value the file supplied is quoted into its text only
	// through safetext.Escape, so the file cannot start a line, erase one or reorder what follows (A2 §10.1).
	r.Lines = append(r.Lines, Line{Step: safetext.Escape(step), Verdict: v, Code: safetext.Escape(code),
		Text: safetext.Escape(fmt.Sprintf(format, a...))})
}

// restsOn is the verdict for a line resting on an earlier step that did not hold (A2 §10.1): UNVERIFIABLE while that
// step is only pending — its input not on the mirror yet, a state that clears — and FAIL when it failed or holds no line.
func (r *Report) restsOn(step string) Verdict {
	pending := false
	for _, l := range r.Lines {
		if l.Step != step {
			continue
		}
		switch l.Verdict {
		case Fail, Incomplete:
			return Fail
		case Unverifiable, Undetermined:
			pending = true
		}
	}
	if pending {
		return Unverifiable
	}
	return Fail
}

func (r *Report) refuse(code, format string, a ...any) {
	r.Refused = true
	r.add("REFUSED", Fail, code, format, a...)
}

// Exit is A2 §10.1's status, by precedence: 1 on any FAIL or INCOMPLETE — withheld data never passes; else 2 when one is
// UNVERIFIABLE or UNDETERMINED; else 3 when one is PASS_ON_RECORD; else 0, every line a plain PASS. A report
// with no line has verified nothing and is a failure.
func (r Report) Exit() int {
	if len(r.Lines) == 0 {
		return 1
	}
	pending, onRecord := false, false
	for _, l := range r.Lines {
		switch l.Verdict {
		case Fail, Incomplete:
			return 1
		case Unverifiable, Undetermined:
			pending = true
		case PassOnRecord:
			onRecord = true
		}
	}
	switch {
	case pending:
		return 2
	case onRecord:
		return 3
	}
	return 0
}

// Passed reports whether the walk passed — every line a PASS, or one or more passing on the registry's record (exit 0
// or 3). A mutation sweep counts a mutated file that still passes either way as taken on trust.
func (r Report) Passed() bool {
	e := r.Exit()
	return e == 0 || e == 3
}

// Outcome names a run's exit status (A2 §10.1).
func Outcome(exit int) string {
	switch exit {
	case 0:
		return "PASS"
	case 2:
		return "PENDING (UNVERIFIABLE or UNDETERMINED)"
	case 3:
		return "PASS ON THE REGISTRY'S RECORD"
	}
	return "FAIL"
}

// OnRecord counts the lines that pass on the registry's record.
func (r Report) OnRecord() int {
	n := 0
	for _, l := range r.Lines {
		if l.Verdict == PassOnRecord {
			n++
		}
	}
	return n
}

// Print writes the lines as the registry's own check prints them.
func (r Report) Print(w io.Writer) error {
	for _, l := range r.Lines {
		code := ""
		if l.Code != "" {
			code = " " + l.Code
		}
		if _, err := fmt.Fprintf(w, "%-12s %s%s  %s\n", l.Verdict, safetext.Escape(l.Step), safetext.Escape(code),
			safetext.Escape(l.Text)); err != nil {
			return err
		}
	}
	if len(r.Notes) > 0 {
		if _, err := fmt.Fprintln(w, "\nunverified — the file's own statements, not checked against the ledger:"); err != nil {
			return err
		}
		for _, n := range r.Notes {
			if _, err := fmt.Fprintf(w, "  - %s\n", safetext.Escape(n)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Limits are A2 §10.1's limits table, one sentence per row, printed once on every run: what no verdict line proves, each
// row numbered as the table numbers it. Retired numbers (L5, L15) are never reused; TestTheLimitsAreTheSpecificationsTable
// holds this list to the table's rows.
var Limits = []string{
	"L1 — that a meter reading was true: the operator signed it, and who held the key is the anchored key interval's key_custody; where Carboni held it, the signature is Carboni's internal control (A6 §1.4, ADR-011). No ledger can prove a reading true.",
	"L2 — that the key's custodian is independent of Carboni (ADR-011 §1): it cannot prove independence from Carboni as key custodian.",
	"L3 — EgyptERA's endorsement of any individual certificate: the approval is per period, by design (ADR-011 §1).",
	"L4 — that a PDF's printed pages are the registry's rendering: rendering hashes are not anchored, so that check stays the registry's verdict (open question #70).",
	"L6 — that the holder had consented to issuance (BR-GC-04(d)): no ledger event carries it (#58, #69).",
	"L7 — that the holder was eligible (BR-GC-04(k)): identity checks are private by law.",
	"L8 — that a reading was judged OK (BR-GC-04(b)): the walk proves the operator-signed data and its marked flags; the holds the registry computes (the ceiling, the night and change checks) are its own verdicts.",
	"L9 — that a consumption hour was claimed by one statement only: statements are private (E159, #48); the Claim Verifier covers it.",
	"L10 — a producer's own emission factor (ACTUAL_*): it is the producer's figure, evidenced before the CBAM declarant's verifier; only the grid rung is checked (W14).",
	"L11 — the scheme constants on a certificate and a statement, and the registrant's support declaration: each is the registry's or the registrant's statement, bound by the record's hash only.",
	"L12 — that a retirement was before expiry, or a certificate minted inside its late window, when its anchor fell past the bound: cancelled_at and issue_date are the registry's record past that point.",
	"L13 — the registry's identifiers and labels (device name, row keys, serial numbering, statement id, printed legal names): each is bound by its record's hash only.",
	"L14 — the consumer's declarations (beneficiary, PPA, purpose, what its meter-quality reference refers to): bound by statement_hash, their content not on the ledger.",
	"L16 — that the party reading the consumption is independent of the consumer beyond its not being the consumer: the roster's record of who is not independent is not on the ledger.",
	"L17 — that a grid certificate's factor was the one the registry held when it minted, when a successor anchored before its ISSUED: the registry's recorded confirmation trails consensus.",
	"L18 — that the holder authorised a transfer or a retirement: TRANSFERRED and CANCELLED carry the platform key only, and the holder signatures that exist are made by the registry with keys it holds; who asked for the act is the registry's word.",
	"It cannot prove the registry database's present state, nor that no unrooted effect exists beyond the disclosures the chain carries.",
}
