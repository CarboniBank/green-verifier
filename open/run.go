package open

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/pdfattach"
	"github.com/CarboniBank/green-verifier/summary"
	"github.com/CarboniBank/green-verifier/trustroot"

	"github.com/CarboniBank/green-verifier/safetext"
)

// Output is one run as the CLI and the page show it: the build, the run's instant and the trust root first (A2 §10.1),
// then the input's kind, the verdicts, a bundle's summary, the limits and the exit status. A bundle's summary, laid out
// in SummarySections, is the bundle's human view: the registry renders none (decision-log E312), and a printed run is
// the reader's own record of what it checked and when.
type Output struct {
	Build         string   `json:"build"`
	RunAt         string   `json:"run_at"`
	TrustRootHash string   `json:"trust_root_hash"`
	Network       string   `json:"network"`
	ERACustody    string   `json:"era_custody"`
	Mirrors       []string `json:"mirrors"`
	// Witness names the stretches' end witness (A2 §10.1): the root's second mirror, the reader's TopicInfoQuery
	// answers, or none.
	Witness string           `json:"end_witness"`
	Kind    string           `json:"kind"`
	Report  Report           `json:"report"`
	Summary *summary.Summary `json:"summary,omitempty"`
	// SummarySections is Summary laid out in A4 §3.3's order, the lines the CLI prints and the page shows.
	SummarySections []Section `json:"summary_sections,omitempty"`
	Limits          []string  `json:"limits"`
	Exit            int       `json:"exit"`
	// Outcome names the exit status, and OnRecord counts the lines passing on the registry's record.
	Outcome  string `json:"outcome"`
	OnRecord int    `json:"on_record_lines"`
}

// Run verifies one file against a pinned root (its bytes) through the given mirror sources; with none it reads the
// root's own mirrors over HTTPS. kind is "statement", "bundle", "certificate" or "" to read it from the file. Every
// stretch is read from the first source and its end witnessed by witness, or, when witness is nil, by the second
// source; with neither, no stretch is witnessed (A2 §10.1). A root that will not parse is a refusal before any check.
func Run(ctx context.Context, build string, rootFile, file []byte, kind string, sources []mirror.Source, witness mirror.Witness) Output {
	return RunWithRecord(ctx, build, rootFile, file, nil, kind, sources, witness)
}

// RunWithRecord is Run with a statement's verification record (A4 §4.1a) supplied beside the statement. A statement PDF
// carries its own as its second attachment, read when none is supplied; a statement walked without one is INCOMPLETE at
// every step that reads it (A2 §10.1).
func RunWithRecord(ctx context.Context, build string, rootFile, file, record []byte, kind string, sources []mirror.Source, witness mirror.Witness) (out Output) {
	out = Output{Build: build, RunAt: clock().UTC().Format(time.RFC3339), Limits: Limits}
	root, err := trustroot.Parse(rootFile)
	if h, herr := root.Hash(); herr == nil {
		out.TrustRootHash = h
	}
	out.Network, out.ERACustody, out.Mirrors = root.Network, root.ERACustody, root.Mirrors
	if err != nil {
		code := CodeTrustRootMismatch
		if errors.Is(err, trustroot.ErrMock) {
			code = CodeTrustRootMock
		}
		out.Report.refuse(code, "the trust root: %v", err)
		out.Exit, out.Outcome, out.OnRecord = out.Report.Exit(), Outcome(out.Report.Exit()), out.Report.OnRecord()
		return out
	}
	if len(sources) == 0 {
		for _, m := range root.Mirrors {
			sources = append(sources, mirror.Client{Base: m})
		}
	}
	names := baseNames(sources, root.Mirrors)
	var src mirror.Source = mirror.Agreeing(sources)
	if len(sources) == 1 {
		src = sources[0]
	}
	// Which mirror is Hedera's is the list compiled into this verifier, never the root's word (A2 §10.1, E337).
	hederaHost := trustroot.Compiled(root.Network, names[0])
	if witness == nil && len(sources) > 1 {
		witness = mirror.MirrorWitness{Source: sources[1], Base: names[1]}
	}
	if witness == nil {
		witness = mirror.Unwitnessed{Base: names[0], Compiled: hederaHost}
	}
	out.Witness = witness.Name()
	w := &World{Root: root, Source: src, Pages: sources[0], Witness: witness, HederaHost: hederaHost, Record: record}
	defer func() { finish(&out, w, names[0], hederaHost) }()
	pdf := bytes.HasPrefix(file, []byte("%PDF-"))
	if pdf {
		// The statement's verification record rides beside the signed bytes as the PDF's second attachment (A3 §6.4); a
		// record the reader supplied is read instead. A PDF without one walks on, and each step it would serve is
		// INCOMPLETE, named.
		if w.Record == nil {
			if rec, rerr := pdfattach.ExtractRecord(file); rerr == nil {
				w.Record = rec
			}
		}
		if file, err = pdfattach.Extract(file); err != nil {
			out.Kind = "pdf"
			out.Report.add("P1", Fail, "", "%v", err)
			out.Exit, out.Outcome, out.OnRecord = out.Report.Exit(), Outcome(out.Report.Exit()), out.Report.OnRecord()
			return out
		}
	}
	if kind == "" {
		kind = kindOf(file)
	}
	if pdf && kind == "statement" {
		kind = "statement-pdf" // asked for as a statement: a PDF's statement is its attachment, the signed bytes
	}
	out.Kind = kind
	// A PDF is read only as a statement PDF, whose attachment is the statement's signed bytes (A3 §6.4). The evidence
	// bundle is one JSON document and the registry renders no PDF of it (A4 §3.3, decision-log E312), so a PDF carrying
	// one is not walked and no summary is printed from it: a summary beside a bundle in a PDF is nothing the registry
	// issued, and the verdicts must not lend it their weight.
	if pdf && kind != "statement-pdf" {
		out.Kind = "pdf"
		out.Report.add("P1", Fail, "", "a PDF is read only as a statement PDF; this one carries %s — check that file as its JSON", describe(kind))
		out.Exit, out.Outcome, out.OnRecord = out.Report.Exit(), Outcome(out.Report.Exit()), out.Report.OnRecord()
		return out
	}
	switch kind {
	case "bundle":
		out.Report = w.Bundle(ctx, file)
		if s, err := summary.Summarize(file); err == nil {
			out.Summary, out.SummarySections = &s, SummarySections(s)
		}
	case "certificate":
		out.Report = w.Certificate(ctx, file)
	case "statement":
		out.Report = w.Statement(ctx, file)
	case "statement-pdf":
		out.Report = w.StatementPDF(ctx, file)
	default:
		out.Report.add("I1", Fail, "", "the file is not a statement, an evidence bundle or a certificate")
	}
	out.Exit, out.Outcome, out.OnRecord = out.Report.Exit(), Outcome(out.Report.Exit()), out.Report.OnRecord()
	return out
}

// finish appends the run's mirror lines (A2 §10.1, decision-log E337) — which mirror the stretches were read from and
// what witnessed their ends, then any stretch Hedera's mirror served without running hashes — and recomputes the exit.
// A run that read no stretch prints none.
func finish(out *Output, w *World, base string, hederaHost bool) {
	if !w.readAny() || out.Report.Refused {
		return
	}
	switch _, unwitnessed := w.Witness.(mirror.Unwitnessed); {
	case !unwitnessed:
		out.Report.add("MIRROR", Pass, "", "the stretches were read from %s and their ends witnessed by %s", base, w.Witness.Name())
	case hederaHost && w.Root.Network == "mock":
		out.Report.add("MIRROR", Pass, "", "read from the mock worker's loopback mirror %s, which this demonstration build alone reads; no second source witnessed it — the mock's ledger is the registry's own, so nothing here rests on a network", base)
	case hederaHost:
		out.Report.add("MIRROR", Pass, "", "read from Hedera's public mirror %s; no second source witnessed it — what rests on a message being absent, or on order and time, rests on Hedera's operation of that mirror; a TopicInfoQuery witness file (--witness) witnesses it", base)
	default:
		out.Report.add("MIRROR", PassOnRecord, "", "read from %s, a mirror only the registry's trust root names and not one compiled into this verifier as Hedera's; no second source witnessed it, so the stretches rest on the registry's word — a TopicInfoQuery witness file (--witness) witnesses it", base)
	}
	for _, s := range w.nullHashStretches() {
		out.Report.add("MIRROR", Pass, "", "Hedera's mirror served no running hash for this stretch: topic %s from message %d to message %d passes on continuity and the compiled host; those running hashes are not recomputed", s.TopicID, s.NullHashFrom, s.End)
	}
	out.Exit, out.Outcome, out.OnRecord = out.Report.Exit(), Outcome(out.Report.Exit()), out.Report.OnRecord()
}

// baseNames are the base URLs the sources read, as the run names them: a source that states its own (a mirror client)
// by it, any other by the root's mirror in its place.
func baseNames(sources []mirror.Source, rootMirrors []string) []string {
	out := make([]string, len(sources))
	for i, s := range sources {
		named, isNamed := s.(interface{ BaseURL() string })
		switch {
		case isNamed && named.BaseURL() != "":
			out[i] = named.BaseURL()
		case i < len(rootMirrors):
			out[i] = rootMirrors[i]
		default:
			out[i] = fmt.Sprintf("mirror %d", i+1)
		}
	}
	return out
}

// clock is the run's instant, printed with it; a variable so a test can fix it.
var clock = time.Now

// describe names a kind of input in a refusal.
func describe(kind string) string {
	switch kind {
	case "bundle":
		return "an evidence bundle (the bundle is served as JSON only)"
	case "certificate":
		return "a certificate"
	}
	return "no statement"
}

// kindOf reads the input's kind from its members.
func kindOf(file []byte) string {
	v, err := canonical.Parse(file)
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		return ""
	}
	switch {
	case m["bundle_hash"] != nil && m["regulatory_standing"] != nil:
		return "bundle"
	case m["carboni_ext"] != nil || (m["pre_image"] != nil && m["gc_id"] != nil):
		return "certificate"
	case m["statement_id"] != nil && m["hcs_anchor"] != nil:
		return "statement"
	case m["statement_id"] != nil:
		return "statement-pdf" // a PDF's attachment: the hashed bytes, no anchor
	}
	return ""
}

// Print writes a run as the CLI prints it.
func (o Output) Print(w io.Writer) error {
	var b strings.Builder
	e := safetext.Escape
	fmt.Fprintf(&b, "carboni-verify %s, run at %s — your own run of the open verifier, not a document the registry issued\n", e(o.Build), e(o.RunAt))
	fmt.Fprintf(&b, "trust root %s (network %s, era_custody %s)\n", e(o.TrustRootHash), e(o.Network), e(o.ERACustody))
	fmt.Fprintf(&b, "mirrors %s\n", e(strings.Join(o.Mirrors, ", ")))
	fmt.Fprintf(&b, "end witness %s\n", e(o.Witness))
	fmt.Fprintf(&b, "input %s\n\n", e(o.Kind))
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	if err := o.Report.Print(w); err != nil {
		return err
	}
	b.Reset()
	if len(o.SummarySections) > 0 {
		fmt.Fprintf(&b, "\nsummary — the bundle's own signed members, restated; the verdicts above say which were held to the ledger\n")
		for _, sec := range o.SummarySections {
			fmt.Fprintf(&b, "  %s\n", e(sec.Title))
			for _, l := range sec.Lines {
				fmt.Fprintf(&b, "    %s\n", e(l))
			}
		}
	}
	fmt.Fprintf(&b, "\nwhat this cannot prove:\n")
	for _, l := range o.Limits {
		fmt.Fprintf(&b, "  - %s\n", e(l))
	}
	fmt.Fprintf(&b, "\noutcome %s — %d line(s) on the registry's record\nexit %d\n", e(o.Outcome), o.OnRecord, o.Exit)
	_, err := io.WriteString(w, b.String())
	return err
}

// RunPage is the browser page's run (A2 §10.1): Run on the root's own mirrors, with the reader's optional witness
// file — its text, "" when none was given — read exactly as the command line's --witness reads it. A witness file that
// does not parse is a refusal naming it, never a silent unwitnessed run.
func RunPage(ctx context.Context, build string, rootFile, file []byte, kind, witnessText string) Output {
	return runPage(ctx, build, rootFile, file, kind, witnessText, nil)
}

func runPage(ctx context.Context, build string, rootFile, file []byte, kind, witnessText string, sources []mirror.Source) Output {
	var witness mirror.Witness
	if strings.TrimSpace(witnessText) != "" {
		points, err := mirror.ParsePoints([]byte(witnessText))
		if err != nil {
			out := Output{Build: build, RunAt: clock().UTC().Format(time.RFC3339), Limits: Limits}
			out.Report.refuse("", "the witness file: %v", err)
			out.Exit, out.Outcome, out.OnRecord = out.Report.Exit(), Outcome(out.Report.Exit()), out.Report.OnRecord()
			return out
		}
		witness = points
	}
	return Run(ctx, build, rootFile, file, kind, sources, witness)
}
