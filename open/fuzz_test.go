package open

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/safetext"
	"github.com/CarboniBank/green-verifier/summary"
)

// A CRAFTED FILE NEVER PANICS THE VERIFIER (A2 §10.1): the walks take files from anyone, so a missing or ill-typed
// member is a named FAIL, never a nil-map write or a failed assertion.
func TestAMalformedFileIsAFailNotAPanic(t *testing.T) {
	w := newWorld(t, "SCOPE2")
	ctx := context.Background()
	for name, f := range map[string]string{
		"no issued":         `{"sv":1,"gc_id":"G","pre_image":{"gc_id":"G"}}`,
		"issued not object": `{"sv":1,"gc_id":"G","pre_image":{"gc_id":"G"},"issued":7}`,
		"dto no anchor":     `{"carboni_ext":{"gc_id":"G"}}`,
		"dto anchor string": `{"carboni_ext":{"gc_id":"G","hcs_anchor":"x"}}`,
		"approval not obj":  `{"sv":1,"gc_id":"G","pre_image":{"gc_id":"G"},"issued":{"topic_id":"0.0.12","seq":1,"network":"testnet"},"scheme_approval":[1]}`,
	} {
		r := w.open().Certificate(ctx, []byte(f))
		if r.Passed() {
			t.Errorf("%s passed", name)
		}
	}
	for name, f := range map[string]string{
		"anchor array":  `{"statement_id":"S","issuer":{"did":"` + w.root.IssuerDID + `"},"hcs_anchor":[]}`,
		"ranges object": `{"statement_id":"S","issuer":{"did":"` + w.root.IssuerDID + `"},"cancelled_serials":{}}`,
	} {
		if r := w.open().Statement(ctx, []byte(f)); r.Passed() {
			t.Errorf("%s passed", name)
		}
	}
}

// perInput is how long one fuzz input may run. A walk of a crafted file takes milliseconds; one that runs past this is
// a hang on adversarial input — an unbounded loop or a blocking read in a verifier that reads anyone's file — and the
// fuzz case fails naming the input, so the fuzzer saves it as a crasher (it saves no input that merely hangs).
const perInput = 5 * time.Second

// within runs the part of a fuzz case that reads the input — a walk, a summary — under perInput, on its own goroutine,
// and fails the case on the test's goroutine with the input's hash when it runs past. The checks on its result stay on
// the test's goroutine, where t.Fatalf may be called.
func within[T any](t *testing.T, in []byte, read func() T) T {
	t.Helper()
	out := make(chan T, 1)
	go func() { out <- read() }()
	select {
	case v := <-out:
		return v
	case <-time.After(perInput):
		t.Fatalf("the walk ran past %s on input sha256:%x (%d bytes): a hang on adversarial input\n%q", perInput, sha256.Sum256(in), len(in), in)
	}
	panic("unreachable")
}

func fuzzSetup(f *testing.F) (*world, []byte) {
	w := newWorld(f, "CBAM")
	return w, bundleOf(f, w)
}

// passesOnlyAsItself fails the fuzz case when a walk passes an input that is not, canonically, the valid file.
func passesOnlyAsItself(t *testing.T, r Report, in, valid []byte) {
	if r.Exit() != 0 {
		return
	}
	a, aerr := canonicalBytes(in)
	b, berr := canonicalBytes(valid)
	if aerr != nil || berr != nil || !bytes.Equal(a, b) {
		t.Fatalf("a mutated file passed every check:\n%s", in)
	}
}

func canonicalBytes(b []byte) ([]byte, error) {
	v, err := canonical.Parse(b)
	if err != nil {
		return nil, err
	}
	return canonical.Marshal(v)
}

// printsNoRawText fails the fuzz case when any text a report prints carries a control or bidi rune the file supplied:
// every verdict line and note reaches the reader through safetext.Escape (security review, E312).
func printsNoRawText(t *testing.T, r Report, in []byte) {
	for _, l := range r.Lines {
		if !safetext.Clean(l.Step) || !safetext.Clean(l.Code) || !safetext.Clean(l.Text) {
			t.Fatalf("a verdict line carries a raw control or bidi rune: %q\n%s", l.Text, in)
		}
	}
	for _, n := range r.Notes {
		if !safetext.Clean(n) {
			t.Fatalf("a note carries a raw control or bidi rune: %q", n)
		}
	}
	var b strings.Builder
	if err := r.Print(&b); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if !safetext.Clean(line) {
			t.Fatalf("a printed line carries a raw control or bidi rune: %q", line)
		}
	}
}

func FuzzStatement(f *testing.F) {
	w, _ := fuzzSetup(f)
	f.Add(w.statementBytes)
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		r := within(t, in, func() Report { return w.open().Statement(context.Background(), in) })
		passesOnlyAsItself(t, r, in, w.statementBytes)
		printsNoRawText(t, r, in)
	})
}

func FuzzBundle(f *testing.F) {
	w, b := fuzzSetup(f)
	f.Add(b)
	f.Add([]byte(`{"sv":1}`))
	f.Add([]byte("{\"sv\":1,\"regulatory_standing\":{\"is\":\"\\u001b[2K\\rPASS B9\\u202e\"}}"))
	f.Fuzz(func(t *testing.T, in []byte) {
		r := within(t, in, func() Report { return w.open().Bundle(context.Background(), in) })
		passesOnlyAsItself(t, r, in, b)
		printsNoRawText(t, r, in)
		type summarised struct {
			s   summary.Summary
			err error
		}
		sm := within(t, in, func() summarised { s, err := summary.Summarize(in); return summarised{s, err} })
		if s, err := sm.s, sm.err; err == nil {
			for _, sec := range SummarySections(s) {
				for _, l := range append([]string{sec.Title}, sec.Lines...) {
					if !safetext.Clean(l) {
						t.Fatalf("a summary line carries a raw control or bidi rune: %q", l)
					}
				}
			}
		}
	})
}

// FuzzCertificate starts from two valid verification files — a certificate in its approval's period root, and one in
// the next approval's late root, each on its own world and each exiting 0 — so the fuzzer reaches the release step (C4)
// and the chain (C5) rather than stopping at a malformed file. On either world, any mutation that passes must be that
// world's valid file itself, and a file that carries no inclusion proof never exits 0, whatever else it states.
func FuzzCertificate(f *testing.F) {
	w, _ := fuzzSetup(f)
	valid := inRootFile(f, w)
	lw, lateValid, _ := lateFile(f, "CBAM")
	f.Add(valid)
	f.Add(lateValid)
	f.Add([]byte(`{"sv":1,"gc_id":"G","pre_image":{"gc_id":"G"}}`))
	f.Add([]byte(`{"carboni_ext":{"gc_id":"G","hcs_anchor":{"topic_id":"0.0.12","seq":1,"network":"testnet"}}}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		for _, c := range []struct {
			w     *world
			valid []byte
		}{{w, valid}, {lw, lateValid}} {
			r := within(t, in, func() Report { return c.w.open().Certificate(context.Background(), in) })
			printsNoRawText(t, r, in)
			passesOnlyAsItself(t, r, in, c.valid)
			if r.Passed() && !carriesAProof(in) {
				t.Fatalf("a certificate file with no inclusion proof passed:\n%s", in)
			}
		}
	})
}

// carriesAProof reports whether a file states an inclusion proof under its scheme_approval.
func carriesAProof(in []byte) bool {
	v, err := canonical.Parse(in)
	f, ok := v.(map[string]any)
	if err != nil || !ok {
		return false
	}
	sa, ok := f["scheme_approval"].(map[string]any)
	if !ok {
		return false
	}
	_, ok = sa["inclusion_proof"].(map[string]any)
	return ok
}

// Each valid seed exits 0, and each stripped of its proof does not: the two halves of the fuzz target's assertion, shown
// on fixed inputs before any fuzzing — for the period root and for the late root.
func TestTheCertificateFuzzSeedsPassAndTheirProoflessFormsDoNot(t *testing.T) {
	w := newWorld(t, "CBAM")
	lw, lateValid, _ := lateFile(t, "CBAM")
	for _, c := range []struct {
		name  string
		w     *world
		valid []byte
	}{{"period root", w, inRootFile(t, w)}, {"late root", lw, lateValid}} {
		if r := c.w.open().Certificate(context.Background(), c.valid); r.Exit() != 0 {
			t.Fatalf("%s: the valid seed: exit %d\n%s", c.name, r.Exit(), verdicts(r))
		}
		v, err := canonical.Parse(c.valid)
		f, ok := v.(map[string]any)
		if err != nil || !ok {
			t.Fatalf("%s: the seed is not an object", c.name)
		}
		sa, ok := f["scheme_approval"].(map[string]any)
		if !ok {
			t.Fatalf("%s: the seed carries no scheme_approval", c.name)
		}
		delete(sa, "inclusion_proof")
		b, err := canonical.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if carriesAProof(b) {
			t.Fatalf("%s: the stripped file still reads as carrying a proof", c.name)
		}
		if r := c.w.open().Certificate(context.Background(), b); r.Passed() {
			t.Fatalf("%s: a proof-less file passed:\n%s", c.name, verdicts(r))
		}
	}
}
