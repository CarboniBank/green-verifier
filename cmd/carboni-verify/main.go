// Command carboni-verify is the open verifier's CLI (A2 §10.1): it checks a statement (its JSON, or the registry's
// statement PDF carrying it), an evidence bundle or a certificate (each its JSON) from the file, a public Hedera mirror
// and a pinned trust root, and sends nothing to the registry. It prints its build and the root's hash first, the limits of what it proves
// last, and exits 0 (every line PASS), 1 (any FAIL, INCOMPLETE or a refusal), 2 (UNVERIFIABLE or UNDETERMINED, no
// FAIL) or 3 (a PASS_ON_RECORD and nothing worse). Every stretch's end is witnessed by the root's second mirror, or by
// --witness: the reader's own TopicInfoQuery answers.
//
//	carboni-verify --trust-root <file> [--mirror <url>]... [--witness <file>] [--json] [--record <file>] [statement|bundle|certificate] <file>
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/mirror"
	"github.com/CarboniBank/green-verifier/open"
	"github.com/CarboniBank/green-verifier/trustroot"
)

// Build names this binary's build, set at link time (-ldflags "-X main.Build=<commit>"); an unstamped build says so.
var Build = "unstamped"

type mirrors []string

func (m *mirrors) String() string     { return strings.Join(*m, ",") }
func (m *mirrors) Set(v string) error { *m = append(*m, v); return nil }

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("carboni-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rootPath := fs.String("trust-root", "", "the deployment's trust root file (A2 §10.1); required")
	var ms mirrors
	fs.Var(&ms, "mirror", "a mirror base URL to read instead of the root's; repeat to require agreement")
	witnessPath := fs.String("witness", "", "a file of each topic's sequence number and running hash from your own TopicInfoQuery, "+
		"the stretches' end witness where the root names one mirror (A2 §10.1)")
	asJSON := fs.Bool("json", false, "print the run as JSON")
	recordPath := fs.String("record", "", "a statement's verification record (A4 §4.1a), in place of the one a statement PDF carries; a statement walked without one is INCOMPLETE at each step that reads it")
	timeout := fs.Duration("timeout", 10*time.Minute, "the whole run's deadline")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	rest := fs.Args()
	kind := ""
	if len(rest) == 2 {
		kind, rest = rest[0], rest[1:]
		if kind != "statement" && kind != "bundle" && kind != "certificate" {
			fmt.Fprintf(stderr, "carboni-verify: unknown input kind %q (statement, bundle or certificate)\n", kind) //nolint:errcheck // stderr
			return 1
		}
	}
	if *rootPath == "" || len(rest) != 1 {
		fmt.Fprintln(stderr, "usage: carboni-verify --trust-root <file> [--mirror <url>]... [--witness <file>] [--json] [--record <file>] [statement|bundle|certificate] <file>") //nolint:errcheck // stderr
		return 1
	}
	rootFile, err := os.ReadFile(*rootPath)
	if err != nil {
		fmt.Fprintf(stderr, "carboni-verify: %v\n", err) //nolint:errcheck // stderr
		return 1
	}
	file, err := os.ReadFile(rest[0])
	if err != nil {
		fmt.Fprintf(stderr, "carboni-verify: %v\n", err) //nolint:errcheck // stderr
		return 1
	}
	var record []byte
	if *recordPath != "" {
		if record, err = os.ReadFile(*recordPath); err != nil {
			fmt.Fprintf(stderr, "carboni-verify: %v\n", err) //nolint:errcheck // stderr
			return 1
		}
	}
	var witness mirror.Witness
	if *witnessPath != "" {
		b, err := os.ReadFile(*witnessPath)
		if err != nil {
			fmt.Fprintf(stderr, "carboni-verify: %v\n", err) //nolint:errcheck // stderr
			return 1
		}
		points, err := mirror.ParsePoints(b)
		if err != nil {
			fmt.Fprintf(stderr, "carboni-verify: --witness: %v\n", err) //nolint:errcheck // stderr
			return 1
		}
		witness = points
	}
	root, rerr := trustroot.Parse(rootFile)
	var sources []mirror.Source
	seen := map[string]bool{}
	for _, m := range ms {
		// A local node's root reads its loopback mirror; so does the demonstration build on any root, for the fault proxy
		// that stands on loopback in front of a network's mirror. The shipped build holds --mirror to the root's rule.
		if err := trustroot.CheckMirror(m, trustroot.DemoBuild || (rerr == nil && root.Network == "local")); err != nil {
			fmt.Fprintf(stderr, "carboni-verify: --mirror: %v\n", err) //nolint:errcheck // stderr
			return 1
		}
		if id := trustroot.MirrorIdentity(m); seen[id] {
			fmt.Fprintf(stderr, "carboni-verify: --mirror names %s twice; a mirror is not its own witness\n", id) //nolint:errcheck // stderr
			return 1
		} else {
			seen[id] = true
		}
		sources = append(sources, mirror.Client{Base: strings.TrimRight(m, "/")})
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	out := open.RunWithRecord(ctx, Build, rootFile, file, record, kind, sources, witness)
	if len(ms) > 0 {
		out.Mirrors = ms
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return 1
		}
		return out.Exit
	}
	if err := out.Print(stdout); err != nil {
		return 1
	}
	return out.Exit
}
