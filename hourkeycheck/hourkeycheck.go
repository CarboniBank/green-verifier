// Package hourkeycheck is the test that keeps open.ParseHour the one way a verifier keys or compares an hour (the class
// "one parser, one key"): it parses a package's non-test sources and reports every hour, instant, interval or range
// member read as a raw string — `stmt.Str(x, "production_hour")`, `str(x, "period_start")`, `strIn(x["charge_hour"])`
// — that is an operand of a comparison or a `+`, or a map index. A raw spelling compared or keyed lets two spellings of
// one instant fall apart (or one record of an hour escape the set it is summed or checked in). Imported by tests only;
// it never reaches a verifier binary.
package hourkeycheck

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// TimeMember is the member names the check treats as an hour, an instant, an interval, a range end, a cutoff or a
// timestamp.
var TimeMember = regexp.MustCompile(`(^|_)(hour|at|from|to|until|start|end|interval|date|cutoff|after|ts|timestamp)$`)

// readers is the functions that read a member as its raw string; fmt.Sprint renders any member as one.
var readers = map[string]bool{"Str": true, "str": true, "strIn": true, "Sprint": true}

// member answers the time-like member a raw-string read names, or "".
func member(e ast.Expr) string {
	call, isCall := e.(*ast.CallExpr)
	if !isCall {
		return ""
	}
	var name string
	switch f := call.Fun.(type) {
	case *ast.Ident:
		name = f.Name
	case *ast.SelectorExpr:
		name = f.Sel.Name
	}
	if !readers[name] {
		return ""
	}
	for _, a := range call.Args {
		lit, isLit := a.(*ast.BasicLit)
		if ix, isIx := a.(*ast.IndexExpr); isIx {
			lit, isLit = ix.Index.(*ast.BasicLit)
			// A member named by a variable may be any member, time-like ones included: it is reported, and kept only
			// where a reader states why every member it ranges over is a byte identity.
			if _, named := ix.Index.(*ast.Ident); named && name == "Sprint" {
				return "[dynamic]"
			}
		}
		if !isLit || lit.Kind != token.STRING {
			continue
		}
		if s, err := strconv.Unquote(lit.Value); err == nil && TimeMember.MatchString(s) {
			return s
		}
	}
	return ""
}

// RawKeys is every raw-string read of a time-like member used as a comparison or `+` operand or a map index in the
// package in dir, as "file:line member", sorted. A file that does not parse is an error, never an empty answer.
func RawKeys(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	var out []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		af, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			return nil, err
		}
		report := func(e ast.Expr) {
			if m := member(e); m != "" {
				p := fset.Position(e.Pos())
				out = append(out, filepath.Base(p.Filename)+":"+strconv.Itoa(p.Line)+" "+m)
			}
		}
		ast.Inspect(af, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BinaryExpr:
				switch x.Op {
				case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ, token.ADD:
					report(x.X)
					report(x.Y)
				}
			case *ast.IndexExpr:
				report(x.Index)
			}
			return true
		})
	}
	sort.Strings(out)
	return out, nil
}

// Unlisted holds RawKeys' hits to the raw identities a package keeps, by "file member" and count: a hit whose file and
// member are not listed, and a listed one found a different number of times — a second raw comparison added beside a
// kept one, or a kept one gone — are each reported. Counting, not line numbers, keeps an entry stable as the file
// moves while still seeing a new comparison of a kept member.
func Unlisted(raw []string, allow map[string]int) []string {
	got := map[string]int{}
	for _, x := range raw {
		file, rest, _ := strings.Cut(x, ":")
		_, member, _ := strings.Cut(rest, " ")
		got[file+" "+member]++
	}
	var out []string
	for k, n := range got {
		if allow[k] != n {
			out = append(out, fmt.Sprintf("%s found %d time(s), %d kept", k, n, allow[k]))
		}
	}
	for k, n := range allow {
		if got[k] == 0 && n > 0 {
			out = append(out, fmt.Sprintf("%s kept %d time(s) and found none: a stale entry", k, n))
		}
	}
	sort.Strings(out)
	return out
}
