// Package skipcheck is the test that keeps a walk from dropping what it cannot match (the class "identity from one
// field", W11.6's draw matched by its sequence alone): it parses a package's non-test sources and reports every
// comma-ok map lookup — `x, ok := m[k]` — whose miss is answered by a bare `continue`, with no line reported and nothing
// else done. Such a lookup silently drops the item it cannot place; a walk refuses it by name instead, or states why the
// miss is not a drop. Imported by tests only; it never reaches a verifier binary.
package skipcheck

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// SilentSkips is every comma-ok map lookup in the package in dir whose miss is a bare `continue`, as "file:line key",
// sorted. A file that does not parse is an error, never an empty answer.
func SilentSkips(dir string) ([]string, error) {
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
		ast.Inspect(af, func(n ast.Node) bool {
			blk, isBlk := n.(*ast.BlockStmt)
			if !isBlk {
				return true
			}
			for i, st := range blk.List {
				// `x, ok := m[k]` then `if !ok { continue }`, or the lookup in the if's own init.
				var ok string
				var key string
				iff, isIf := st.(*ast.IfStmt)
				if isIf && iff.Init != nil {
					ok, key = commaOK(iff.Init)
				} else if i+1 < len(blk.List) {
					if next, nIf := blk.List[i+1].(*ast.IfStmt); nIf {
						ok, key = commaOK(st)
						iff, isIf = next, true
					}
				}
				if ok == "" || !isIf || !negates(iff.Cond, ok) || !bareContinue(iff.Body) {
					continue
				}
				p := fset.Position(iff.Pos())
				out = append(out, filepath.Base(p.Filename)+":"+strconv.Itoa(p.Line)+" "+key)
			}
			return true
		})
	}
	sort.Strings(out)
	return out, nil
}

// commaOK answers the ok identifier and the map's rendering of a `x, ok := m[k]` statement, or "".
func commaOK(st ast.Stmt) (string, string) {
	as, isAs := st.(*ast.AssignStmt)
	if !isAs || len(as.Lhs) != 2 || len(as.Rhs) != 1 {
		return "", ""
	}
	ix, isIx := as.Rhs[0].(*ast.IndexExpr)
	id, isID := as.Lhs[1].(*ast.Ident)
	if !isIx || !isID || id.Name == "_" {
		return "", ""
	}
	return id.Name, render(ix.X)
}

func negates(cond ast.Expr, ok string) bool {
	u, isU := cond.(*ast.UnaryExpr)
	if !isU || u.Op != token.NOT {
		return false
	}
	id, isID := u.X.(*ast.Ident)
	return isID && id.Name == ok
}

func bareContinue(b *ast.BlockStmt) bool {
	if len(b.List) != 1 {
		return false
	}
	br, isBr := b.List[0].(*ast.BranchStmt)
	return isBr && br.Tok == token.CONTINUE
}

func render(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return render(x.X) + "." + x.Sel.Name
	case *ast.IndexExpr:
		return render(x.X) + "[…]"
	}
	return fmt.Sprintf("%T", e)
}

// Unlisted holds SilentSkips' hits to the misses a package keeps, by "file key" and count, each with its reason.
func Unlisted(hits []string, allow map[string]int) []string {
	got := map[string]int{}
	for _, x := range hits {
		file, rest, _ := strings.Cut(x, ":")
		_, key, _ := strings.Cut(rest, " ")
		got[file+" "+key]++
	}
	var out []string
	for k, n := range got {
		if allow[k] != n {
			out = append(out, fmt.Sprintf("%s: %d silent skip(s), %d kept", k, n, allow[k]))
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
