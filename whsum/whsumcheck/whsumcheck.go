// Package whsumcheck is the test that keeps whsum the one way a verifier adds energy (A2 §10.1): it type-checks a
// package's non-test sources and reports every `+=` and every binary `+` whose operands are int64 — the type every Wh
// figure has here — so a bare sum cannot return unseen. Imported by tests only; it never reaches a verifier binary.
package whsumcheck

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// BareSums is every int64 `+=` and binary `+` in the package in dir, as "file:line", sorted. A package that does not
// type-check is an error, never an empty answer.
func BareSums(dir, pkg string) ([]string, error) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []*ast.File
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, n), nil, 0)
		if err != nil {
			return nil, err
		}
		if f.Name.Name == pkg {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no %s source in %s", pkg, dir)
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	if _, err := conf.Check(pkg, fset, files, info); err != nil {
		return nil, err
	}
	int64Of := func(e ast.Expr) bool {
		tv, ok := info.Types[e]
		return ok && tv.Value == nil && types.Identical(tv.Type, types.Typ[types.Int64])
	}
	var out []string
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				if x.Tok == token.ADD_ASSIGN && int64Of(x.Lhs[0]) {
					p := fset.Position(x.Pos())
					out = append(out, p.Filename+":"+itoa(p.Line))
				}
			case *ast.BinaryExpr:
				if x.Op == token.ADD && (int64Of(x.X) || int64Of(x.Y)) {
					p := fset.Position(x.Pos())
					out = append(out, p.Filename+":"+itoa(p.Line))
				}
			}
			return true
		})
	}
	sort.Strings(out)
	return out, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
