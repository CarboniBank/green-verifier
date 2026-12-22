package open

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestTheREADMEStatesEveryFormatThisVersionReads holds README.md's "Formats this version reads" table to the source, in
// both directions: every constant of the module whose name ends in SV and whose value is a literal is a row naming its
// value, and every row names such a constant at its value. A format whose version moves, or one added, cannot leave
// the README stating another.
func TestTheREADMEStatesEveryFormatThisVersionReads(t *testing.T) {
	// The source: package.Name → value, for every `const …SV = <int literal>` outside tests.
	src := map[string]int{}
	fset := token.NewFileSet()
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "testdata" || d.Name() == "dist") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, spec := range g.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range vs.Names {
					if !strings.HasSuffix(name.Name, "SV") || i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.INT {
						continue // an alias of another constant, such as TopicASV = head.SV, is that constant's row
					}
					v, err := strconv.Atoi(lit.Value)
					if err != nil {
						t.Fatalf("%s: %s = %s: %v", path, name.Name, lit.Value, err)
					}
					src[f.Name.Name+"."+name.Name] = v
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(src) == 0 {
		t.Fatal("no sv constant found in the source: the walk did not see the module")
	}

	// The README: the rows of the table under its heading.
	b, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	start := strings.Index(text, "## Formats this version reads\n")
	if start < 0 {
		t.Fatal(`README.md has no "## Formats this version reads" section`)
	}
	section := text[start+1:]
	if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end]
	}
	row := regexp.MustCompile("(?m)^\\| [^|]+ \\| (\\d+) \\| `([A-Za-z]+\\.[A-Za-z]+)` \\|$")
	readme := map[string]int{}
	for _, m := range row.FindAllStringSubmatch(section, -1) {
		v, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("README.md: %s's sv %q: %v", m[2], m[1], err)
		}
		if _, dup := readme[m[2]]; dup {
			t.Errorf("README.md names %s twice", m[2])
		}
		readme[m[2]] = v
	}
	if len(readme) == 0 {
		t.Fatal("README.md's formats table has no row this test can read")
	}
	for name, v := range src {
		got, ok := readme[name]
		switch {
		case !ok:
			t.Errorf("the source declares %s = %d and README.md's formats table has no row for it", name, v)
		case got != v:
			t.Errorf("README.md states %s at sv %d; the source declares %d", name, got, v)
		}
	}
	for name := range readme {
		if _, ok := src[name]; !ok {
			t.Errorf("README.md's formats table names %s, which the source does not declare as a literal sv constant", name)
		}
	}
}
