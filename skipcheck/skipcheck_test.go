package skipcheck

import (
	"os"
	"path/filepath"
	"testing"
)

// THE CHECK CAN FAIL: a comma-ok lookup whose miss is a bare continue is reported, in either spelling; one whose miss
// reports a line, or returns, is not.
func TestTheCheckReportsASilentSkipAndNothingElse(t *testing.T) {
	dir := t.TempDir()
	src := `package x

func f(m map[int]string, xs []int, r func(string)) {
	for _, x := range xs {
		v, ok := m[x]
		if !ok {
			continue
		}
		if w, in := m[x+1]; !in {
			continue
		} else {
			_ = w
		}
		if _, found := m[x+2]; !found {
			r("refused by name")
			continue
		}
		_ = v
	}
}
`
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := SilentSkips(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "x.go:6 m" || got[1] != "x.go:9 m" {
		t.Fatalf("got %v, want the two bare skips", got)
	}
	if bad := Unlisted(got, map[string]int{"x.go m": 2}); len(bad) != 0 {
		t.Fatalf("both kept: %v", bad)
	}
	if bad := Unlisted(got, map[string]int{"x.go m": 1}); len(bad) != 1 {
		t.Fatalf("a second skip beside a kept one: %v", bad)
	}
	if err := os.WriteFile(filepath.Join(dir, "y.go"), []byte("package x\nfunc ("), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SilentSkips(dir); err == nil {
		t.Fatal("a source that does not parse gave an answer")
	}
}
