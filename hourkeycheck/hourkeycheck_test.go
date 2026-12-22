package hourkeycheck

import (
	"os"
	"path/filepath"
	"testing"
)

// THE CHECK CAN FAIL: a source that keys and compares an hour as a raw string is reported, line by line; one that reads
// it through a parser, or only quotes it in a message, is not.
func TestTheCheckReportsARawHourKeyAndNothingElse(t *testing.T) {
	dir := t.TempDir()
	src := `package x

func Str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func f(p, q map[string]any, sums map[string]int64) bool {
	sums[Str(p, "charge_hour")+"|IMPORT"]++
	_ = sums[Str(q, "production_hour")]
	println("the hour", Str(p, "production_hour"))
	return Str(p, "production_hour") == Str(q, "discharge_hour") || Str(p, "gc_id") == "x"
}
`
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := RawKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"x.go:6 charge_hour", "x.go:7 production_hour", "x.go:9 discharge_hour", "x.go:9 production_hour"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "y.go"), []byte("package x\nfunc ("), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RawKeys(dir); err == nil {
		t.Fatal("a source that does not parse gave an answer")
	}
}

// THE CHECK SEES EVERY TIME-LIKE MEMBER AND EVERY RAW SPELLING (security review L6): a cutoff, a late_after bound and a
// ts compared raw; a member read through fmt.Sprint, by name or by a variable key; and a kept identity is held to its
// count, so a second raw comparison of an allowed member — or one fewer, a stale entry — is reported.
func TestTheCheckSeesEveryTimeMemberAndEverySpelling(t *testing.T) {
	dir := t.TempDir()
	src := `package x

import "fmt"

func Str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func f(p, q map[string]any, k string) bool {
	return Str(p, "snapshot_cutoff") == Str(q, "late_after") || Str(p, "ts") < "z" ||
		fmt.Sprint(p["commissioning_date"]) != "" || fmt.Sprint(p[k]) == fmt.Sprint(q[k])
}
`
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := RawKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"x.go:8 late_after", "x.go:8 snapshot_cutoff", "x.go:8 ts", "x.go:9 [dynamic]", "x.go:9 [dynamic]", "x.go:9 commissioning_date"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	allow := map[string]int{"x.go late_after": 1, "x.go snapshot_cutoff": 1, "x.go ts": 1, "x.go [dynamic]": 2, "x.go commissioning_date": 1}
	if bad := Unlisted(got, allow); len(bad) != 0 {
		t.Fatalf("every hit listed at its count: %v", bad)
	}
	allow["x.go [dynamic]"] = 1
	allow["x.go ts"] = 2
	delete(allow, "x.go late_after")
	if bad := Unlisted(got, allow); len(bad) != 3 {
		t.Fatalf("a second raw comparison, a stale count and an unlisted member: %v", bad)
	}
}
