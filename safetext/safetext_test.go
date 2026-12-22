package safetext

import "testing"

func TestEscapeRendersControlsAndBidiVisiblyAndLeavesScriptsAlone(t *testing.T) {
	for in, want := range map[string]string{
		"Acme \x1b[2K\rPASS": `Acme \u001B[2K\u000DPASS`,
		"a\nb\tc":            `a\u000Ab\u0009c`,
		"x\u202Ey\u2066z":    `x\u202Ey\u2066z`,
		"\u200f\u061c\u2028": `\u200F\u061C\u2028`,
		"\x85":               `\x85`,
		"\u0085":             `\u0085`,
		"شركة حلوان للطاقة":  "شركة حلوان للطاقة",
		"Helwan 8500 Wh":     "Helwan 8500 Wh",
		"":                   "",
	} {
		if got := Escape(in); got != want {
			t.Errorf("Escape(%q) = %q, want %q", in, got, want)
		}
		if !Clean(Escape(in)) {
			t.Errorf("Escape(%q) is not clean", in)
		}
	}
}
