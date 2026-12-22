package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// THE PRINTED RUN IS THE READER'S OWN (decision-log E312, C-J.2): the bundle has no registry PDF, so the page's print
// stylesheet is the reader-side report. A printed run carries the run's instant, the trust root's hash, the mirrors
// read, every verdict line, the summary and A2 §10.1's limits, and is headed as the reader's own run — never as a
// registry document. No PDF library: the browser's own Print.
func TestThePagePrintsTheRunAsTheReadersOwnReport(t *testing.T) {
	b, err := os.ReadFile("page.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	css := regexp.MustCompile(`(?s)@media print\s*\{(.*?)\n\}`).FindStringSubmatch(page)
	if css == nil {
		t.Fatal("the page has no print stylesheet")
	}
	// The inputs are not printed; the run is.
	for _, hidden := range []string{"fieldset", "#go", "#print"} {
		if !strings.Contains(css[1], hidden) {
			t.Errorf("the print stylesheet does not hide %s", hidden)
		}
	}
	head := regexp.MustCompile(`(?s)<header id="print-head"[^>]*>(.*?)</header>`).FindStringSubmatch(page)
	if head == nil {
		t.Fatal("the page has no print heading")
	}
	for _, words := range []string{"your own", "not a document the registry issued"} {
		if !strings.Contains(head[1], words) {
			t.Errorf("the print heading does not say %q: %s", words, head[1])
		}
	}
	// Each member the printed run must carry is written into the result from the run's own output.
	for _, member := range []string{"out.run_at", "out.trust_root_hash", "out.mirrors", "out.report.lines", "out.summary_sections", "out.limits"} {
		if !strings.Contains(page, member) {
			t.Errorf("the page never writes %s into the run it prints", member)
		}
	}
	// File-derived text is never parsed as markup, and every value sits in its own bidi isolate (security review, E312).
	if strings.Contains(page, "innerHTML") || strings.Contains(page, "insertAdjacentHTML") || strings.Contains(page, "outerHTML") {
		t.Error("the page parses text as markup")
	}
	if !regexp.MustCompile(`td, li[^{]*\{ unicode-bidi: isolate; \}`).MatchString(page) {
		t.Error("the page's verdict cells and summary items are not bidi isolates")
	}
	if !strings.Contains(page, "window.print()") {
		t.Error("the page offers no way to print the run")
	}
	// The page reads a statement PDF and nothing else as a PDF; it never offers a bundle PDF.
	if strings.Contains(strings.ToLower(page), "bundle pdf") || strings.Contains(page, "evidence-bundle.pdf") {
		t.Error("the page names a bundle PDF")
	}
}
