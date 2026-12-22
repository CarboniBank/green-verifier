package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// THE PAGE TAKES A WITNESS FILE (A2 §10.1, decision-log E337): an optional upload of the reader's own
// TopicInfoQuery answers, handed to carboniVerify as its fourth argument, so a page run reaches a witnessed pass as the
// command line does. The upload is read as text and never sent anywhere: connect-src stays the mirrors.
func TestThePageTakesAnOptionalWitnessFile(t *testing.T) {
	b, err := os.ReadFile("page.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	if !regexp.MustCompile(`<input type="file" id="witness"[^>]*>`).MatchString(page) {
		t.Error("the page has no witness file input")
	}
	if !strings.Contains(page, "carboniVerify(rootText, new Uint8Array(await f.arrayBuffer()), \"\", witnessText)") {
		t.Error("the page does not hand the witness file to carboniVerify")
	}
	if !strings.Contains(page, "optional") {
		t.Error("the page does not say the witness file is optional")
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "open.RunPage(") {
		t.Error("the browser build does not run through open.RunPage, which reads the witness file")
	}
}
