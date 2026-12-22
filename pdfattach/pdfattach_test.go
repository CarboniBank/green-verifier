package pdfattach

import (
	"bytes"
	"compress/zlib"
	"errors"
	"strconv"
	"testing"
)

func TestTheRegistrysAttachmentIsReadAndNothingElseIs(t *testing.T) {
	body := `{"sv":1}`
	pdf := []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n9 0 obj\n<</Type /EmbeddedFile /Subtype /application#2Fjson /Params <</Size 8>> /Length 8>>\nstream\n" +
		body + "\nendstream\nendobj\n%%EOF\n")
	got, err := Extract(pdf)
	if err != nil || string(got) != body {
		t.Fatalf("%q %v", got, err)
	}
	for name, bad := range map[string][]byte{
		"not a pdf":    []byte(body),
		"no file":      []byte("%PDF-1.7\n%%EOF"),
		"short":        []byte("%PDF-1.7\n9 0 obj\n<</Type /EmbeddedFile /Subtype /application#2Fjson /Params <</Size 8>> /Length 8>>\nstream\n{}"),
		"size differs": []byte("%PDF-1.7\n9 0 obj\n<</Type /EmbeddedFile /Subtype /application#2Fjson /Params <</Size 7>> /Length 8>>\nstream\n" + body + "\nendstream\nendobj\n"),
	} {
		if _, err := Extract(bad); err == nil {
			t.Errorf("%s: extracted", name)
		} else if name != "not a pdf" && !errors.Is(err, ErrNoAttachment) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// THE RECORD READS BACK EXACTLY, AND NOTHING ELSE DOES (A3 §6.4): the registry's Flate form inflated to its stated size;
// a stream that inflates to more or less, a size past the bound, a stream that is not zlib, and a PDF with none, refused.
func TestTheRecordReadsBackExactlyAndNothingElseDoes(t *testing.T) {
	rec := []byte(`{"sv":2,"statement_id":"S","certificates":[]}`)
	form := func(size int, stream []byte) []byte {
		return []byte("%PDF-1.7\n9 0 obj\n<</Type /EmbeddedFile /Subtype /application#2Fjson /Filter /FlateDecode /Params <</Size " +
			strconv.Itoa(size) + ">> /Length " + strconv.Itoa(len(stream)) + ">>\nstream\n" + string(stream) + "\nendstream\nendobj\n%%EOF\n")
	}
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	if _, err := w.Write(rec); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := ExtractRecord(form(len(rec), z.Bytes()))
	if err != nil || !bytes.Equal(got, rec) {
		t.Fatalf("%q %v", got, err)
	}
	for name, bad := range map[string][]byte{
		"inflates to more": form(len(rec)-1, z.Bytes()),
		"inflates to less": form(len(rec)+1, z.Bytes()),
		"past the bound":   form(MaxRecord+1, z.Bytes()),
		"not zlib":         form(len(rec), rec),
		"none":             []byte("%PDF-1.7\n%%EOF\n"),
	} {
		if _, err := ExtractRecord(bad); !errors.Is(err, ErrNoRecord) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
