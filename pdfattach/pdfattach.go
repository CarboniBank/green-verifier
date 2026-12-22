// Package pdfattach reads the signed JSON a registry PDF carries (A3 §6.4, A4 §3.3): the one unfiltered embedded file
// the registry's own incremental writer appends to the browser's print. It reads that exact form and nothing else — it
// is not a PDF parser — so a file it cannot read is refused, never guessed at. What it returns is verified as any file
// is: the JSON carries its own hashes and the mirror its anchors.
package pdfattach

import (
	"bytes"
	"compress/zlib"
	"errors"
	"io"
	"regexp"
	"strconv"
)

// embedded is the registry writer's embedded-file object header, its length the stream's.
var embedded = regexp.MustCompile(`(?m)^\d+ 0 obj\n<</Type /EmbeddedFile /Subtype /application#2Fjson /Params <</Size (\d+)>> /Length (\d+)>>\nstream\n`)

// ErrNoAttachment is a PDF that carries no attachment in the registry writer's form.
var ErrNoAttachment = errors.New("the PDF carries no attachment in the registry's form")

// Extract returns the first attached JSON in the registry writer's form: the registry's own revision, appended
// directly after the print. A later revision a holder's tool added cannot replace it.
func Extract(pdf []byte) ([]byte, error) {
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		return nil, errors.New("the file is not a PDF")
	}
	m := embedded.FindSubmatchIndex(pdf)
	if m == nil {
		return nil, ErrNoAttachment
	}
	size, err1 := strconv.Atoi(string(pdf[m[2]:m[3]]))
	n, err2 := strconv.Atoi(string(pdf[m[4]:m[5]]))
	start := m[1]
	if err1 != nil || err2 != nil || size != n || n <= 0 || start+n > len(pdf) ||
		!bytes.HasPrefix(pdf[start+n:], []byte("\nendstream\nendobj\n")) {
		return nil, ErrNoAttachment
	}
	return pdf[start : start+n], nil
}

// recordObject is the registry writer's second embedded file, the statement's verification record (A4 §4.1a): its
// inflated size and its compressed stream's length.
var recordObject = regexp.MustCompile(`(?m)^\d+ 0 obj\n<</Type /EmbeddedFile /Subtype /application#2Fjson /Filter /FlateDecode /Params <</Size (\d+)>> /Length (\d+)>>\nstream\n`)

// MaxRecord bounds the inflated record a reader accepts: above the record at the range ceiling (A3 §6.1's 82,000 ranges at
// about 2.5 KB each), so a stream that inflates past it is refused, never inflated without bound.
const MaxRecord = 512 << 20

// ErrNoRecord is a PDF that carries no verification record in the registry's form.
var ErrNoRecord = errors.New("the PDF carries no verification record in the registry's form")

// ExtractRecord returns the statement's verification record the registry's writer attaches beside the signed bytes
// (A3 §6.4): the first Flate-compressed embedded file in its form, inflated to exactly the size its dictionary states —
// no byte more, no byte less, and never past MaxRecord.
func ExtractRecord(pdf []byte) ([]byte, error) {
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		return nil, errors.New("the file is not a PDF")
	}
	m := recordObject.FindSubmatchIndex(pdf)
	if m == nil {
		return nil, ErrNoRecord
	}
	size, err1 := strconv.Atoi(string(pdf[m[2]:m[3]]))
	n, err2 := strconv.Atoi(string(pdf[m[4]:m[5]]))
	start := m[1]
	if err1 != nil || err2 != nil || size <= 0 || size > MaxRecord || n <= 0 || start+n > len(pdf) ||
		!bytes.HasPrefix(pdf[start+n:], []byte("\nendstream\nendobj\n")) {
		return nil, ErrNoRecord
	}
	z, err := zlib.NewReader(bytes.NewReader(pdf[start : start+n]))
	if err != nil {
		return nil, ErrNoRecord
	}
	out := make([]byte, size)
	if _, err := io.ReadFull(z, out); err != nil {
		return nil, ErrNoRecord
	}
	if k, err := z.Read(make([]byte, 1)); k != 0 || err != io.EOF {
		return nil, ErrNoRecord
	}
	return out, nil
}
