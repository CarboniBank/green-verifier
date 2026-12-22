package stmt

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/canonical"
)

// HourlyCSVLabel is the CSV's label wherever it is offered (A3 §6.4): it is read from the signed statement, and is not
// the statement.
const HourlyCSVLabel = "derived from the signed record, not authoritative"

// rfc3339 is the closed form an hour takes in the signed record: an RFC 3339 instant, nothing before or after it.
var rfc3339 = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$`)

// HourlyCSV is a statement's hourly rows as CSV (A3 §6.4): a header, then one row per `per_hour_match` entry in the
// signed document's order — its hour as signed and its two figures exactly as signed. EVERY CELL IS HELD TO ITS TYPE
// before anything is written: the hour an RFC 3339 instant, the figures integers. A row that is not is a malformed signed
// record, and the export fails whole (HourlyCSVRefusal names the row) — no partial file. A cell a spreadsheet would run as
// a formula is also written as text, as defence in depth, judged on its trimmed text.
func HourlyCSV(doc []byte) (csv string, ok bool) {
	csv, why := hourlyCSV(doc)
	return csv, why == ""
}

// HourlyCSVRefusal is why a document offers no hourly CSV, naming the row; "" when it does.
func HourlyCSVRefusal(doc []byte) string {
	_, why := hourlyCSV(doc)
	return why
}

func hourlyCSV(doc []byte) (string, string) {
	v, err := canonical.Parse(doc)
	d, isObj := v.(map[string]any)
	if err != nil || !isObj {
		return "", "the statement is not a JSON object"
	}
	rows, isList := d["per_hour_match"].([]any)
	if !isList || len(rows) == 0 {
		return "", "the statement carries no per_hour_match rows"
	}
	var b strings.Builder
	b.WriteString("hour_utc,consumption_wh,cancelled_wh\r\n")
	for i, x := range rows {
		r, isRow := x.(map[string]any)
		hour, hok := r["hour"].(string)
		cw, cok := Int(r, "consumption_wh")
		xw, xok := Int(r, "cancelled_wh")
		switch {
		case !isRow:
			return "", fmt.Sprintf("per_hour_match[%d] is not an object", i)
		case !hok || !rfc3339.MatchString(hour):
			return "", fmt.Sprintf("per_hour_match[%d]'s hour is not an RFC 3339 instant", i)
		case !validInstant(hour):
			return "", fmt.Sprintf("per_hour_match[%d]'s hour is not a real instant", i)
		case !cok || !xok:
			return "", fmt.Sprintf("per_hour_match[%d]'s consumption_wh or cancelled_wh is not an integer", i)
		}
		b.WriteString(cell(hour) + "," + fmt.Sprint(cw) + "," + fmt.Sprint(xw) + "\r\n")
	}
	return b.String(), ""
}

func validInstant(s string) bool {
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
}

// cell writes text as one CSV cell: RFC 4180 quoting, and text whose trimmed start a spreadsheet would run as a formula
// written as text. The callers have already held each cell to its type; this is defence in depth.
func cell(s string) string {
	if t := strings.TrimLeft(s, " \t\r\n"); t != "" && strings.ContainsAny(t[:1], "=+-@") || s != strings.TrimLeft(s, " \t\r\n") {
		s = "'" + s
	}
	if strings.ContainsAny(s, "\",\r\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}
