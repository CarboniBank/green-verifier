package stmt

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

// THE HOURLY CSV IS THE SIGNED per_hour_match, ROW FOR ROW (A3 §6.4): each row the hour as signed and its two figures
// exactly; a document whose rows are not in that shape offers none.
func TestTheHourlyCSVIsTheSignedPerHourMatch(t *testing.T) {
	type row struct {
		Hour        string `json:"hour"`
		Consumption int64  `json:"consumption_wh"`
		Cancelled   int64  `json:"cancelled_wh"`
	}
	rows := []row{{"2026-07-01T00:00:00Z", 1000, 0}, {"2026-07-01T01:00:00Z", 1234567890123, 9200}}
	doc, err := json.Marshal(map[string]any{"statement_id": "S", "per_hour_match": rows})
	if err != nil {
		t.Fatal(err)
	}
	csv, ok := HourlyCSV(doc)
	lines := strings.Split(strings.TrimSuffix(csv, "\r\n"), "\r\n")
	if !ok || len(lines) != len(rows)+1 || lines[0] != "hour_utc,consumption_wh,cancelled_wh" {
		t.Fatalf("the CSV: %q %v", csv, ok)
	}
	for i, r := range rows {
		want := r.Hour + "," + strconv.FormatInt(r.Consumption, 10) + "," + strconv.FormatInt(r.Cancelled, 10)
		if lines[i+1] != want {
			t.Errorf("row %d: %q, want %q", i, lines[i+1], want)
		}
	}
	for _, bad := range []string{`{"per_hour_match":[{"hour":7,"consumption_wh":1,"cancelled_wh":0}]}`, `{"per_hour_match":[]}`, `[]`,
		`{"per_hour_match":[{"hour":"h","consumption_wh":1.5,"cancelled_wh":0}]}`} {
		if c, ok := HourlyCSV([]byte(bad)); ok {
			t.Errorf("%s offered a CSV: %q", bad, c)
		}
	}
	// Defence in depth: a cell whose trimmed start is a formula is written as text, whatever precedes it.
	for _, in := range []string{"=1+1", "\n=cmd", " =1+1", "\t@SUM(A1)"} {
		if c := cell(in); !strings.HasPrefix(strings.TrimPrefix(c, `"`), "'") {
			t.Errorf("cell(%q) = %q is not written as text", in, c)
		}
	}
}

// EVERY CELL IS CHECKED AGAINST ITS TYPE, NOT ONLY ITS FIRST CHARACTER (security finding): an hour that is not an RFC 3339
// instant — a planted "\n=cmd" among them — fails the export, naming the row, and no partial file is written.
func TestAMalformedHourFailsTheExportNamingTheRow(t *testing.T) {
	for _, hour := range []string{"\n=cmd", " =1+1", "=1+1", "2026-07-01 00:00", "2026-07-01T00:00:00Z\n=cmd"} {
		doc, err := json.Marshal(map[string]any{"per_hour_match": []any{
			map[string]any{"hour": "2026-07-01T00:00:00Z", "consumption_wh": 1, "cancelled_wh": 0},
			map[string]any{"hour": hour, "consumption_wh": 1, "cancelled_wh": 0}}})
		if err != nil {
			t.Fatal(err)
		}
		csv, ok := HourlyCSV(doc)
		if ok || csv != "" {
			t.Errorf("hour %q: exported %q", hour, csv)
		}
		if why := HourlyCSVRefusal(doc); !strings.Contains(why, "per_hour_match[1]") {
			t.Errorf("hour %q: the refusal does not name the row: %q", hour, why)
		}
	}
}
