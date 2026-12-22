package open

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/CarboniBank/green-verifier/bundlefmt"
	"github.com/CarboniBank/green-verifier/canonical"
	"github.com/CarboniBank/green-verifier/merkle"
	"github.com/CarboniBank/green-verifier/nonce"
	"github.com/CarboniBank/green-verifier/stmt"
	"github.com/CarboniBank/green-verifier/whsum"
)

// cert is one certificate under walk: the holder's file, its frozen pre-image, its ISSUED, and what the steps establish
// from the ledger for the steps after them.
type cert struct {
	gc     string
	file   map[string]any
	pre    map[string]any
	issued event
	hour   time.Time
	ids    gcSegments
	dev    map[string]any // the device's DEVICE_REGISTERED, once W6 holds it
	params map[string]any // the covering rule set, once W5 holds it
	// supplementOf is a supplement's METER_CORRECTION, once W9 finds it (W15's lower bound).
	supplementOf *event
	// sources are the source_topic_a_seqs' heads, once W3 holds each to its signer (W4 reads their periods).
	sources       []aBatch
	sourcesWalked bool // W3 ran for this certificate (not a predecessor's or a storage certificate's walk)
	// pooled is a certificate assembled from a statement's verification record: its accreditation_acts are the record's
	// shared, de-duplicated pool, of which W12 takes the acts in force for this certificate's hour (A4 §4.1a).
	pooled bool
	// bundled is a storage certificate walked from an evidence bundle (A2 §11.2 `storage`): its inputs are the bundle's
	// storage_inputs nodes, held by B5, and a storage input has its own entry, so W11.7 does not walk them again.
	bundled bool
}

// gcSegments is a gc_id's parts (A1 `gc_id`): country, entity, facility, meter, fuel, hour, batch.
type gcSegments struct {
	country, entity, facility, meter, source, hour string
	ok                                             bool
}

var gcShape = regexp.MustCompile(`^(([A-Z]{2})-[0-9]+)-(F[0-9]+)-(M[0-9]+)-([A-Z_]+)-([0-9]{8}T[0-9]{2})-B[0-9]+$`)

func splitGC(gc string) gcSegments {
	m := gcShape.FindStringSubmatch(gc)
	if m == nil {
		return gcSegments{}
	}
	fac := m[1] + "-" + m[3]
	return gcSegments{country: m[2], entity: m[1], facility: fac, meter: fac + "-" + m[4], source: m[5], hour: m[6], ok: true}
}

// The pre-image's version this verifier reads (A2 §10.1 W2; ADR-009 `gc_batches` sv=2).
const preImageSV = 2

// echoes holds a W2 line: the ISSUED's echo equals the pre-image member for member (A2 §3.2) — the serials, the volume,
// the Matching key, the source readings and the codes the gc_id is built from. It answers "" or what differs.
func echoes(p, pre map[string]any, ids gcSegments) string {
	type pair struct {
		echo string
		got  any
		want any
	}
	sr := obj(p["source_readings"])
	var first any
	if a := arr(pre["source_topic_a_seqs"]); len(a) > 0 {
		first = a[0]
	}
	// A storage certificate's ISSUED carries no source readings: its discharge is its source, joined by `storage`
	// (A2 §3.2.1), and W11 reads the discharge's readings. Its readings echo is that null, and nothing else.
	readings := []pair{{"source_readings.topic_a_seq", sr["topic_a_seq"], first}, {"source_readings.meter_id", sr["meter_id"], ids.meter}}
	if isStorageGC(pre) {
		if p["source_readings"] != nil {
			return fmt.Sprintf("a storage certificate's ISSUED carries source_readings %v; its source is its discharge (A2 §3.2.1)", p["source_readings"])
		}
		readings = nil
	}
	for _, c := range append([]pair{
		{"serial_start", p["serial_start"], pre["serial_start"]}, {"serial_end", p["serial_end"], pre["serial_end"]},
		{"volume_wh", p["volume_wh"], pre["volume_wh"]}, {"technology", p["technology"], pre["technology"]},
		{"energy_source", p["energy_source"], pre["energy_source"]}, {"grid_zone", p["grid_zone"], pre["grid_zone_code"]},
		{"country_code", p["country_code"], pre["country_code"]}, {"production_hour", p["production_hour"], pre["production_hour"]},
		{"facility_id", p["facility_id"], ids.facility}, {"entity_id", p["entity_id"], ids.entity},
	}, readings...) {
		if fmt.Sprint(c.got) != fmt.Sprint(c.want) || c.got == nil {
			return fmt.Sprintf("the ISSUED echoes %s %v; the pre-image's is %v", c.echo, c.got, c.want)
		}
	}
	return ""
}

// identities is W2's own-identity half: the pre-image's version, its volume as its serial range, and its interval end one
// resolution after its hour. "" when they hold.
func identities(c *cert) string {
	if sv, ok := stmt.Int(c.pre, "sv"); !ok || sv != preImageSV {
		return fmt.Sprintf("the pre-image is at sv %v; this verifier reads sv %d, the current one, only", c.pre["sv"], preImageSV)
	}
	s, ok1 := stmt.Int(c.pre, "serial_start")
	e, ok2 := stmt.Int(c.pre, "serial_end")
	v, ok3 := stmt.Int(c.pre, "volume_wh")
	if n, span := whsum.Span(s, e); !ok1 || !ok2 || !ok3 || !span || v != n {
		return fmt.Sprintf("volume_wh %v is not serial_end − serial_start + 1 over [%v, %v]", c.pre["volume_wh"], c.pre["serial_start"], c.pre["serial_end"])
	}
	step, ok := resolution[stmt.Str(c.pre, "matching_resolution")]
	end, eok := instant(c.pre, "production_interval_end")
	if !ok || !eok || !end.Equal(c.hour.Add(step)) {
		return fmt.Sprintf("production_interval_end %q is not one %q interval after production_hour %s", stmt.Str(c.pre, "production_interval_end"),
			stmt.Str(c.pre, "matching_resolution"), c.hour.Format(time.RFC3339))
	}
	return ""
}

// resolution is each matching resolution's interval (A1 §1 `matching_resolution`).
var resolution = map[string]time.Duration{"hourly": time.Hour}

// readingID is a source reading's identifier, `{meter}@{YYYY-MM-DDTHH:MMZ}/{EXP|IMP}` (A1 `meter_readings.reading_id`).
var readingID = regexp.MustCompile(`^(.+)@([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}Z)/(EXP|IMP)$`)

// walkSegments is A2 §10.1 W4: the gc_id's segments against the pre-image, its echo and the device's registration — the
// country, the entity, facility and meter codes, the fuel (`energy_source`, never the device technology), the hour — and
// the source readings named by the gc_id's meter, in its hour, exporting — and the hour inside each source batch's signed
// period (step 4). That each batch is the operator's is W3's, and that its leaves measure the hour is W7 (a)'s.
func (w *World) walkSegments(r *Report, c *cert) {
	ids := c.ids
	from, to := readingID.FindStringSubmatch(stmt.Str(c.pre, "source_reading_from")), readingID.FindStringSubmatch(stmt.Str(c.pre, "source_reading_to"))
	at := func(m []string) (time.Time, bool) {
		if m == nil {
			return time.Time{}, false
		}
		t, err := time.Parse("2006-01-02T15:04Z", m[2])
		return t, err == nil
	}
	inHour := func(m []string) bool {
		t, ok := at(m)
		return ok && m[1] == ids.meter && m[3] == "EXP" && !t.Before(c.hour) && t.Before(c.hour.Add(time.Hour))
	}
	// The two readings ordered as instants, never as spellings.
	fromAt, _ := at(from)
	toAt, _ := at(to)
	switch {
	case !ids.ok:
		r.add("W4", Fail, "", "%s is not a gc_id of A1's shape {country}-{entity}-F{nn}-M{nn}-{fuel}-{YYYYMMDDTHH}-B{nn}", c.gc)
	case ids.country != stmt.Str(c.pre, "country_code"):
		r.add("W4", Fail, "", "the gc_id's country %s is not the pre-image's country_code %s", ids.country, stmt.Str(c.pre, "country_code"))
	case ids.source != stmt.Str(c.pre, "energy_source"):
		r.add("W4", Fail, "", "the gc_id's fuel segment %s is not the pre-image's energy_source %s", ids.source, stmt.Str(c.pre, "energy_source"))
	case ids.hour != c.hour.Format("20060102T15"):
		r.add("W4", Fail, "", "the gc_id's hour %s is not the pre-image's production_hour %s", ids.hour, c.hour.Format(time.RFC3339))
	case c.dev == nil:
		r.add("W4", r.restsOn("W6"), "", "the gc_id's codes are held to the device's registration (W6), which did not hold")
	case (stmt.Str(c.dev, "device_id") != ids.meter || stmt.Str(c.dev, "facility_id") != ids.facility || stmt.Str(c.dev, "entity_id") != ids.entity):
		r.add("W4", Fail, "", "the gc_id names meter %s of %s under %s; the device's DEVICE_REGISTERED is %s of %s under %s", ids.meter, ids.facility, ids.entity,
			stmt.Str(c.dev, "device_id"), stmt.Str(c.dev, "facility_id"), stmt.Str(c.dev, "entity_id"))
	case !inHour(from) || !inHour(to) || toAt.Before(fromAt):
		r.add("W4", Fail, "", "the source readings %s … %s are not %s's export readings inside the hour %s", stmt.Str(c.pre, "source_reading_from"),
			stmt.Str(c.pre, "source_reading_to"), ids.meter, c.hour.Format(time.RFC3339))
	case c.sourcesWalked && len(c.sources) != len(arr(c.pre["source_topic_a_seqs"])):
		r.add("W4", r.restsOn("W3"), "", "that the hour lies in each source batch's period is held to the batches W3 reads, which did not hold")
	default:
		var periods []string
		for _, b := range c.sources {
			if !b.h.PeriodStart.Before(c.hour.Add(time.Hour)) || !b.h.PeriodEnd.After(c.hour) {
				r.add("W4", Fail, "", "the source batch Topic A %d signs the period [%s, %s), which does not hold the hour %s", b.e.msg.Seq,
					b.h.PeriodStart.Format(time.RFC3339), b.h.PeriodEnd.Format(time.RFC3339), c.hour.Format(time.RFC3339))
				return
			}
			periods = append(periods, fmt.Sprintf("Topic A %d [%s, %s)", b.e.msg.Seq, b.h.PeriodStart.Format(time.RFC3339), b.h.PeriodEnd.Format(time.RFC3339)))
		}
		r.add("W4", Pass, "", "%s: its country %s, facility %s, meter %s, fuel %s and hour %s are the pre-image's and the device registration's; the pre-image's source_reading_from and source_reading_to name that meter's export intervals inside the hour; and the hour lies in each source batch's signed period (%s)",
			c.gc, ids.country, ids.facility, ids.meter, ids.source, c.hour.Format(time.RFC3339), strings.Join(periods, ", "))
	}
}

// walkRuleSet is A2 §10.1 W5: the POLICY_VERSION the file names covers the production hour among every version of the
// scheme on Topic D; its parts, one per family it names, merge to the rule set whose JCS hashes to params_hash; the
// certificate's rules_hash, matching_resolution, expires_at and policy_version_id are that version's; and its
// issuing_body_id is the account EG-ERA's anchored ACCOUNT_REGISTERED states. The rule set is returned for W12 and W15.
func (w *World) walkRuleSet(ctx context.Context, r *Report, c *cert) {
	rs := obj(c.file["rule_set"])
	pv, ok := w.pointed(ctx, r, pointerLine{"W5", "rule_set.policy_version", "D", "POLICY_VERSION"}, obj(rs["policy_version"]))
	if ok {
		c.params = w.ruleSet(ctx, r, c, pv, arr(rs["parts"]))
	}
	ib, ok := w.pointed(ctx, r, pointerLine{"W5", "issuing_body", "D", "ACCOUNT_REGISTERED"}, obj(c.file["issuing_body"]))
	if !ok {
		return
	}
	if stmt.Str(ib.payload, "entity_id") != "EG-ERA" || stmt.Str(ib.payload, "account_id") != stmt.Str(c.pre, "issuing_body_id") {
		r.add("W5", Fail, "", "issuing_body_id %s is not the account EG-ERA's ACCOUNT_REGISTERED at Topic D %d states (%s of %s)",
			stmt.Str(c.pre, "issuing_body_id"), ib.msg.Seq, stmt.Str(ib.payload, "account_id"), stmt.Str(ib.payload, "entity_id"))
		return
	}
	r.add("W5", Pass, "", "issuing_body_id %s is EG-ERA's account, anchored at Topic D %d", stmt.Str(c.pre, "issuing_body_id"), ib.msg.Seq)
}

func (w *World) ruleSet(ctx context.Context, r *Report, c *cert, pv event, parts []any) map[string]any {
	p := pv.payload
	scheme, version := stmt.Str(p, "scheme_id"), stmt.Str(p, "version")
	if scheme != w.Root.SchemeID {
		r.add("W5", Fail, "", "the POLICY_VERSION at Topic D %d is scheme %s's, not the trust root's %s", pv.msg.Seq, scheme, w.Root.SchemeID)
		return nil
	}
	from, ok := instant(p, "effective_from")
	if !ok || from.After(c.hour) {
		r.add("W5", Fail, "", "the POLICY_VERSION %s takes effect at %q, after the production hour %s", version, stmt.Str(p, "effective_from"), c.hour.Format(time.RFC3339))
		return nil
	}
	all, err := w.platformD(ctx, "POLICY_VERSION")
	if scanLine(r, "W5", "Topic D", err) {
		return nil
	}
	for _, o := range all {
		of, ok := instant(o.payload, "effective_from")
		if stmt.Str(o.payload, "scheme_id") == scheme && ok && of.After(from) && !of.After(c.hour) {
			r.add("W5", Fail, "", "the POLICY_VERSION %s the file names does not cover %s: version %s, Topic D %d, takes effect at %s, after it and not after the hour",
				version, c.hour.Format(time.RFC3339), stmt.Str(o.payload, "version"), o.msg.Seq, of.Format(time.RFC3339))
			return nil
		}
	}
	if n, err := nonce.Of("D", "POLICY_VERSION", stmt.Str(c.pre, "policy_version_id")); err != nil || n != pv.env.Nonce {
		r.add("W5", Fail, "", "policy_version_id %s is not the row of the covering version %s: its POLICY_VERSION's nonce is %s", stmt.Str(c.pre, "policy_version_id"), version, pv.env.Nonce)
		return nil
	}
	named := map[string]bool{}
	for _, f := range arr(p["parts"]) {
		if s, ok := f.(string); ok {
			named[s] = true
		}
	}
	if len(named) == 0 {
		r.add("W5", Fail, "", "the POLICY_VERSION %s names no part: a rule set stated by nothing judges nothing", version)
		return nil
	}
	params, seen := map[string]any{}, map[string]bool{}
	for i, x := range parts {
		pe, ok := w.pointed(ctx, r, pointerLine{"W5", fmt.Sprintf("rule_set.parts[%d]", i), "D", "POLICY_VERSION_PART"}, obj(x))
		if !ok {
			return nil
		}
		pp := pe.payload
		fam := stmt.Str(pp, "family")
		if stmt.Str(pp, "scheme_id") != scheme || stmt.Str(pp, "version") != version || stmt.Str(pp, "params_hash") != stmt.Str(p, "params_hash") || !named[fam] || seen[fam] {
			r.add("W5", Fail, "", "the part at Topic D %d (%s of %s %s) is not one of the families version %s names, once", pe.msg.Seq, fam, scheme, stmt.Str(pp, "version"), version)
			return nil
		}
		seen[fam] = true
		for k, v := range obj(pp["params"]) {
			if _, dup := params[k]; dup {
				r.add("W5", Fail, "", "the key %s is stated by two parts of version %s", k, version)
				return nil
			}
			params[k] = v
		}
	}
	var missing []string
	for f := range named {
		if !seen[f] {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		r.add("W5", Incomplete, "", "the file's rule_set carries no part for the families %v that version %s names: the holder's verification file carries them (A4 §4.1a)", missing, version)
		return nil
	}
	b, err := canonical.Marshal(params)
	sum := sha256.Sum256(b)
	if err != nil || "sha256:"+hex.EncodeToString(sum[:]) != stmt.Str(p, "params_hash") {
		r.add("W5", Fail, "", "version %s's parts do not merge to its params_hash %s", version, stmt.Str(p, "params_hash"))
		return nil
	}
	if why := mintedUnder(c, b, params); why != "" {
		r.add("W5", Fail, "", "the certificate was not minted under version %s: %s", version, why)
		return params
	}
	r.add("W5", Pass, "", "version %s (Topic D %d) covers %s; its %d parts merge to params_hash, and the certificate's rules_hash, matching_resolution, expires_at and policy_version_id are its",
		version, pv.msg.Seq, c.hour.Format(time.RFC3339), len(seen))
	return params
}

// mintedUnder holds the pre-image to the rule set: rules_hash = SHA-256(JCS(params) ‖ '|' ‖ rules_engine_build), the
// version's matching_resolution, and expires_at = production_hour + expiry_months, clamped to the month's last day.
func mintedUnder(c *cert, jcs []byte, params map[string]any) string {
	build := stmt.Str(c.pre, "rules_engine_build")
	want, err := bundlefmt.RulesHash(jcs, build)
	if err != nil || stmt.Str(c.pre, "rules_hash") != want {
		return fmt.Sprintf("rules_hash %s is not SHA-256(JCS(params) ‖ '|' ‖ %s) = %s", stmt.Str(c.pre, "rules_hash"), build, want)
	}
	if got, want := stmt.Str(c.pre, "matching_resolution"), stmt.Str(params, "matching_resolution"); got != want {
		return fmt.Sprintf("matching_resolution %q; the version states %q", got, want)
	}
	months, ok := stmt.Int(params, "expiry_months")
	if !ok {
		return "the version states no expiry_months"
	}
	if got, want := stmt.Str(c.pre, "expires_at"), addMonthsClamped(c.hour, int(months)).Format(time.RFC3339); got != want {
		return fmt.Sprintf("expires_at %s; production_hour + %d months is %s", got, months, want)
	}
	return ""
}

// addMonthsClamped is production_hour + n months, the day clamped to the target month's last (A1 `expires_at`).
func addMonthsClamped(t time.Time, n int) time.Time {
	t = t.UTC()
	y, m, d := t.Date()
	first := time.Date(y, m+time.Month(n), 1, t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
	if last := first.AddDate(0, 1, -1).Day(); d > last {
		d = last
	}
	return time.Date(first.Year(), first.Month(), d, t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
}

// The derivations A1 states from the device's echoed position and topology.
var meterPositions = map[string]bool{"CONNECTION_POINT": true, "SUBMETER_NET": true, "SUBMETER_GROSS": true}

var uuidShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var dissemination = map[string]string{"BEHIND_METER": "SELF_CONSUMED", "GRID_CONNECTED": "PUBLIC_GRID", "MICROGRID": "PRIVATE_GRID",
	"ISLAND": "PRIVATE_GRID", "OFF_GRID": "SELF_CONSUMED"}

// walkRegistration is A2 §10.1 W6: the device's DEVICE_REGISTERED and its facility's FACILITY_REGISTERED, each named by
// the nonce over the pre-image's row key, state the attributes the certificate froze; (f) an ordinary certificate's
// device is not storage; (h) the echoed position is not SUBMETER_GROSS; gross/net and dissemination follow from the echo.
func (w *World) walkRegistration(ctx context.Context, r *Report, c *cert) {
	dev, ok := w.pointed(ctx, r, pointerLine{"W6", "device_registered", "D", "DEVICE_REGISTERED"}, obj(c.file["device_registered"]))
	if ok {
		w.deviceHolds(r, c, dev)
	}
	fac, ok := w.pointed(ctx, r, pointerLine{"W6", "facility_registered", "D", "FACILITY_REGISTERED"}, obj(c.file["facility_registered"]))
	if !ok {
		return
	}
	fp := fac.payload
	n, err := nonce.Of("D", "FACILITY_REGISTERED", stmt.Str(c.pre, "facility_id"))
	switch {
	case err != nil || n != fac.env.Nonce:
		r.add("W6", Fail, "", "facility_id %s is not the facility the FACILITY_REGISTERED at Topic D %d registered: its nonce is %s", stmt.Str(c.pre, "facility_id"), fac.msg.Seq, fac.env.Nonce)
	case stmt.Str(fp, "facility_id") != c.ids.facility:
		r.add("W6", Fail, "", "the FACILITY_REGISTERED at Topic D %d is %s, not the gc_id's facility %s", fac.msg.Seq, stmt.Str(fp, "facility_id"), c.ids.facility)
	case stmt.Str(fp, "country_code") != stmt.Str(c.pre, "country_code"):
		r.add("W6", Fail, "", "country_code %s; the facility's FACILITY_REGISTERED states %s", stmt.Str(c.pre, "country_code"), stmt.Str(fp, "country_code"))
	default:
		r.add("W6", Pass, "", "facility %s, registered at Topic D %d, is the pre-image's facility_id, in %s", c.ids.facility, fac.msg.Seq, stmt.Str(fp, "country_code"))
	}
}

func (w *World) deviceHolds(r *Report, c *cert, dev event) {
	d := dev.payload
	n, err := nonce.Of("D", "DEVICE_REGISTERED", stmt.Str(c.pre, "device_id"))
	if err != nil || n != dev.env.Nonce || stmt.Str(d, "device_id") != c.ids.meter {
		r.add("W6", Fail, "", "device_id %s is not the device the DEVICE_REGISTERED at Topic D %d registered as %s (nonce %s), the gc_id's meter %s",
			stmt.Str(c.pre, "device_id"), dev.msg.Seq, stmt.Str(d, "device_id"), dev.env.Nonce, c.ids.meter)
		return
	}
	// A storage certificate carries its battery's zone and location and the production attributes its charge inherited
	// from the certificates retired to colour it (A3 §5, E224 (4)): those are held to its inputs at W11.7, not to the
	// battery's registration, which is a battery's. Its dissemination level is a fact about the discharge, derived from
	// the battery's own topology as an ordinary certificate's is (EECS C3.7.1 (a)(iv)), and held here.
	sgc := isStorageGC(c.pre)
	for _, m := range []struct{ name, echo string }{{"technology", "technology"}, {"device_capacity_w", "capacity_w"},
		{"grid_zone_code", "grid_zone_code"}, {"location_lat", "location_lat"}, {"location_lng", "location_lng"}} {
		if sgc && (m.name == "technology" || m.name == "device_capacity_w") {
			continue
		}
		if fmt.Sprint(c.pre[m.name]) != fmt.Sprint(d[m.echo]) || d[m.echo] == nil {
			r.add("W6", Fail, "", "%s %v; the device's DEVICE_REGISTERED at Topic D %d states %s %v", m.name, c.pre[m.name], dev.msg.Seq, m.echo, d[m.echo])
			return
		}
	}
	if day := stmt.Str(d, "commissioned_at"); !sgc && (len(day) < 10 || day[:10] != stmt.Str(c.pre, "commissioning_date")) {
		r.add("W6", Fail, "", "commissioning_date %s; the device's DEVICE_REGISTERED states commissioned_at %s", stmt.Str(c.pre, "commissioning_date"), day)
		return
	}
	// The echo is held to its closed domains (A1 devices): a connection point is a surrogate UUID, a position one of three
	// (null only for storage inside the fence), a topology one of five. An empty or unknown value judges nothing, so it
	// fails the step rather than letting (h), (i), (j) and the derived members pass over nothing.
	for _, k := range []string{"connection_point_id", "meter_position", "topology"} {
		if _, ok := d[k]; !ok {
			r.add("W6", Fail, "", "the DEVICE_REGISTERED at Topic D %d carries no %s, which A2 §3.4's echo states: (f), (h) and the derived members cannot be judged", dev.msg.Seq, k)
			return
		}
	}
	posV := d["meter_position"]
	switch {
	case !uuidShape.MatchString(stmt.Str(d, "connection_point_id")):
		r.add("W6", Fail, "", "the DEVICE_REGISTERED at Topic D %d echoes connection_point_id %v, not a connection point's surrogate id", dev.msg.Seq, d["connection_point_id"])
		return
	case (posV != nil || stmt.Str(d, "technology") != "STORAGE") && !meterPositions[stmt.Str(d, "meter_position")]:
		r.add("W6", Fail, "", "the DEVICE_REGISTERED at Topic D %d echoes meter_position %v, outside CONNECTION_POINT | SUBMETER_NET | SUBMETER_GROSS (null for storage only)", dev.msg.Seq, posV)
		return
	case dissemination[stmt.Str(d, "topology")] == "":
		r.add("W6", Fail, "", "the DEVICE_REGISTERED at Topic D %d echoes topology %v, outside A1's five", dev.msg.Seq, d["topology"])
		return
	}
	pos, storage := stmt.Str(d, "meter_position"), stmt.Str(d, "technology") == "STORAGE"
	isStorage, bok := c.pre["is_storage_gc"].(bool)
	if !bok {
		r.add("W6", Fail, "", "is_storage_gc %v is MALFORMED: not a boolean", c.pre["is_storage_gc"])
		return
	}
	gross := "NET"
	if pos == "SUBMETER_GROSS" && !isStorage {
		gross = "GROSS"
	}
	switch {
	case isStorage != storage:
		r.add("W6", Fail, "", "(f) is_storage_gc %v on a device registered as %s", isStorage, stmt.Str(d, "technology"))
	case pos == "SUBMETER_GROSS":
		r.add("W6", Fail, "", "(h) the device's echoed meter_position is SUBMETER_GROSS: a gross submeter issues nothing until the auxiliary rule applies")
	case stmt.Str(c.pre, "production_gross_net") != gross:
		r.add("W6", Fail, "", "production_gross_net %s; the echoed meter_position %q gives %s (A1)", stmt.Str(c.pre, "production_gross_net"), pos, gross)
	case stmt.Str(c.pre, "dissemination_level") != dissemination[stmt.Str(d, "topology")]:
		r.add("W6", Fail, "", "dissemination_level %s; the echoed topology %s gives %s (A1)", stmt.Str(c.pre, "dissemination_level"), stmt.Str(d, "topology"),
			dissemination[stmt.Str(d, "topology")])
	default:
		c.dev = d // held: the later steps read the echo only once it is
		r.add("W6", Pass, "", "%s's DEVICE_REGISTERED at Topic D %d states the frozen technology, capacity, commissioning date, zone and coordinates; (f) and (h) hold, and %s and %s follow from its position and topology",
			c.ids.meter, dev.msg.Seq, gross, stmt.Str(c.pre, "dissemination_level"))
	}
}

// clashes is BR-GC-04(i)'s disjointness: the meter at a connection point clashes with every device at it, and two
// devices neither of which is at the point — two submeters, or a submeter and a battery inside the fence — do not.
func clashes(a, b string) bool { return a == "CONNECTION_POINT" || b == "CONNECTION_POINT" }

// pointDevices is every device the ledger registers at a connection point, by the echo (A2 §3.4).
func (w *World) pointDevices(ctx context.Context, point string) ([]map[string]any, error) {
	regs, err := w.platformD(ctx, "DEVICE_REGISTERED")
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for _, e := range regs {
		if point != "" && stmt.Str(e.payload, "connection_point_id") == point {
			out = append(out, e.payload)
		}
	}
	return out, nil
}

// walkDisjoint is A2 §10.1 W7 (i): no device at the certificate's connection point whose reading this one's is not
// disjoint from certifies the same hour — over the point's devices the echo finds, and Topic B whole: a horizon (P7).
func (w *World) walkDisjoint(ctx context.Context, r *Report, c *cert) {
	if c.dev == nil {
		r.add("W7", r.restsOn("W6"), "", "(i) needs the device's registration (W6), which did not hold")
		return
	}
	point, pos := stmt.Str(c.dev, "connection_point_id"), stmt.Str(c.dev, "meter_position")
	devs, err := w.pointDevices(ctx, point)
	if scanLine(r, "W7", "Topic D", err) {
		return
	}
	self := false
	for _, d := range devs {
		self = self || stmt.Str(d, "device_id") == c.ids.meter
	}
	if point == "" || !self {
		r.add("W7", Fail, "", "(i) the scan of %s's connection point %q does not find the device itself: the point's device set is not established", c.ids.meter, point)
		return
	}
	clashing := map[string]bool{}
	for _, d := range devs {
		if m := stmt.Str(d, "device_id"); m != c.ids.meter && clashes(pos, stmt.Str(d, "meter_position")) {
			clashing[m] = true
		}
	}
	issued, err := w.platformB(ctx, "ISSUED")
	if scanLine(r, "W7", "Topic B", err) {
		return
	}
	for _, e := range issued {
		other := splitGC(stmt.Str(e.payload, "gc_id"))
		if !clashing[other.meter] {
			continue
		}
		// The other certificate's hour by the one parser: another spelling of the hour still clashes, and an hour that
		// is not one cannot be cleared of the clash.
		_, k, why := ParseHour(stmt.Str(e.payload, "production_hour"))
		if why != "" {
			r.add("W7", Fail, "", "(i) %s, at the same connection point and not disjoint from %s, states production_hour %s at Topic B %d: whether it certifies the same hour cannot be read",
				stmt.Str(e.payload, "gc_id"), c.ids.meter, why, e.msg.Seq)
			return
		}
		if k == hourKeyOf(c.hour) {
			r.add("W7", Fail, "", "(i) %s, at the same connection point and not disjoint from %s, certifies the same hour at Topic B %d: one hour's energy certified twice",
				stmt.Str(e.payload, "gc_id"), c.ids.meter, e.msg.Seq)
			return
		}
	}
	r.add("W7", Pass, "", "(i) none of the %d devices at %s's connection point that its reading is not disjoint from certifies %s, %s",
		len(clashing), c.ids.meter, c.hour.Format(time.RFC3339), w.horizon(ctx, w.Root.Topics["B"]))
}

// saltHex is an effect leaf's last field: its row's 256-bit salt, 64 lower-case hex (ADR-009, A2 §3.4).
var saltHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// correctionEffect is one `correction_effects` entry of the file (A4 §4.1a): the METER_CORRECTION's pointer, the hour's
// effect leaf, and its inclusion proof under the correction's effects_root.
func (w *World) walkCorrections(ctx context.Context, r *Report, c *cert) {
	all, err := w.platformD(ctx, "METER_CORRECTION")
	if scanLine(r, "W9", "Topic D", err) {
		return
	}
	var naming []event
	for _, e := range all {
		from, ok1 := instant(e.payload, "period_start")
		to, ok2 := instant(e.payload, "period_end")
		if stmt.Str(e.payload, "device_id") == c.ids.meter && stmt.Str(e.payload, "side") == "PRODUCTION" && ok1 && ok2 && !c.hour.Before(from) && c.hour.Before(to) {
			naming = append(naming, e)
		}
	}
	if id, ok := c.pre["correction_id"].(string); ok {
		w.walkSupplement(r, c, id, all)
	}
	carried := map[string]map[string]any{}
	for i, x := range arr(c.file["correction_effects"]) {
		e := obj(x)
		ev, ok := w.pointed(ctx, r, pointerLine{"W9", fmt.Sprintf("correction_effects[%d].correction", i), "D", "METER_CORRECTION"}, obj(e["correction"]))
		if !ok {
			return
		}
		carried[ev.msg.TopicID+fmt.Sprint(ev.msg.Seq)] = e
	}
	if c.file["correction_effects"] == nil {
		r.add("W9", Incomplete, "", "the file carries no correction_effects (A4 §4.1a): every correction naming the meter and hour needs its effect leaf")
		return
	}
	for _, e := range naming {
		key := e.msg.TopicID + fmt.Sprint(e.msg.Seq)
		x := carried[key]
		delete(carried, key)
		if x == nil {
			r.add("W9", Incomplete, "", "correction %s (Topic D %d) names %s over the hour; the file carries no effect leaf for it (correction_effects, A4 §4.1a)",
				stmt.Str(e.payload, "correction_id"), e.msg.Seq, c.ids.meter)
			continue
		}
		leaf := stmt.Str(x, "leaf")
		proof := obj(x["inclusion_proof"])
		idx, iok := stmt.Int(proof, "leaf_index")
		var sibs []string
		for _, s := range arr(proof["siblings"]) {
			if str, ok := s.(string); ok {
				sibs = append(sibs, str)
			}
		}
		count, cok := stmt.Int(e.payload, "affected_hour_count")
		f := strings.Split(leaf, "|")
		lh, herr := time.Parse(time.RFC3339, f[0])
		switch {
		case !iok || !cok || count < 1:
			r.add("W9", Fail, "", "correction %s's leaf_index or affected_hour_count is MALFORMED (absent, or no row)", stmt.Str(e.payload, "correction_id"))
		case len(f) != 8 || !saltHex.MatchString(f[7]) || herr != nil || !lh.Equal(c.hour):
			r.add("W9", Fail, "", "the effect leaf carried for correction %s is not a leaf of the hour %s: %q", stmt.Str(e.payload, "correction_id"), c.hour.Format(time.RFC3339), leaf)
		case !merkle.VerifyProof(leaf, int(count), merkle.Proof{LeafIndex: int(idx), Siblings: sibs}, stmt.Str(e.payload, "effects_root")):
			r.add("W9", Fail, "", "the effect leaf carried for correction %s does not reach its effects_root over %d rows", stmt.Str(e.payload, "correction_id"), count)
		default:
			r.add("W9", Pass, "", "correction %s (Topic D %d, %s %s) reaches the hour: its leaf %q is under its effects_root",
				stmt.Str(e.payload, "correction_id"), e.msg.Seq, stmt.Str(e.payload, "correction_type"), stmt.Str(e.payload, "side"), leaf)
		}
	}
	for range carried {
		r.add("W9", Fail, "", "the file carries an effect leaf for a correction that does not name %s over the hour", c.ids.meter)
		return
	}
	settled, err := w.platformD(ctx, "CORRECTION_SETTLED")
	if scanLine(r, "W9", "Topic D", err) {
		return
	}
	for _, e := range settled {
		if stmt.Str(e.payload, "gc_id") == c.gc {
			r.add("W9", Pass, "", "repaid %v Wh of correction %s's debt (Topic D %d)", e.payload["netted_wh"], stmt.Str(e.payload, "correction_id"), e.msg.Seq)
		}
	}
	if len(naming) == 0 {
		r.add("W9", Pass, "", "no production correction names %s over %s, %s", c.ids.meter, c.hour.Format(time.RFC3339), w.horizon(ctx, w.Root.Topics["D"]))
	}
}

// walkSupplement holds a supplement (`correction_id` set) to its correction: the METER_CORRECTION whose nonce is over that
// id — an UPWARD production act naming the meter, its span holding the hour, its evidence anchored (A2 §10 step 9).
func (w *World) walkSupplement(r *Report, c *cert, id string, all []event) {
	n, err := nonce.Of("D", "METER_CORRECTION", id)
	var hits []event
	for _, e := range all {
		if err == nil && e.env.Nonce == n {
			hits = append(hits, e)
		}
	}
	if len(hits) > 1 {
		r.add("W9", Fail, "", "correction_id %s names %d METER_CORRECTIONs on Topic D: one nonce, one act (A2 §2)", id, len(hits))
		return
	}
	if len(hits) == 1 {
		e := hits[0]
		p := e.payload
		from, fok := instant(p, "period_start")
		to, tok := instant(p, "period_end")
		switch {
		case !fok || !tok:
			r.add("W9", Fail, "", "the supplement's correction %s (Topic D %d) is MALFORMED: its span does not parse", id, e.msg.Seq)
		case stmt.Str(p, "side") != "PRODUCTION" || stmt.Str(p, "correction_type") != "UPWARD" || stmt.Str(p, "device_id") != c.ids.meter:
			r.add("W9", Fail, "", "the supplement's correction %s (Topic D %d) is %s %s on %s: a supplement is an UPWARD production correction of its own meter",
				id, e.msg.Seq, stmt.Str(p, "side"), stmt.Str(p, "correction_type"), stmt.Str(p, "device_id"))
		case c.hour.Before(from) || !c.hour.Before(to):
			r.add("W9", Fail, "", "the supplement's hour %s lies outside its correction %s's span [%s, %s)", c.hour.Format(time.RFC3339), id, from.Format(time.RFC3339), to.Format(time.RFC3339))
		case p["corrected_topic_a_seq"] == nil && p["evidence_hash"] == nil:
			r.add("W9", Fail, "", "the supplement's correction %s anchors no evidence: neither a corrected re-read nor an evidence_hash", id)
		default:
			r.add("W9", Pass, "", "a supplement of correction %s (Topic D %d): UPWARD on %s, its span holding the hour, its evidence anchored", id, e.msg.Seq, c.ids.meter)
		}
		c.supplementOf = &e
		return
	}
	r.add("W9", Fail, "", "correction_id %s names no METER_CORRECTION on Topic D: a supplement is minted only once its correction is anchored", id)
}
