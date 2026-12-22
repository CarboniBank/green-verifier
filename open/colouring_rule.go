package open

import (
	"fmt"
	"strings"

	"github.com/CarboniBank/green-verifier/stmt"
)

// THE COLOURING RULE ON THE LEDGER (BR-STR-03, BR-STR-04; A3 §5 colouring step 2; A2 §3.2.1, §10.1 W11.7). One home,
// read by both walks: the open verifier's W11.7 and step E6 of the registry's own check of a bundle.
//
//   - The floor: a charge's SCR_COLOURED states input_wh_total ≥ energy_in_wh — the retired volume covers the charge,
//     the excess forfeited.
//   - Each input certificate is of the charge's hour: its production_hour is the SCR's charge_hour, both read by the one
//     strict hour parser.
//   - Each input shares the battery's zone: its grid_zone_code is the battery's, which its DEVICE_REGISTERED states. The
//     zone is judged by equality, exact while the scheme has one zone, as S6c judges a statement's (A2 §10.1; roadmap,
//     *The zone tree on the ledger*).
//   - The matching type names the provenance: GRID_ZONE is a `source = "grid"` charge; SAME_SITE is a behind-the-meter
//     charge whose `source` is `facility:{device_id}`, and each of its inputs is that device's own SELF_CONSUMED
//     certificate — the pre-image's device_id the one the source names, its meter the battery's registered
//     btm_source_device_id, its dissemination level SELF_CONSUMED (BR-STR-04, `trg_btm_colouring_input`).

// ColouringFloor answers "" when the SCR_COLOURED's retired volume covers its charge, or why not.
func ColouringFloor(scr map[string]any) string {
	in, iok := stmt.Int(scr, "energy_in_wh")
	total, tok := stmt.Int(scr, "input_wh_total")
	switch {
	case !iok || !tok:
		return fmt.Sprintf("charge %s states no integer energy_in_wh and input_wh_total", stmt.Str(scr, "scr_id"))
	case total < in:
		return fmt.Sprintf("BR-STR-03: charge %s retired %d Wh to colour a %d Wh charge: the colouring must retire at least the charge",
			stmt.Str(scr, "scr_id"), total, in)
	}
	return ""
}

// ColouringInputRule answers "" when the input certificate whose pre-image is given may colour the charge the
// SCR_COLOURED records, at the battery whose DEVICE_REGISTERED payload is given, or why not.
func ColouringInputRule(scr, battery, input map[string]any) string {
	gc, scrID := stmt.Str(input, "gc_id"), stmt.Str(scr, "scr_id")
	if !SameHour(stmt.Str(input, "production_hour"), stmt.Str(scr, "charge_hour")) {
		return fmt.Sprintf("BR-STR-03: %s is of %q; charge %s is of %q: a charge is coloured only by certificates of its own hour",
			gc, stmt.Str(input, "production_hour"), scrID, stmt.Str(scr, "charge_hour"))
	}
	zone := stmt.Str(battery, "grid_zone_code")
	if zone == "" || stmt.Str(input, "grid_zone_code") != zone {
		return fmt.Sprintf("BR-STR-03: %s is of zone %q; the battery %s is of zone %q: a charge is coloured only within its zone",
			gc, stmt.Str(input, "grid_zone_code"), stmt.Str(battery, "device_id"), zone)
	}
	source := stmt.Str(scr, "source")
	switch stmt.Str(scr, "geographic_matching_type") {
	case "GRID_ZONE":
		if source != "grid" {
			return fmt.Sprintf("charge %s is matched GRID_ZONE and sourced %q: a grid-zone charge is a grid charge", scrID, source)
		}
	case "SAME_SITE":
		dev, named := strings.CutPrefix(source, "facility:")
		switch {
		case !named || dev == "":
			return fmt.Sprintf("charge %s is matched SAME_SITE and sourced %q: a same-site charge names its on-site device", scrID, source)
		case stmt.Str(input, "device_id") != dev:
			return fmt.Sprintf("BR-STR-04: %s is device %s's certificate; charge %s is sourced from device %s: a same-site charge is coloured by its source's own certificate",
				gc, stmt.Str(input, "device_id"), scrID, dev)
		case splitGC(gc).meter == "" || splitGC(gc).meter != stmt.Str(battery, "btm_source_device_id"):
			return fmt.Sprintf("BR-STR-04: %s is of meter %s; the battery registers %q as its co-located source", gc, splitGC(gc).meter,
				stmt.Str(battery, "btm_source_device_id"))
		case stmt.Str(input, "dissemination_level") != "SELF_CONSUMED":
			return fmt.Sprintf("BR-STR-04: %s is %s, not the site's SELF_CONSUMED certificate", gc, stmt.Str(input, "dissemination_level"))
		}
	default:
		return fmt.Sprintf("charge %s states geographic_matching_type %q, neither GRID_ZONE nor SAME_SITE", scrID, stmt.Str(scr, "geographic_matching_type"))
	}
	return ""
}
