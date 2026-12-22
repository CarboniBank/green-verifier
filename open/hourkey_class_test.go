package open

import (
	"testing"

	"github.com/CarboniBank/green-verifier/hourkeycheck"
)

// rawTimeIdentities is the raw-string reads of a time-like member the open walk keeps, by "file member", each found the
// stated number of times: a byte identity between a stated copy and the message it copies, which any other spelling
// FAILs — never a key, a filter or an order — or, for [dynamic], a rendering whose every member is such an identity.
// A second raw comparison beside a kept one, or a kept one gone, is reported (hourkeycheck.Unlisted).
var rawTimeIdentities = map[string]struct {
	n   int
	why string
}{
	"certificate.go period_start":    {1, "the file's home_approval states its Topic R message's period, byte for byte"},
	"certificate.go period_end":      {1, "the file's home_approval states its Topic R message's period, byte for byte"},
	"certificate.go snapshot_cutoff": {1, "the file's home_approval states its Topic R message's cutoff, byte for byte"},
	"certwalk.go commissioning_date": {1, "the pre-image's commissioning_date is the DEVICE_REGISTERED's commissioned_at day, byte for byte"},
	"bundle.go [dynamic]": {2, "an accreditation act's record against the payload EgyptERA signed, member by member (effective_from among " +
		"them): each a stated copy of the signed bytes, any other spelling FAILs"},
	"bundle_storage.go [dynamic]": {2, "the sort key of the composition's colouring ranges: a struct rendered to order failure lines, no member read"},
	"storage_inputs.go [dynamic]": {2, "each inherited attribute (commissioning_date the one time-like) between the input's and the storage " +
		"certificate's registry-signed pre-images, byte for byte (E224 (4))"},
}

// AN HOUR IS KEYED, GROUPED AND COMPARED ONLY THROUGH ParseHour (the class "one parser, one key"): no raw-string read of
// an hour, instant, interval, range end, cutoff or timestamp member — by name or through fmt.Sprint — as a comparison or
// `+` operand or a map index in the open walk's sources, but the identities listed above, each at its count.
func TestTheOpenWalkKeysAnHourOnlyThroughTheOneParser(t *testing.T) {
	raw, err := hourkeycheck.RawKeys(".")
	if err != nil {
		t.Fatal(err)
	}
	allow := map[string]int{}
	for k, v := range rawTimeIdentities {
		allow[k] = v.n
	}
	for _, x := range hourkeycheck.Unlisted(raw, allow) {
		t.Errorf("%s: read it through ParseHour (or an instant parser) before keying or comparing it, or keep it here with its reason", x)
	}
}
