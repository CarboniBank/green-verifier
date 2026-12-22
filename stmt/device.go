package stmt

import (
	"strings"
	"time"
)

// SourceDevice is a cited certificate's source device as the statement reads it: the meter segments of its gc_id
// (A1 `gc_id`, `{meter_id_str}-{energy_source}-{YYYYMMDDTHH}-B{NN}`, the meter_id_str being its first four
// segments). An identifier of another shape is its own device.
func SourceDevice(gcID string) string {
	parts := strings.SplitN(gcID, "-", 5)
	if len(parts) < 5 {
		return gcID
	}
	return strings.Join(parts[:4], "-")
}

// DeviceMonth is the key of one device-month: a source device and the UTC month of production. A3 §6.4 prints one
// certificate row per device-month, and A3 §6.1's device-month limit counts them, so the two read one key.
func DeviceMonth(gcID string, productionHour time.Time) string {
	return SourceDevice(gcID) + "|" + productionHour.UTC().Format("2006-01")
}
