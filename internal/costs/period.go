package costs

import (
	"fmt"
	"time"
)

// Reporting periods of the period report (#645). A period is a preset
// relative to the read time, resolved to exact UTC bounds, with a previous
// period of the same elapsed length to compare with (D33–D42).

// Preset names a reporting period.
type Preset string

// Presets. Each runs to the read time, so its last bucket is still open.
const (
	// PresetToday: the UTC day so far, compared with yesterday up to the
	// same time of day.
	PresetToday Preset = "today"
	// Preset7Days: today and the six UTC days before it, compared with the
	// same span seven days earlier.
	Preset7Days Preset = "7d"
	// Preset30Days: today and the 29 UTC days before it, compared with the
	// same span thirty days earlier.
	Preset30Days Preset = "30d"
	// PresetMonth: the UTC calendar month so far, compared with the previous
	// month up to the same elapsed time.
	PresetMonth Preset = "month"
)

// DefaultPreset is the period a query without one reads: `talon costs`
// and the Console's cost read with no period.
const DefaultPreset = Preset7Days

// Presets lists the supported presets in the order a selector shows them.
func Presets() []Preset { return []Preset{PresetToday, Preset7Days, Preset30Days, PresetMonth} }

// Bucket labels of a period's trend.
const (
	BucketHour = "1h"
	BucketDay  = "24h"
)

// PeriodBounds is a resolved period: [From, To), UTC.
type PeriodBounds struct {
	Preset Preset    `json:"preset"`
	From   time.Time `json:"from"`
	// To is the read time rounded up to a whole second, exclusive: every
	// record written before the read is in the period, the period is still
	// running, and a later read of the same preset holds more.
	To time.Time `json:"to"`
	// Bucket is the size of the trend's buckets: BucketHour for today,
	// BucketDay otherwise.
	Bucket string `json:"bucket"`
}

// PreviousBounds is the period a PeriodBounds is compared with.
type PreviousBounds struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// EqualLength is false only for PresetMonth once the month has run for
	// longer than the whole previous month (from the 29th on): the previous
	// period is then that whole month, and no difference is derived from two
	// periods of unequal length.
	EqualLength bool `json:"equal_length"`
}

// bucketSize is the duration of the period's trend bucket.
func (p PeriodBounds) bucketSize() time.Duration {
	if p.Bucket == BucketHour {
		return time.Hour
	}
	return 24 * time.Hour
}

// ResolvePeriod resolves preset at the read time asOf.
func ResolvePeriod(preset Preset, asOf time.Time) (PeriodBounds, PreviousBounds, error) {
	asOf = asOf.UTC()
	day := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC)
	// Rounded up, never down: a period that ended at the start of the read's
	// second would leave out a record written a moment before the read. In
	// the last second of a day the end is the next midnight, the day's own.
	to := asOf.Truncate(time.Second)
	if to.Before(asOf) {
		to = to.Add(time.Second)
	}
	cur := PeriodBounds{Preset: preset, To: to, Bucket: BucketDay}
	prev := PreviousBounds{EqualLength: true}
	shift := func(d time.Duration) {
		prev.From, prev.To = cur.From.Add(-d), cur.To.Add(-d)
	}
	// A read at the very start of the period would be an empty window.
	open := func() {
		if !cur.From.Before(cur.To) {
			cur.To = cur.From.Add(time.Second)
		}
	}
	switch preset {
	case PresetToday:
		cur.From, cur.Bucket = day, BucketHour
		open()
		shift(24 * time.Hour)
	case Preset7Days:
		cur.From = day.AddDate(0, 0, -6)
		open()
		shift(7 * 24 * time.Hour)
	case Preset30Days:
		cur.From = day.AddDate(0, 0, -29)
		open()
		shift(30 * 24 * time.Hour)
	case PresetMonth:
		cur.From = time.Date(asOf.Year(), asOf.Month(), 1, 0, 0, 0, 0, time.UTC)
		open()
		prev.From = cur.From.AddDate(0, -1, 0)
		prev.To = prev.From.Add(cur.To.Sub(cur.From))
		if prev.To.After(cur.From) {
			prev.To, prev.EqualLength = cur.From, false
		}
	default:
		return cur, prev, fmt.Errorf("unknown period %q: use today, 7d, 30d or month", string(preset))
	}
	return cur, prev, nil
}
