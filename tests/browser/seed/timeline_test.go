package main

import (
	"testing"
	"time"
)

// Every fixture slot lies inside the seed's UTC day, before the seed ran, in
// order, at any time of day (#591). The console counts "today" from its own
// clock, so a slot from before midnight or after now drops out of the windows
// the browser tests assert. The instants cover the 00:00-01:30 window in
// which the previous timeline put records in the future or in yesterday, the
// first and last nanoseconds of the day, and midday.
func TestFixtureTimeline_InsideTodayBeforeNow(t *testing.T) {
	midnight := time.Date(2026, time.March, 4, 0, 0, 0, 0, time.UTC)
	for _, now := range []time.Time{
		midnight.Add(time.Microsecond),
		midnight.Add(30 * time.Second),
		midnight.Add(2 * time.Minute),
		midnight.Add(89*time.Minute + 59*time.Second),
		midnight.Add(90 * time.Minute),
		midnight.Add(12 * time.Hour),
		midnight.Add(24*time.Hour - time.Nanosecond),
	} {
		at := fixtureTimeline(now)
		var prev time.Time
		for slot := 0; slot < seedSlots; slot++ {
			ts := at(slot)
			if ts.Before(midnight) || !ts.Before(now) || !ts.After(prev) {
				t.Fatalf("seed at %s: slot %d at %s is not after slot %d (%s) inside [%s, %s)",
					now.Format(time.RFC3339Nano), slot, ts.Format(time.RFC3339Nano), slot-1, prev.Format(time.RFC3339Nano),
					midnight.Format(time.RFC3339), now.Format(time.RFC3339Nano))
			}
			prev = ts
		}
	}

	// From 01:30 on, the timeline is the one the browser tests were written
	// against: 20 seconds apart, from 90 minutes before the seed ran.
	noon := midnight.Add(12 * time.Hour)
	if at := fixtureTimeline(noon); !at(0).Equal(noon.Add(-90*time.Minute)) || at(1).Sub(at(0)) != 20*time.Second {
		t.Fatalf("seed at noon: slot 0 at %s, step %s; want %s and 20s", at(0), at(1).Sub(at(0)), noon.Add(-90*time.Minute))
	}
}
