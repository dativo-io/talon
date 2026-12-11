package costs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

const eps = 1e-9

func TestWindowAt_UTCCalendarEdges(t *testing.T) {
	w := WindowAt(time.Date(2026, 3, 15, 23, 30, 0, 0, time.FixedZone("CEST", 2*3600))) // 21:30Z
	assert.Equal(t, time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), w.DayStart)
	assert.Equal(t, time.Date(2026, 3, 16, 0, 0, 0, 0, time.UTC), w.DayEnd)
	assert.Equal(t, time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), w.MonthStart)
	assert.Equal(t, time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC), w.MonthEnd)
	assert.Equal(t, time.Date(2026, 3, 9, 0, 0, 0, 0, time.UTC), w.WeekStart)

	// Local time past midnight but UTC still the previous day: the UTC day wins.
	w2 := WindowAt(time.Date(2026, 3, 16, 1, 0, 0, 0, time.FixedZone("CEST", 2*3600))) // 2026-03-15T23:00Z
	assert.Equal(t, time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), w2.DayStart)
	// Month edge: 1 April 00:30Z belongs to April.
	w3 := WindowAt(time.Date(2026, 4, 1, 0, 30, 0, 0, time.UTC))
	assert.Equal(t, time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC), w3.MonthStart)
	assert.Equal(t, time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC), w3.MonthEnd)
}

type fixedCaps struct{ daily, monthly float64 }

func (f fixedCaps) Resolve(_ context.Context, _, _ string, dailyUsed, monthlyUsed float64) (daily, monthly *BudgetUsage, err error) {
	return NewBudgetUsage(dailyUsed, f.daily, "test_cap"), NewBudgetUsage(monthlyUsed, f.monthly, "test_cap"), nil
}

type failingCaps struct{}

func (failingCaps) Resolve(context.Context, string, string, float64, float64) (daily, monthly *BudgetUsage, err error) {
	return nil, nil, errors.New("budget server refused")
}

func TestStatusWord_Thresholds(t *testing.T) {
	cases := map[float64]string{0: "OK", 79.99: "OK", 80: "WARNING", 94.99: "WARNING", 95: "CRITICAL", 99.99: "CRITICAL", 100: "BLOCKED", 150: "BLOCKED"}
	for pct, want := range cases {
		assert.Equal(t, want, StatusWord(pct), "pct=%v", pct)
	}
	assert.Nil(t, NewBudgetUsage(1, 0, "x"))
	assert.Nil(t, NewBudgetUsage(1, -5, "x"))
}
