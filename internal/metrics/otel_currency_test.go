package metrics

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/dativo-io/talon/internal/evidence"
)

// The unit of talon.task.cost_per_success says eur whatever the price list, so
// each point names the currency its record carries (#751).
func TestCostPerSuccessMetric_NamesTheCurrencyOfTheRecord(t *testing.T) {
	ensureCollectorMetrics()
	reader := metric.NewManualReader()
	collectorMeter = metric.NewMeterProvider(metric.WithReader(reader)).Meter("test")
	initCollectorMetrics()
	t.Cleanup(func() {
		collectorMeter = otel.Meter("github.com/dativo-io/talon/internal/metrics")
		initCollectorMetrics()
	})

	for agent, currency := range map[string]string{"usd-bot": "USD", "eur-bot": "EUR", "old-bot": ""} {
		ev := GatewayEventFromEvidence(&evidence.Evidence{
			AgentID: agent, PolicyDecision: evidence.PolicyDecision{Allowed: true},
			Execution: evidence.Execution{ModelUsed: "m", Cost: 0.0018, Currency: currency},
		})
		recordCostPerSuccess(agent, ev.Model, ev.Currency, ev.CostEUR)
	}

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	got := map[string]string{}
	for _, m := range rm.ScopeMetrics[0].Metrics {
		if m.Name != "talon.task.cost_per_success" {
			continue
		}
		for _, dp := range m.Data.(metricdata.Histogram[float64]).DataPoints {
			agent, _ := dp.Attributes.Value("agent_name")
			currency, ok := dp.Attributes.Value("currency")
			got[agent.AsString()] = currency.AsString()
			assert.Equal(t, agent.AsString() != "old-bot", ok, "an unknown currency is left out")
		}
	}
	assert.Equal(t, map[string]string{"usd-bot": "USD", "eur-bot": "EUR", "old-bot": ""}, got)
}
