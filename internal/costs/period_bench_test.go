package costs

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/requestctx"
)

// BenchmarkBuildPeriodReport measures one period report (#645) over a store
// of n model requests spread evenly over the last 60 days: 20 use cases in
// 2 tenants, 3 models, 40 people, a session id on every fourth request.
// "tenant" and "all_tenants" read the 30-day report by application; "use
// case" reads one application's; "consumer" ranks the tenant by person; the
// "summary" and "sessions" cases read one view of it.
//
//	go test ./internal/costs -run '^$' -bench BenchmarkBuildPeriodReport -benchtime 5x
func BenchmarkBuildPeriodReport(b *testing.B) {
	prev := log.Logger
	log.Logger = zerolog.New(io.Discard)
	defer func() { log.Logger = prev }()
	for _, n := range []int{10_000, 50_000} {
		b.Run(fmt.Sprintf("records=%d", n), func(b *testing.B) {
			store, err := evidence.NewStore(filepath.Join(b.TempDir(), "evidence.db"), "costs-period-bench-signing-key-01")
			if err != nil {
				b.Fatal(err)
			}
			defer store.Close()
			ctx := context.Background()
			asOf := time.Date(2026, 3, 31, 12, 0, 0, 0, time.UTC)
			step := 60 * 24 * time.Hour / time.Duration(n)
			models := []string{"gpt-4o-mini", "gpt-4o", "claude-sonnet"}
			for i := 0; i < n; i++ {
				ev := &evidence.Evidence{
					ID: fmt.Sprintf("r%06d", i), CorrelationID: fmt.Sprintf("c%06d", i), InvocationType: "gateway",
					TenantID: fmt.Sprintf("tenant-%d", i%2), AgentID: fmt.Sprintf("app-%02d", i%20), Team: fmt.Sprintf("team-%d", i%5),
					Timestamp:       asOf.Add(-time.Duration(i) * step),
					PolicyDecision:  evidence.PolicyDecision{Allowed: true, Action: "allow"},
					RoutingDecision: &evidence.RoutingDecision{SelectedProvider: "openai"},
					Consumer: &requestctx.Consumer{
						PrincipalID: fmt.Sprintf("p-%02d", i%40), PrincipalType: requestctx.ConsumerHuman,
						Department: fmt.Sprintf("dept-%d", i%4), CredentialRef: "k",
					},
					Execution: evidence.Execution{
						ModelUsed: models[i%3], Cost: 0.002, Currency: "USD", PricingBasis: economics.BasisTable, PricingKnown: true,
						Tokens:       evidence.TokenUsage{Input: 1000, Output: 200},
						PricingRates: &evidence.PricingRates{InputPer1M: 1, OutputPer1M: 4},
					},
				}
				if i%4 == 0 {
					ev.SessionID = fmt.Sprintf("s-%d", i%200)
				}
				if err := store.Store(ctx, ev); err != nil {
					b.Fatal(err)
				}
			}
			for name, q := range map[string]*PeriodQuery{
				"tenant":      {TenantID: "tenant-0"},
				"all_tenants": {AllTenants: true},
				"use_case":    {TenantID: "tenant-0", AgentID: "app-00"},
				"consumer":    {TenantID: "tenant-0", Dimension: DimensionConsumer},
				// The parts two Console pages read (Overview, Sessions).
				"tenant_summary":       {TenantID: "tenant-0", View: ViewSummary},
				"tenant_sessions":      {TenantID: "tenant-0", View: ViewSessions, SessionList: true},
				"tenant_with_sessions": {TenantID: "tenant-0", SessionList: true},
				"all_tenants_summary":  {AllTenants: true, View: ViewSummary},
			} {
				q.Preset, q.AsOf = Preset30Days, asOf
				b.Run(name, func(b *testing.B) {
					for i := 0; i < b.N; i++ {
						rep, err := BuildPeriodReport(ctx, store, *q, "USD")
						if err != nil || rep.Current.ModelRequests+rep.Sessions.Sessions == 0 {
							b.Fatalf("report: %v", err)
						}
					}
				})
			}
			// What session detail reads for a period: one session's receipt,
			// where it used to read its application's report ("use_case").
			b.Run("session_receipt", func(b *testing.B) {
				for i := 0; i < b.N; i++ {
					rec, err := BuildReceipt(ctx, store, ReceiptScope{TenantID: "tenant-0", AgentID: "app-00", SessionID: "s-0", From: asOf.AddDate(0, 0, -29), To: asOf.Add(time.Second)}, "USD")
					if err != nil || rec.Records == 0 {
						b.Fatalf("receipt: %v", err)
					}
				}
			})
		})
	}
}
