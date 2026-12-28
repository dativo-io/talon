package gateway

import (
	"context"

	"github.com/dativo-io/talon/internal/modelgov"
)

// setPolicy replaces the compiled policy of a test gateway. The company
// snapshot of its destination decision stays.
func (g *Gateway) setPolicy(p GatewayPolicyEvaluator) {
	models, err := modelgov.New(p, g.models.Company())
	if err != nil {
		panic(err)
	}
	g.models = models
}

// currentPolicy is the compiled policy of a test gateway, for a test that
// wraps it or builds a second gateway over it.
func (g *Gateway) currentPolicy() GatewayPolicyEvaluator { return servicePolicy{g.models} }

type servicePolicy struct{ models *modelgov.Service }

func (p servicePolicy) EvaluateGateway(ctx context.Context, input map[string]interface{}) (allowed bool, reasons []string, err error) {
	return p.models.Evaluate(ctx, input)
}
