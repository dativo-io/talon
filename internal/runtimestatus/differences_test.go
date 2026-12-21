package runtimestatus

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Two running gateways with the same gateway config, one without the use
// case: the boundary proof differs, and the cause is not the config. The
// remedies are different, so the causes are typed and named per process.
func TestDifferences_NamesTheProcessAndTheCause(t *testing.T) {
	proc := func(id, state, cfg string, roles []string, agents ...Agent) Process {
		return Process{Assessed: state, Current: true, Record: Record{InstanceID: id, Roles: roles, GatewayConfig: &ConfigRef{Digest: cfg}, Catalog: &Catalog{Agents: agents}}}
	}
	gw := []string{RoleGateway}
	app := Agent{Name: "app", TenantID: "acme", PolicyDigest: "d"}
	v := View{Processes: []Process{
		proc("gw1", Running, "cfg", gw, app),
		proc("gw2", Running, "cfg", gw, Agent{Name: "app", TenantID: "other", PolicyDigest: "d"}),
		proc("gone", Stale, "old", gw),
	}}
	assert.Equal(t, LoadedMatchesFile, ProveServed(v, true, RoleGateway, "app", "acme", "d").State, "the process that lists it has the current file")
	assert.Equal(t, BoundaryDiffers, ProveGateway(v, true, "app", "acme", "d", "cfg").State)
	assert.Equal(t, []Difference{{"gw2", DiffersNotServed}}, Differences(v, RoleGateway, "app", "acme", "d", "cfg"), "same name in another tenant is not this use case; a stale process proves nothing")

	// A process can differ in both; a digest that is not reported is unknown,
	// not different; another role is not asked about.
	v.Processes = append(v.Processes,
		proc("gw3", Running, "old", gw, Agent{Name: "app", TenantID: "acme", PolicyDigest: "earlier"}),
		proc("gw4", Running, "", gw, app),
		proc("native", Running, "old", []string{"native"}, app),
	)
	assert.Equal(t, []Difference{{"gw2", DiffersNotServed}, {"gw3", DiffersAgentFile}, {"gw3", DiffersGatewayConfig}}, Differences(v, RoleGateway, "app", "acme", "d", "cfg"))
	assert.Contains(t, Differences(v, "", "app", "acme", "d", "cfg"), Difference{"native", DiffersGatewayConfig}, "every serve decides Action Gateway requests")

	noCatalog := View{Processes: []Process{{Assessed: Running, Record: Record{InstanceID: "gw5", Roles: gw}}}}
	assert.Equal(t, []Difference{{"gw5", DiffersUnreported}}, Differences(noCatalog, RoleGateway, "app", "acme", "d", "cfg"))
	assert.Empty(t, Differences(noCatalog, "", "app", "acme", "d", "cfg"))
}
