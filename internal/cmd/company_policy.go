package cmd

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/trigger"
)

// The company action policy (#425) lives in the operator-owned gateway config
// (gateway.organization_policy.constraints: forbidden_tools, action_approvals)
// and is compiled into every runtime generation. One resolution for every
// surface that needs it: serve (both serving modes), validate and the
// `talon actions` inspection — so no surface can see a different company
// policy than the server applies.

// workDirGatewayConfig is the gateway config of the working directory.
const workDirGatewayConfig = "talon.config.yaml"

// gatewayConfigPath is the file offline commands and a serve without the
// gateway read the company rules from, the first of these that applies:
// TALON_GATEWAY_CONFIG; explicit, a path the caller was given (serve's
// --gateway-config when it was passed); the operator config this process read
// (--config, ./talon.config.yaml or ~/.talon/talon.config.yaml); else
// ./talon.config.yaml.
//
// The company rules are the gateway block of the operator config. A command
// that took its settings from a file must not look for the rules of that
// installation only in the working directory: started anywhere else, a native
// run was held to no company rule at all (#432 review). The working
// directory's file keeps its relative name, which records and logs carry.
func gatewayConfigPath(explicit string) string {
	return companyConfigPath(os.Getenv("TALON_GATEWAY_CONFIG"), explicit, config.UsedConfigFile())
}

// companyConfigPath is gatewayConfigPath over its three inputs: the
// variable, the path the caller was given and the operator config read.
func companyConfigPath(env, explicit, read string) string {
	if p := strings.TrimSpace(env); p != "" {
		return p
	}
	if explicit != "" {
		return explicit
	}
	if read != "" {
		if info, err := os.Stat(read); err == nil {
			if here, err := os.Stat(workDirGatewayConfig); err != nil || !os.SameFile(info, here) {
				return read
			}
		}
	}
	return workDirGatewayConfig
}

// companyFile says which file the company rules of a command were read from.
type companyFile struct {
	Path  string
	Found bool
}

func (c companyFile) String() string {
	if c.Found {
		return "read from " + c.Path
	}
	return "none, no file at " + c.Path
}

// serveOrganizationPolicy resolves the company baseline
// (gateway.organization_policy) a serve process applies, in EVERY serve
// mode: the company action policy (#425) and the PII baseline of the
// governed MCP route (#431) both come from it, so a native (MCP-only) serve
// cannot run with a weaker company policy than a gateway serve of the same
// installation. Gateway mode uses the gateway config it already loaded.
// Native-only serve reads the gateway config file when one exists; a
// PRESENT but invalid file is a startup error — a failed company-policy load
// is never treated as "no company policy". Absent file: nil (no company
// baseline). Quickstart serves no company policy (it accepts no gateway
// config). The source names the file for evidence and logs. The one read of
// the gateway config per serve process is where its accepted-but-unenforced
// keys are warned about (#715).
func serveOrganizationPolicy(gatewayMode, quickstart bool, path string, preloaded *gateway.GatewayConfig, preloadedDigest string) (servedOrgPolicy, error) {
	if quickstart {
		return servedOrgPolicy{}, nil
	}
	if gatewayMode {
		if preloaded == nil {
			return servedOrgPolicy{}, errors.New("company policy: gateway mode without a loaded gateway config")
		}
		preloaded.Unenforced().Log(path, "")
		o := preloaded.OrganizationPolicy
		return servedOrgPolicy{Policy: &o, Path: path, Digest: preloadedDigest, Config: preloaded}, nil
	}
	path = gatewayConfigPath(path)
	cfg, digest, err := gateway.LoadGatewayConfigWithDigest(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return servedOrgPolicy{}, nil
		}
		return servedOrgPolicy{}, fmt.Errorf("company policy: gateway config %s is present but invalid (a company policy that fails to load is never ignored): %w", path, err)
	}
	cfg.Unenforced().Log(path, "")
	o := cfg.OrganizationPolicy
	return servedOrgPolicy{Policy: &o, Path: path, Digest: digest, Config: cfg}, nil
}

// servedOrgPolicy is the company baseline a serve process read: the policy
// (nil without one), the file and the digest of the exact bytes parsed —
// what the process's runtime record publishes, so the console can prove
// which company policy a running process applies in every serve mode.
type servedOrgPolicy struct {
	Policy *gateway.OrganizationPolicy
	Path   string
	Digest string
	// Config is the gateway config the baseline was read from, nil without
	// one: the destination decision (#432) binds the provider entries of
	// native runs to the entries it names.
	Config *gateway.GatewayConfig
}

// companyActionPolicy is the company action policy of the baseline (nil
// without one).
func (o servedOrgPolicy) companyActionPolicy() *action.CompanyActionPolicy {
	if o.Policy == nil {
		return nil
	}
	return o.Policy.CompanyActionPolicy(o.Path + ":gateway.organization_policy")
}

// offlineServeContext is what the offline commands learn from the gateway
// config about how serve would run: the trigger definition rules (#479) and
// the company action policy (#425). An absent file means native-only rules
// and no company policy. A PRESENT but invalid file is an error, exactly as
// for serve: validating or inspecting "without" the company policy
// production would refuse to load is a misleading result, never a success
// (PR #526 review P2).
type offlineServeContext struct {
	Triggers trigger.ServeRules
	Company  *action.CompanyActionPolicy
	// Path is the gateway config read ("" when absent); Unenforced is the
	// warning for its accepted-but-unenforced keys (#715), nil when none.
	Path       string
	Unenforced *policy.Unenforced
	// Gateway is the configuration read; nil when absent.
	Gateway *gateway.GatewayConfig
	// Operator is the operator config, nil when it does not load: which
	// providers a native run may use (#762).
	Operator *config.Config
	// Destinations checks which tiers of a use case no native run can be
	// sent for (#432); nil when the operator config is unavailable.
	Destinations *destinationChecker
}

func offlineServeContextFromGateway() (offlineServeContext, error) {
	path := gatewayConfigPath("")
	gwCfg, err := gateway.LoadGatewayConfig(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return offlineServeContext{}, nil
		}
		return offlineServeContext{}, fmt.Errorf("gateway config %s is present but invalid: %w — fix it (serve refuses to start on this file); a company action policy that fails to load is never ignored", path, err)
	}
	return offlineServeContext{
		Triggers:   trigger.ServeRules{GatewayServed: gwCfg.Enabled},
		Company:    gwCfg.OrganizationPolicy.CompanyActionPolicy(path + ":gateway.organization_policy"),
		Path:       path,
		Unenforced: gwCfg.Unenforced(),
		Gateway:    gwCfg,
	}, nil
}
