package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"sort"
	"strings"
	"syscall"

	"github.com/spf13/viper"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/secrets"
)

// Onboarding diagnostics (#575): the failures an engineer connecting an
// existing application meets first — a config file that cannot be used, a
// use-case key or provider secret that does not resolve, and an endpoint
// that cannot be reached — each reported accurately, read-only (the vault is
// opened mode=ro; nothing is created, logged or counted) and without ever
// printing a secret value.

// configLoadFailure reports why the infrastructure config cannot be used,
// with the fix for that cause (a permission problem is not a YAML problem).
func configLoadFailure(err error) CheckResult {
	fix := "Check TALON_DATA_DIR and the config file"
	var parse viper.ConfigParseError
	switch {
	case errors.Is(err, fs.ErrPermission):
		fix = "Make talon.config.yaml readable by the user that runs talon (for example: chmod 600 talon.config.yaml as its owner). Talon does not fall back to defaults while the file exists"
	case errors.As(err, &parse):
		fix = "Fix the YAML at the line named above, then run talon doctor again"
	case errors.Is(err, fs.ErrNotExist):
		fix = "The file named with --config does not exist: check the path"
	}
	return CheckResult{
		Name: "config_load", Category: "config", Status: "fail",
		Message: fmt.Sprintf("Cannot load config: %v", err),
		Fix:     fix,
	}
}

// checkVaultKey proves the configured TALON_SECRETS_KEY decrypts the vault:
// "configured" is not "correct". A key that differs from the one the
// secrets were stored with makes every secret look absent elsewhere; the
// fix is to restore the key — re-setting secrets would replace them.
func checkVaultKey(ctx context.Context, cfg *config.Config) CheckResult {
	path := cfg.SecretsDBPath()
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return CheckResult{Name: "secrets_key_decrypts_vault", Category: "config", Status: "pass", Message: "no secret stored yet"}
	}
	rep, err := secrets.VerifyFile(ctx, path, cfg.SecretsKey)
	if err != nil {
		return CheckResult{
			Name: "secrets_key_decrypts_vault", Category: "config", Status: "fail",
			Message: fmt.Sprintf("Cannot verify the secrets vault %s: %v", path, err),
			Fix:     "Make the vault readable by the user that runs talon and check TALON_SECRETS_KEY",
		}
	}
	switch n := len(rep.Undecryptable); {
	case rep.Entries == 0:
		return CheckResult{Name: "secrets_key_decrypts_vault", Category: "config", Status: "pass", Message: "no secret stored yet"}
	case n == 0:
		return CheckResult{Name: "secrets_key_decrypts_vault", Category: "config", Status: "pass", Message: fmt.Sprintf("all %d secret(s) decrypt with TALON_SECRETS_KEY", rep.Entries)}
	case n == rep.Entries:
		return CheckResult{
			Name: "secrets_key_decrypts_vault", Category: "config", Status: "fail",
			Message: fmt.Sprintf("TALON_SECRETS_KEY decrypts none of the %d secret(s) in the vault: it is not the key they were stored with", rep.Entries),
			Fix:     restoreKeyFix,
		}
	default:
		return CheckResult{
			Name: "secrets_key_decrypts_vault", Category: "config", Status: "fail",
			Message: fmt.Sprintf("%d of %d secret(s) do not decrypt with TALON_SECRETS_KEY (stored under another key, or damaged): %q", n, rep.Entries, rep.Undecryptable),
			Fix:     restoreKeyFix,
		}
	}
}

// The one fix for a secret that exists but cannot be read, on every line that
// reports it: setting it again would replace it (and its ACL).
const (
	aclFix        = "Review the stored secret ACL and the intended tenant/use-case binding. Have an authorized operator correct the ACL or binding; do not re-set the secret to bypass an access denial: setting it again replaces both its value and its ACL"
	restoreKeyFix = "Restore the TALON_SECRETS_KEY the secret was stored with (talon.env or the service environment); do not re-set the secret: that replaces it. If the key is right, the entry is damaged: restore the vault from a backup"
	// providerACLFix: a use case that may use a provider cannot read its key.
	// Two settings disagree and either can be the wrong one, so the advice
	// names both and never is to open the key to everyone (#764).
	providerACLFix = "Each named use case may use this provider and cannot read its key. If it should not use the provider, leave the key as it is and take the provider out of the use case's policies.allowed_providers. If it should, have an authorized operator add it to the stored secret's ACL; do not re-set the secret to bypass an access denial: setting it again replaces both its value and its ACL"
)

// errEmptyKey: the stored key is empty once trimmed. The runtime trims too
// and refuses such a key (gateway.resolveAgentKey).
var errEmptyKey = errors.New("the stored key is empty")

// secretProblem explains why a secret does not resolve for tenant/agent
// and how to fix that cause — never by printing a value, and never advising
// a re-set for a secret that exists but does not decrypt.
func secretProblem(err error, name, tenantID, agentID string) (msg, fix string) {
	switch {
	case errors.Is(err, secrets.ErrVaultAbsent):
		return fmt.Sprintf("secret %q is not stored: no secrets vault exists yet", name), storeKeyFix("Store it: ", name, tenantID, agentID)
	case errors.Is(err, secrets.ErrSecretNotFound):
		return fmt.Sprintf("secret %q is not in the vault", name), storeKeyFix("Store it (or correct the name in the file): ", name, tenantID, agentID)
	case errors.Is(err, errEmptyKey):
		return fmt.Sprintf("secret %q is empty", name), storeKeyFix("Replace it: ", name, tenantID, agentID)
	case errors.Is(err, secrets.ErrSecretAccessDenied):
		return fmt.Sprintf("secret %q exists but its ACL does not allow tenant %q, agent %q", name, tenantID, agentID), aclFix
	case errors.Is(err, secrets.ErrSecretUndecryptable):
		return fmt.Sprintf("secret %q exists but cannot be decrypted with TALON_SECRETS_KEY (it was stored under another key, or the entry is damaged)", name),
			restoreKeyFix
	default:
		return fmt.Sprintf("secret %q cannot be read: %v", name, err), "Check the vault file and TALON_SECRETS_KEY"
	}
}

// useCases returns the AI use cases serve would load, sorted by name: the
// fleet under agents_dir, or the single default policy.
func useCases(ctx context.Context, cfg *config.Config) ([]agentcatalog.CatalogAgent, error) {
	if cfg.AgentsDir != "" {
		scan, err := agentcatalog.DiscoverAgents(ctx, cfg.AgentsDir)
		if err != nil {
			return nil, err
		}
		sort.Slice(scan.Agents, func(i, j int) bool { return scan.Agents[i].Name < scan.Agents[j].Name })
		return scan.Agents, nil
	}
	pol, err := policy.LoadPolicy(ctx, cfg.DefaultPolicy, false, ".")
	if err != nil {
		return nil, err
	}
	return []agentcatalog.CatalogAgent{{Name: pol.Agent.Name, TenantID: pol.Agent.TenantID, Path: cfg.DefaultPolicy, Policy: pol}}, nil
}

func tenantOf(t string) string {
	if t == "" {
		return "default"
	}
	return t
}

// checkUseCaseKeys reports, per AI use case, whether its active key resolves
// — so with two applications the one that cannot authenticate is named, and
// a problem with the first never hides the second. No use case, no line: the
// identity / policy checks report an unreadable fleet.
func checkUseCaseKeys(ctx context.Context, cfg *config.Config, agents []agentcatalog.CatalogAgent) []CheckResult {
	vault, vaultErr := secrets.OpenReadOnly(cfg.SecretsDBPath(), cfg.SecretsKey)
	if vault != nil {
		defer vault.Close()
	}
	out := make([]CheckResult, 0, len(agents))
	for _, a := range agents {
		name := "use_case_key:" + a.Name
		if a.Policy == nil || a.Policy.Agent.Key == nil || a.Policy.Agent.Key.SecretName == "" {
			// talon run needs no key; connecting an application does (the
			// gateway identity preflight fails it when a gateway is served).
			out = append(out, CheckResult{
				Name: name, Category: "use_cases", Status: "warn",
				Message: fmt.Sprintf("%s (%s) has no key binding: no application can connect as it through the gateway or /mcp (talon run does not need one)", a.Name, a.Path),
				Fix:     "To connect an application, register it with talon agents add (it writes agent.key.secret_name and mints the key)",
			})
			continue
		}
		secretName, tenant := a.Policy.Agent.Key.SecretName, tenantOf(a.TenantID)
		err := vaultErr
		if vault != nil {
			var s *secrets.Secret
			if s, err = vault.Get(ctx, secretName, tenant, a.Name); err == nil && strings.TrimSpace(string(s.Value)) == "" {
				err = errEmptyKey
			}
		}
		if err != nil {
			msg, fix := secretProblem(err, secretName, tenant, a.Name)
			out = append(out, CheckResult{Name: name, Category: "use_cases", Status: "fail", Message: a.Name + ": key " + msg, Fix: fix})
			continue
		}
		out = append(out, CheckResult{Name: name, Category: "use_cases", Status: "pass", Message: fmt.Sprintf("%s (tenant %s): key secret %q resolves (value not shown)", a.Name, tenant, secretName)})
	}
	return out
}

// transportProblem names a transport failure by its type, never by its text
// (which can quote a credential-bearing URL).
func transportProblem(err error) string {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "transport error: connection refused"
	case errors.Is(err, context.DeadlineExceeded):
		return "transport error: timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "transport error: DNS lookup failed"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "transport error: timeout"
	}
	return "transport error (check address, TLS, DNS and egress)"
}

// checkActionSources validates every trusted MCP action source a use case
// declares (#431) the way talon serve does before it contacts one: the static
// source rules and the credential reference, read from the vault read-only as
// the use case. Doctor does not contact a source: whether it answers is
// established by talon serve at startup.
func checkActionSources(ctx context.Context, cfg *config.Config, agents []agentcatalog.CatalogAgent) []CheckResult {
	vault, vaultErr := secrets.OpenReadOnly(cfg.SecretsDBPath(), cfg.SecretsKey)
	if vault != nil {
		defer vault.Close()
	}
	var out []CheckResult
	for _, a := range agents {
		if a.Policy == nil || a.Policy.Actions == nil {
			continue
		}
		ids := make([]string, 0, len(a.Policy.Actions.Sources))
		for id := range a.Policy.Actions.Sources {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			src := a.Policy.Actions.Sources[id]
			res := CheckResult{
				Name: fmt.Sprintf("action_source:%s/%s", a.Name, id), Category: "use_cases", Status: "pass",
				Message: fmt.Sprintf("MCP source %s of %s: configuration valid (not contacted: talon serve discovers it at startup)", id, a.Name),
			}
			if err := action.ValidateSourceConfig(id, src); err != nil {
				res.Status, res.Fix = "fail", "Correct actions.sources."+id+" in "+a.Path
				res.Message = fmt.Sprintf("MCP source %s of %s is misconfigured: %v — talon serve will not start", id, a.Name, err)
			} else if src.Auth != nil {
				err := vaultErr
				if vault != nil {
					_, err = vault.Get(ctx, src.Auth.SecretName, tenantOf(a.TenantID), a.Name)
				}
				if err != nil {
					msg, fix := secretProblem(err, src.Auth.SecretName, tenantOf(a.TenantID), a.Name)
					res.Status, res.Fix = "fail", fix
					res.Message = fmt.Sprintf("MCP source %s of %s: credential %s — talon serve will not start", id, a.Name, msg)
				}
			}
			out = append(out, res)
		}
	}
	return out
}
