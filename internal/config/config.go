// Package config holds OPERATOR-LEVEL configuration for a Talon installation.
//
// This is infrastructure config set by the DevOps/admin who deploys Talon,
// NOT tenant or end-user configuration. The boundary is:
//
//   - Operator config (this package): data directory, vault encryption key,
//     evidence signing key, Ollama URL, attachment limits, log settings.
//     Set via env vars (TALON_*) or config file (talon.config.yaml).
//
//   - Tenant config: LLM API keys, webhook tokens, per-agent credentials.
//     Stored ONLY in the encrypted secrets vault (internal/secrets).
//     Managed via "talon secrets set" or the HTTP API.
//     Every access is ACL-checked and audit-logged.
//
// Tenant credentials MUST NEVER appear in this config or in env vars
// in production. Env vars like OPENAI_API_KEY are supported solely as
// a quickstart fallback for single-tenant development; the runner logs
// a warning when they are used instead of vault-stored keys.
package config

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/compliance"
	"github.com/dativo-io/talon/internal/cryptoutil"
)

// Viper keys. Each maps to an env var with the TALON_ prefix
// (e.g. "secrets_key" → TALON_SECRETS_KEY) and to a YAML field
// in talon.config.yaml (e.g. secrets_key: "...").
const (
	KeyDataDir             = "data_dir"
	KeySecretsKey          = "secrets_key"
	KeySigningKey          = "signing_key"
	KeyDefaultPolicy       = "default_policy"
	KeyAgentsDir           = "agents_dir"
	KeyAgentsReloadEvery   = "agents_reload_interval"
	KeyPrincipalsFile      = "principals_file"
	KeyOrphanRetentionDays = "orphan_retention_days"
	KeyMaxAttachmentMB     = "max_attachment_mb"
	KeyOllamaBaseURL       = "ollama_base_url"
	KeyOllamaMaxNumPredict = "ollama_max_num_predict"
)

// ConsumedTopLevelKeys returns every top-level talon.config.yaml key a
// shipped loader actually reads: the viper scalar keys above, the viper
// block loaders (loadLLMConfig, loadCacheConfig, loadComplianceConfig,
// loadSovereigntyConfig, loadScannerConfig), the logging flags bound in
// internal/cmd/root.go, and the gateway subtree (internal/gateway
// LoadGatewayConfig). One source of truth (#351): consumed by BOTH the
// doctor unrecognized-key check and the pack-template pin test
// (TestInitPack_GeneratedConfigKeysAreConsumed) so they cannot drift.
// A key outside this set is dead config — silently ignored by every loader.
func ConsumedTopLevelKeys() map[string]bool {
	return map[string]bool{
		KeyDataDir: true, KeySecretsKey: true, KeySigningKey: true,
		KeyDefaultPolicy: true, KeyAgentsDir: true, KeyAgentsReloadEvery: true,
		KeyPrincipalsFile:      true,
		KeyOrphanRetentionDays: true, KeyMaxAttachmentMB: true,
		KeyOllamaBaseURL: true, KeyOllamaMaxNumPredict: true,
		"log_level": true, "log_format": true,
		"llm": true, "cache": true, "compliance": true, "sovereignty": true, "scanner": true,
		"gateway": true, KeyCredentialsFile: true, "serve": true,
	}
}

// fileErr is why the infrastructure config file exists but cannot be used
// (unreadable, unparseable, or an explicitly named file that is missing),
// recorded once by the CLI when it reads the file; nil when the file loaded
// or none was found on the search path. Viper's own state is process-global
// already; this records only the outcome of reading it.
var fileErr error

// RecordFileRead records the outcome of reading the infrastructure config
// file (viper.ReadInConfig). Not finding a file on the search path is the
// configless default and is not an error; every other failure is, so no
// command silently falls back to defaults while a talon.config.yaml exists
// (#575: an unreadable file used to surface as unrelated errors, e.g. a
// missing agent.talon.yaml, because agents_dir was never read).
func RecordFileRead(err error) {
	var notFound viper.ConfigFileNotFoundError
	if err == nil || errors.As(err, &notFound) {
		fileErr = nil
		return
	}
	fileErr = err
}

// FileError is the recorded reason the config file cannot be used, or nil.
func FileError() error { return fileErr }

// UsedConfigFile returns the config file viper actually loaded, or "" when
// running configless (defaults/env only). Wrapper so packages outside
// internal/cmd need no viper knowledge.
func UsedConfigFile() string {
	return viper.ConfigFileUsed()
}

// Defaults that do NOT involve crypto material. Crypto keys intentionally
// have no baked-in defaults — when unset we generate a deterministic
// per-machine fallback and warn loudly.
const (
	DefaultPolicy      = "agent.talon.yaml"
	DefaultMaxAttachMB = 10
	DefaultOllamaURL   = "http://localhost:11434"
	// DefaultAgentsReloadInterval paces the periodic safe config reload
	// (#269): a newly registered use case activates at the next tick, once
	// that generation is built. A tick with unchanged files hashes their raw
	// bytes and parses nothing (no vault I/O, no evidence, #575), so 2s costs
	// a small share of one core even with hundreds of use cases (measured in
	// #575: about 2% at 200).
	DefaultAgentsReloadInterval = "2s"
	// DefaultOrphanRetentionDays bounds cleanup of memory/session rows whose
	// agent has left the catalog (removed by a reload, #269 review): a fixed
	// org-level floor independent of the live fleet, so orphaned data can
	// never persist indefinitely even when no live agent declares retention.
	DefaultOrphanRetentionDays = 90
)

// LLMProviderConfig is per-provider config from talon.config.yaml llm.providers.
type LLMProviderConfig struct {
	Type    string                 `mapstructure:"type"`    // e.g. "openai", "anthropic"
	Config  map[string]interface{} `mapstructure:"config"`  // provider-specific (api_key, base_url, region, etc.)
	Enabled bool                   `mapstructure:"enabled"` // true unless the entry says false
}

// UsesProvider reports whether a native run may use a provider of this type: one
// that llm.providers enables or, when it names none, one that needs nothing but
// a key, an address or a region from the environment (#762).
func (c *Config) UsesProvider(providerType string) bool {
	if c == nil || c.LLM == nil || len(c.LLM.Providers) == 0 {
		switch providerType {
		case "anthropic", "ollama", "openai":
			return true
		case "bedrock":
			return os.Getenv("AWS_REGION") != ""
		}
		return false
	}
	for id, p := range c.LLM.Providers {
		if p.Enabled && cmp.Or(p.Type, id) == providerType {
			return true
		}
	}
	return false
}

// LLMRoutingConfig holds data sovereignty and routing options.
type LLMRoutingConfig struct {
	DataSovereigntyMode string `mapstructure:"data_sovereignty_mode"` // eu_strict | eu_preferred | global
}

// LLMConfig is the optional llm block from talon.config.yaml.
// When nil, buildProviders uses env vars only (backward compatible).
type LLMConfig struct {
	Providers   map[string]LLMProviderConfig `mapstructure:"providers"`    // key = provider id
	Routing     *LLMRoutingConfig            `mapstructure:"routing"`      // data sovereignty
	PricingFile string                       `mapstructure:"pricing_file"` // path to pricing/models.yaml; default "pricing/models.yaml"
}

// Sovereignty deployment modes (feature bet 5.3).
const (
	SovereigntyModeStandard = "standard"
	SovereigntyModeAirGap   = "air_gap"
)

// Data-sovereignty routing modes. These are the single vocabulary used both for
// agent routing (routing.rego) and for the top-level sovereignty.mode provider gate.
const (
	DataSovereigntyEUStrict    = "eu_strict"
	DataSovereigntyEUPreferred = "eu_preferred"
	DataSovereigntyGlobal      = "global"
)

// SovereigntyConfig is the optional sovereignty block from talon.config.yaml.
// When SovereigntyMode is set it is the single source of truth for data
// sovereignty: it supersedes llm.routing.data_sovereignty_mode and gates which
// providers are allowed. DeploymentMode air_gap additionally implies eu_strict.
type SovereigntyConfig struct {
	// SovereigntyMode is the required jurisdiction posture: eu_strict | eu_preferred | global.
	SovereigntyMode    string   `mapstructure:"mode" yaml:"mode"`
	DeploymentMode     string   `mapstructure:"deployment_mode" yaml:"deployment_mode"`
	AllowedEgressHosts []string `mapstructure:"allowed_egress_hosts" yaml:"allowed_egress_hosts"`
}

// Mode returns the normalized deployment mode (standard when unset).
func (c *SovereigntyConfig) Mode() string {
	if c == nil || c.DeploymentMode == "" {
		return SovereigntyModeStandard
	}
	return c.DeploymentMode
}

// AirGapEnabled reports whether transport-level egress guarding is active.
func (c *SovereigntyConfig) AirGapEnabled() bool {
	return c.Mode() == SovereigntyModeAirGap
}

// ComplianceConfig is the optional compliance block from talon.config.yaml.
// It declares org-level facts (controller identity) used to populate auditor
// exports such as the GDPR Art. 30 RoPA. Declared facts only — runtime facts
// come from the signed evidence store.
type ComplianceConfig struct {
	Controller *compliance.ControllerDeclarations `mapstructure:"controller"`
}

// Scanner engine types for the optional scanner block. When the block is
// absent (or type is regex) the built-in regex scanner is used — zero-config
// default, no runtime dependency.
const (
	ScannerTypeRegex    = "regex"
	ScannerTypePresidio = "presidio" // Presidio analyzer REST wire format, rune offsets by default
	ScannerTypeHTTP     = "http"     // Presidio wire format, byte offsets by default (custom engines)
	ScannerTypeLLM      = "llm"      // OpenAI-compatible chat endpoint prompted for NER (e.g. Ollama)
)

// Scanner offset encodings an external engine may declare. Empty means
// "use the type default" (presidio → rune, http → byte).
const (
	ScannerOffsetByte = "byte"
	ScannerOffsetRune = "rune"
)

// Scanner defaults.
const (
	// DefaultScannerTimeout bounds a single external scan call. Failures are
	// fail-closed in enforce mode, so this is also the worst-case added latency
	// before a request is blocked.
	DefaultScannerTimeout = 10 * time.Second
	// DefaultScannerMinScore mirrors classifier.DefaultMinScore (the
	// Presidio-compatible confidence threshold). Kept as a literal here so the
	// config package does not import the classifier.
	DefaultScannerMinScore = 0.5
	// DefaultScannerLanguage is forwarded in Presidio /analyze requests.
	DefaultScannerLanguage = "en"
)

// ScannerLLMConfig is the llm sub-block of the scanner config, used only when
// scanner.type is llm.
type ScannerLLMConfig struct {
	Model      string  `mapstructure:"model" yaml:"model"`           // required, e.g. "llama3.1:8b"
	Confidence float64 `mapstructure:"confidence" yaml:"confidence"` // score assigned to relocated entities; default 0.8
}

// DefaultScannerLLMConfidence is the confidence assigned to LLM-detected
// entities (LLMs emit no scores; relocation makes offsets exact).
const DefaultScannerLLMConfidence = 0.8

// EffectiveConfidence returns the configured entity confidence or the default.
func (l *ScannerLLMConfig) EffectiveConfidence() float64 {
	if l == nil || l.Confidence == 0 {
		return DefaultScannerLLMConfidence
	}
	return l.Confidence
}

// ScannerConfig is the optional scanner block from talon.config.yaml. It
// selects ONE globally active PII scanner engine per Talon instance. External
// engines replace the built-in regex scanner entirely (no result merging) and
// are fail-closed: an adapter timeout/error blocks egress in enforce mode.
type ScannerConfig struct {
	Type           string            `mapstructure:"type" yaml:"type"`
	Endpoint       string            `mapstructure:"endpoint" yaml:"endpoint"` // http(s)://host:port or unix:///path.sock
	Timeout        string            `mapstructure:"timeout" yaml:"timeout"`   // Go duration, default 10s
	MinScore       float64           `mapstructure:"min_score" yaml:"min_score"`
	Language       string            `mapstructure:"language" yaml:"language"`
	OffsetEncoding string            `mapstructure:"offset_encoding" yaml:"offset_encoding"` // ""|byte|rune
	Name           string            `mapstructure:"name" yaml:"name"`                       // detector identity in evidence
	EngineVersion  string            `mapstructure:"engine_version" yaml:"engine_version"`   // operator-declared, recorded in evidence
	Entities       []string          `mapstructure:"entities" yaml:"entities"`               // optional, forwarded to the engine
	HealthCheck    *bool             `mapstructure:"health_check" yaml:"health_check"`       // default true
	LLM            *ScannerLLMConfig `mapstructure:"llm" yaml:"llm"`
}

// EngineType returns the normalized engine type (regex when the block is
// absent or type is empty).
func (s *ScannerConfig) EngineType() string {
	if s == nil || s.Type == "" {
		return ScannerTypeRegex
	}
	return s.Type
}

// IsExternal reports whether an out-of-process scanner engine is configured.
func (s *ScannerConfig) IsExternal() bool {
	return s.EngineType() != ScannerTypeRegex
}

// ParsedTimeout returns the scan timeout (default 10s). validate() guarantees
// the configured value parses, so errors here fall back to the default.
func (s *ScannerConfig) ParsedTimeout() time.Duration {
	if s == nil || s.Timeout == "" {
		return DefaultScannerTimeout
	}
	d, err := time.ParseDuration(s.Timeout)
	if err != nil || d <= 0 {
		return DefaultScannerTimeout
	}
	return d
}

// HealthCheckEnabled reports whether the eager startup probe runs (default true).
func (s *ScannerConfig) HealthCheckEnabled() bool {
	if s == nil || s.HealthCheck == nil {
		return true
	}
	return *s.HealthCheck
}

// EffectiveMinScore returns the configured score threshold or the default.
func (s *ScannerConfig) EffectiveMinScore() float64 {
	if s == nil || s.MinScore == 0 {
		return DefaultScannerMinScore
	}
	return s.MinScore
}

// EffectiveLanguage returns the configured language or the default.
func (s *ScannerConfig) EffectiveLanguage() string {
	if s == nil || s.Language == "" {
		return DefaultScannerLanguage
	}
	return s.Language
}

// CacheConfig is the optional cache block from talon.config.yaml (governed semantic cache).
// When nil or Enabled false, no cache lookup or storage occurs.
type CacheConfig struct {
	Enabled             bool           `mapstructure:"enabled"`                // default false when section present
	DefaultTTL          int            `mapstructure:"default_ttl"`            // seconds; e.g. 3600
	TTLByTier           map[string]int `mapstructure:"ttl_by_tier"`            // optional tier-specific TTLs
	SimilarityThreshold float64        `mapstructure:"similarity_threshold"`   // e.g. 0.92
	MaxEntriesPerTenant int            `mapstructure:"max_entries_per_tenant"` // cap per tenant
}

// Config holds resolved operator-level configuration for a Talon process.
// For tenant-level secrets (LLM API keys, webhook tokens), use the
// secrets vault (internal/secrets.SecretStore).
type Config struct {
	DataDir       string // Base directory for all state (~/.talon)
	SecretsKey    string // AES-256 encryption key for the vault (exactly 32 bytes)
	SigningKey    string // HMAC-SHA256 key for evidence signing (≥32 bytes)
	DefaultPolicy string // Filename of the agent policy file (agent.talon.yaml by default)
	// AgentsDir, when set, is scanned recursively for agent.talon.yaml files —
	// one file per AI use case (#267). It is then authoritative for fleet
	// membership: DefaultPolicy no longer defines an agent (no mode merging).
	// Empty (the default) keeps single-file mode unchanged.
	AgentsDir string
	// AgentsReloadInterval paces the periodic safe config reload (#269):
	// agent files (single-file or agents_dir) are re-scanned on this cadence
	// and valid changes activate atomically; invalid edits keep the
	// last-known-good generation serving. "0" disables reload. Parsed with
	// time.ParseDuration; default DefaultAgentsReloadInterval (2s).
	AgentsReloadInterval string
	// PrincipalsFile, when set, names the optional principal mapping (#644):
	// which further credentials of a use case authenticate which consumer
	// principal, and that principal's department/team. It is scanned and
	// activated with the agent files as one generation. Empty (the default)
	// leaves every use case with its one shared key, exactly as before.
	PrincipalsFile string
	// OrphanRetentionDays bounds cleanup of memory/session rows whose agent
	// has left the catalog (#269). A fixed org-level floor independent of the
	// live fleet; default DefaultOrphanRetentionDays.
	OrphanRetentionDays int
	MaxAttachmentMB     int    // Maximum attachment size in MB
	OllamaBaseURL       string // Ollama API endpoint (operator infrastructure)
	// OllamaMaxNumPredict, when > 0, caps num_predict (output tokens) on every
	// Ollama request — an opt-in ceiling for slow local hosts. 0 (default) means
	// honor the caller's requested output length verbatim.
	OllamaMaxNumPredict int
	LLM                 *LLMConfig         // Optional: llm block from config file (providers, routing)
	Cache               *CacheConfig       // Optional: governed semantic cache (off by default)
	Compliance          *ComplianceConfig  // Optional: declared controller identity for auditor exports
	Sovereignty         *SovereigntyConfig // Optional: air-gap / deployment sovereignty mode
	Scanner             *ScannerConfig     // Optional: external PII scanner engine (built-in regex by default)

	usingDefaultSecretsKey bool
	usingDefaultSigningKey bool
}

// UsingDefaultKeys returns true if either crypto key fell back to
// a generated default. Commands should warn when this is the case.
func (c *Config) UsingDefaultKeys() bool {
	return c.usingDefaultSecretsKey || c.usingDefaultSigningKey
}

// UsingDefaultSecretsKey returns true if the secrets encryption key was derived (not set explicitly).
func (c *Config) UsingDefaultSecretsKey() bool {
	return c.usingDefaultSecretsKey
}

// UsingDefaultSigningKey returns true if the evidence signing key was derived (not set explicitly).
func (c *Config) UsingDefaultSigningKey() bool {
	return c.usingDefaultSigningKey
}

// SecretsDBPath returns the full path to the secrets SQLite database.
func (c *Config) SecretsDBPath() string {
	return filepath.Join(c.DataDir, "secrets.db")
}

// EvidenceDBPath returns the full path to the evidence SQLite database.
func (c *Config) EvidenceDBPath() string {
	return filepath.Join(c.DataDir, "evidence.db")
}

// MemoryDBPath returns the full path to the memory SQLite database.
func (c *Config) MemoryDBPath() string {
	return filepath.Join(c.DataDir, "memory.db")
}

// CacheDBPath returns the full path to the semantic cache SQLite database.
// Only relevant when Config.Cache != nil && Config.Cache.Enabled.
func (c *Config) CacheDBPath() string {
	return filepath.Join(c.DataDir, "cache.db")
}

// EnsureDataDir creates the data directory if it doesn't exist.
func (c *Config) EnsureDataDir() error {
	return os.MkdirAll(c.DataDir, 0o700)
}

// WarnIfDefaultKeys logs a warning when crypto keys are not explicitly set.
// Suppressed when TALON_QUICKSTART=1 or true (e.g. first-time exploration, demos).
func (c *Config) WarnIfDefaultKeys() {
	if isQuickstart() {
		return
	}
	if c.usingDefaultSecretsKey {
		log.Warn().Msg("Using generated default TALON_SECRETS_KEY — set via env var or config file for production")
	}
	if c.usingDefaultSigningKey {
		log.Warn().Msg("Using generated default TALON_SIGNING_KEY — set via env var or config file for production")
	}
}

func isQuickstart() bool {
	v := os.Getenv("TALON_QUICKSTART")
	return v == "1" || v == "true" || v == "TRUE"
}

func init() {
	viper.SetEnvPrefix("TALON")
	viper.AutomaticEnv()
	viper.SetDefault(KeyDefaultPolicy, DefaultPolicy)
	viper.SetDefault(KeyAgentsReloadEvery, DefaultAgentsReloadInterval)
	viper.SetDefault(KeyOrphanRetentionDays, DefaultOrphanRetentionDays)
	viper.SetDefault(KeyMaxAttachmentMB, DefaultMaxAttachMB)
	viper.SetDefault(KeyOllamaBaseURL, DefaultOllamaURL)
}

// Load reads configuration from Viper (which merges env vars, config
// file, and defaults) and returns a validated Config.
func Load() (*Config, error) {
	if fileErr != nil {
		if errors.Is(fileErr, os.ErrNotExist) {
			// Only an explicitly named file can be missing here: the search
			// path's "not found" is the configless default (RecordFileRead).
			return nil, fmt.Errorf("the config file named with --config does not exist: %w — check the path; Talon does not fall back to defaults when the named file is missing", fileErr)
		}
		return nil, fmt.Errorf("the infrastructure config file exists but cannot be used: %w — fix the file or its permissions; Talon does not fall back to defaults while it exists", fileErr)
	}
	if credentialsErr != nil {
		return nil, fmt.Errorf("installation credentials: %w", credentialsErr)
	}
	cfg := &Config{
		DataDir:              resolveDataDir(),
		SecretsKey:           viper.GetString(KeySecretsKey),
		SigningKey:           viper.GetString(KeySigningKey),
		DefaultPolicy:        viper.GetString(KeyDefaultPolicy),
		AgentsDir:            viper.GetString(KeyAgentsDir),
		AgentsReloadInterval: viper.GetString(KeyAgentsReloadEvery),
		PrincipalsFile:       strings.TrimSpace(viper.GetString(KeyPrincipalsFile)),
		OrphanRetentionDays:  viper.GetInt(KeyOrphanRetentionDays),
		MaxAttachmentMB:      viper.GetInt(KeyMaxAttachmentMB),
		OllamaBaseURL:        viper.GetString(KeyOllamaBaseURL),
		OllamaMaxNumPredict:  viper.GetInt(KeyOllamaMaxNumPredict),
		LLM:                  loadLLMConfig(),
		Cache:                loadCacheConfig(),
		Compliance:           loadComplianceConfig(),
		Sovereignty:          loadSovereigntyConfig(),
	}

	scanner, err := loadScannerConfig()
	if err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	cfg.Scanner = scanner
	if cfg.Scanner.EngineType() == ScannerTypeLLM && cfg.Scanner.Endpoint == "" {
		cfg.Scanner.Endpoint = strings.TrimRight(cfg.OllamaBaseURL, "/") + "/v1"
	}

	if cfg.SecretsKey == "" {
		cfg.SecretsKey = deriveDefaultKey(cfg.DataDir, "secrets-encryption")
		cfg.usingDefaultSecretsKey = true
	}
	if cfg.SigningKey == "" {
		cfg.SigningKey = deriveDefaultKey(cfg.DataDir, "evidence-signing--")
		cfg.usingDefaultSigningKey = true
	}

	if err := cfg.resolveSovereignty(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	return cfg, nil
}

// EffectiveSovereigntyMode returns the resolved data-sovereignty mode. The
// top-level sovereignty block is the source of truth: sovereignty.mode wins, and
// deployment_mode air_gap implies eu_strict. Falls back to
// llm.routing.data_sovereignty_mode when no sovereignty block mode is declared.
func (c *Config) EffectiveSovereigntyMode() string {
	if c.Sovereignty != nil {
		if c.Sovereignty.AirGapEnabled() {
			return DataSovereigntyEUStrict
		}
		if c.Sovereignty.SovereigntyMode != "" {
			return c.Sovereignty.SovereigntyMode
		}
	}
	if c.LLM != nil && c.LLM.Routing != nil {
		return c.LLM.Routing.DataSovereigntyMode
	}
	return ""
}

// resolveSovereignty makes the top-level sovereignty block the single source of
// truth for data sovereignty (fail closed). It validates the declared mode,
// reconciles air_gap (which implies eu_strict), and propagates the effective
// mode into llm.routing.data_sovereignty_mode so the routing engine and provider
// gate observe one consistent value. A conflicting llm.routing value is
// overridden with a warning.
func (c *Config) resolveSovereignty() error {
	if c.Sovereignty == nil {
		return nil
	}

	if dm := c.Sovereignty.DeploymentMode; dm != "" && dm != SovereigntyModeStandard && dm != SovereigntyModeAirGap {
		return fmt.Errorf("sovereignty.deployment_mode %q is invalid (use %s or %s)",
			dm, SovereigntyModeStandard, SovereigntyModeAirGap)
	}

	declared := c.Sovereignty.SovereigntyMode
	if !validSovereigntyMode(declared) {
		return fmt.Errorf("sovereignty.mode %q is invalid (use %s, %s, or %s)",
			declared, DataSovereigntyEUStrict, DataSovereigntyEUPreferred, DataSovereigntyGlobal)
	}

	effective := declared
	if c.Sovereignty.AirGapEnabled() {
		if declared != "" && declared != DataSovereigntyEUStrict {
			return fmt.Errorf("sovereignty.deployment_mode air_gap requires sovereignty.mode %s (got %q)",
				DataSovereigntyEUStrict, declared)
		}
		effective = DataSovereigntyEUStrict
	}
	if effective == "" {
		return nil
	}

	if c.LLM == nil {
		c.LLM = &LLMConfig{}
	}
	if c.LLM.Routing == nil {
		c.LLM.Routing = &LLMRoutingConfig{}
	}
	if existing := c.LLM.Routing.DataSovereigntyMode; existing != "" && existing != effective {
		log.Warn().
			Str("sovereignty_mode", effective).
			Str("llm_routing_data_sovereignty_mode", existing).
			Msg("sovereignty.mode supersedes conflicting llm.routing.data_sovereignty_mode")
	}
	c.LLM.Routing.DataSovereigntyMode = effective
	return nil
}

// validSovereigntyMode reports whether m is an accepted data-sovereignty mode
// (empty is accepted: it means "unset").
func validSovereigntyMode(m string) bool {
	switch m {
	case "", DataSovereigntyEUStrict, DataSovereigntyEUPreferred, DataSovereigntyGlobal:
		return true
	default:
		return false
	}
}

// ResolveSovereigntyForGateway merges the sovereignty block declared in the
// gateway config file into the operator config, then re-runs the same
// sovereignty resolution used by Load(). It exists because air-gap deployments
// commonly declare sovereignty in the gateway config file passed to
// `talon serve --gateway-config`, while the operator config may already carry a
// weaker (or empty/standard) sovereignty block that would otherwise mask it.
//
// Precedence is fail-safe: the stronger posture from either source is adopted —
// air_gap is never downgraded, the stricter data-sovereignty mode wins
// (eu_strict > eu_preferred > global), and allowed_egress_hosts are unioned.
// Re-running resolution then propagates the effective mode into
// llm.routing.data_sovereignty_mode and rejects genuine conflicts (e.g.
// deployment_mode air_gap combined with an explicit non-eu_strict mode).
func ResolveSovereigntyForGateway(op *Config, gatewayConfigPath string) error {
	if op == nil || gatewayConfigPath == "" {
		return nil
	}
	gwSov := LoadSovereigntyFromFile(gatewayConfigPath)
	if gwSov == nil {
		return nil
	}
	if op.Sovereignty == nil {
		op.Sovereignty = &SovereigntyConfig{}
	}
	op.Sovereignty.mergeStronger(gwSov)
	return op.resolveSovereignty()
}

// mergeStronger overlays other onto c, adopting the stronger posture per field
// so that a stronger sovereignty declaration in either source is never silently
// downgraded.
func (c *SovereigntyConfig) mergeStronger(other *SovereigntyConfig) {
	if c == nil || other == nil {
		return
	}
	// Deployment mode: air_gap (the stronger posture) wins; otherwise fill gaps.
	if other.AirGapEnabled() {
		c.DeploymentMode = SovereigntyModeAirGap
	} else if c.DeploymentMode == "" {
		c.DeploymentMode = other.DeploymentMode
	}
	// Data-sovereignty mode: the stricter mode wins.
	if sovereigntyModeStrength(other.SovereigntyMode) > sovereigntyModeStrength(c.SovereigntyMode) {
		c.SovereigntyMode = other.SovereigntyMode
	}
	// Allowed egress hosts are additive declarations: union both sources.
	c.AllowedEgressHosts = unionStrings(c.AllowedEgressHosts, other.AllowedEgressHosts)
}

// sovereigntyModeStrength ranks data-sovereignty modes by strictness so the
// stronger posture can be selected during a merge.
func sovereigntyModeStrength(m string) int {
	switch m {
	case DataSovereigntyEUStrict:
		return 3
	case DataSovereigntyEUPreferred:
		return 2
	case DataSovereigntyGlobal:
		return 1
	default:
		return 0
	}
}

// unionStrings returns the de-duplicated union of a and b, preserving order
// (a first, then any new entries from b).
func unionStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, s := range list {
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// DefaultPricingFile is the default path to the LLM pricing table.
const DefaultPricingFile = "pricing/models.yaml"

// PricingPath is the price file a Talon process reads: llm.pricing_file, else
// DefaultPricingFile. A relative path is resolved against baseDir.
func (c *Config) PricingPath(baseDir string) string {
	path := DefaultPricingFile
	if c.LLM != nil && c.LLM.PricingFile != "" {
		path = c.LLM.PricingFile
	}
	if !filepath.IsAbs(path) && baseDir != "" {
		path = filepath.Join(baseDir, path)
	}
	return path
}

// ServedPricingPath is the price file `talon serve` of this installation
// reads: with agents_dir the path belongs to the directory serve runs in,
// otherwise to the directory of the agent policy file.
func (c *Config) ServedPricingPath() string {
	if c.AgentsDir != "" {
		return c.PricingPath(".")
	}
	return c.PricingPath(filepath.Dir(c.DefaultPolicy))
}

// loadLLMConfig reads the optional llm block from Viper. Returns nil when absent.
func loadLLMConfig() *LLMConfig {
	if !viper.IsSet("llm") {
		return nil
	}
	var llm LLMConfig
	if err := viper.UnmarshalKey("llm", &llm); err != nil {
		return nil
	}
	if llm.PricingFile == "" {
		llm.PricingFile = DefaultPricingFile
	}
	// The decoder reads a missing key as false.
	written := viper.GetStringMap("llm.providers")
	for id, p := range llm.Providers {
		if entry, _ := written[id].(map[string]interface{}); entry["enabled"] == nil {
			p.Enabled = true
			llm.Providers[id] = p
		}
	}
	return &llm
}

// Default cache values when the cache section is present.
const (
	DefaultCacheTTL                 = 3600 // 1 hour
	DefaultCacheSimilarity          = 0.92
	DefaultCacheMaxEntriesPerTenant = 10000
)

// loadSovereigntyConfig reads the optional sovereignty block from Viper.
func loadSovereigntyConfig() *SovereigntyConfig {
	if !viper.IsSet("sovereignty") {
		return nil
	}
	var sc SovereigntyConfig
	if err := viper.UnmarshalKey("sovereignty", &sc); err != nil {
		return nil
	}
	return &sc
}

// LoadSovereigntyFromFile reads the sovereignty block from a YAML file path.
// Returns nil when the file does not contain a sovereignty section.
func LoadSovereigntyFromFile(path string) *SovereigntyConfig {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var raw struct {
		Sovereignty *SovereigntyConfig `yaml:"sovereignty"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil
	}
	return raw.Sovereignty
}

// loadComplianceConfig reads the optional compliance block from Viper.
// Returns nil when absent.
func loadComplianceConfig() *ComplianceConfig {
	if !viper.IsSet("compliance") {
		return nil
	}
	var cc ComplianceConfig
	if err := viper.UnmarshalKey("compliance", &cc); err != nil {
		return nil
	}
	return &cc
}

// ControllerDeclarations returns the declared controller identity, or the
// zero value when the compliance block is absent.
func (c *Config) ControllerDeclarations() compliance.ControllerDeclarations {
	if c.Compliance == nil || c.Compliance.Controller == nil {
		return compliance.ControllerDeclarations{}
	}
	return *c.Compliance.Controller
}

// loadScannerConfig reads the optional scanner block from Viper. Unlike the
// other optional blocks, a malformed scanner block is a hard error: silently
// falling back to the built-in regex engine when the operator configured an
// external scanner would be fail-open.
func loadScannerConfig() (*ScannerConfig, error) {
	if !viper.IsSet("scanner") {
		return nil, nil
	}
	var sc ScannerConfig
	if err := viper.UnmarshalKey("scanner", &sc); err != nil {
		return nil, fmt.Errorf("scanner block is malformed: %w", err)
	}
	return &sc, nil
}

// loadCacheConfig reads the optional cache block from Viper. Returns nil when absent.
// When present, Enabled defaults to false so cache is off unless explicitly enabled.
func loadCacheConfig() *CacheConfig {
	if !viper.IsSet("cache") {
		return nil
	}
	var cache CacheConfig
	if err := viper.UnmarshalKey("cache", &cache); err != nil {
		return nil
	}
	// Defaults for optional fields when section exists
	if cache.DefaultTTL <= 0 {
		cache.DefaultTTL = DefaultCacheTTL
	}
	if cache.SimilarityThreshold <= 0 {
		cache.SimilarityThreshold = DefaultCacheSimilarity
	}
	if cache.MaxEntriesPerTenant <= 0 {
		cache.MaxEntriesPerTenant = DefaultCacheMaxEntriesPerTenant
	}
	return &cache
}

// ServeHost is serve.host of the config file: the address `talon serve`
// listens on when --host is not given (#575); "" when unset.
func ServeHost() string { return strings.TrimSpace(viper.GetString("serve.host")) }

// ResolveDataDir is the data directory every command resolves (TALON_DATA_DIR,
// data_dir of the config file, else ~/.talon), without the key checks of
// Load. It fails when the config file exists but cannot be used, because
// the data_dir it may set is then unknown.
func ResolveDataDir() (string, error) {
	if fileErr != nil {
		return "", fileErr
	}
	return resolveDataDir(), nil
}

func resolveDataDir() string {
	if dir := viper.GetString(KeyDataDir); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".talon"
	}
	return filepath.Join(home, ".talon")
}

// deriveDefaultKey produces a deterministic 32-byte fallback key from the
// data directory path and a salt. Uses SHA-256 so the full salt always
// contributes to the output regardless of path length. This is NOT
// cryptographically strong — it exists solely so `talon init && talon run`
// works out of the box while still encrypting data at rest with a
// per-machine-unique key.
func deriveDefaultKey(dataDir, salt string) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("talon:%s:%s", dataDir, salt)))
	return hex.EncodeToString(h[:])
}

func (c *Config) validate() error {
	if err := validateSecretsKey(c.SecretsKey); err != nil {
		return err
	}
	if err := validateSigningKey(c.SigningKey); err != nil {
		return err
	}
	if c.MaxAttachmentMB <= 0 {
		return fmt.Errorf("max_attachment_mb must be positive")
	}
	if err := c.Scanner.validate(); err != nil {
		return err
	}
	return nil
}

// validate checks the scanner block. A nil receiver (block absent) is valid:
// the built-in regex engine is the zero-config default.
func (s *ScannerConfig) validate() error {
	if s == nil {
		return nil
	}
	switch s.EngineType() {
	case ScannerTypeRegex, ScannerTypePresidio, ScannerTypeHTTP, ScannerTypeLLM:
	default:
		return fmt.Errorf("scanner.type %q is invalid (use %s, %s, %s, or %s)",
			s.Type, ScannerTypeRegex, ScannerTypePresidio, ScannerTypeHTTP, ScannerTypeLLM)
	}
	if s.Timeout != "" {
		d, err := time.ParseDuration(s.Timeout)
		if err != nil {
			return fmt.Errorf("scanner.timeout %q is not a valid duration: %w", s.Timeout, err)
		}
		if d <= 0 {
			return fmt.Errorf("scanner.timeout must be positive (got %q)", s.Timeout)
		}
	}
	if s.MinScore < 0 || s.MinScore > 1 {
		return fmt.Errorf("scanner.min_score must be between 0 and 1 (got %v)", s.MinScore)
	}
	switch s.OffsetEncoding {
	case "", ScannerOffsetByte, ScannerOffsetRune:
	default:
		return fmt.Errorf("scanner.offset_encoding %q is invalid (use %s or %s)",
			s.OffsetEncoding, ScannerOffsetByte, ScannerOffsetRune)
	}
	if !s.IsExternal() {
		return nil
	}
	if err := validateScannerEndpoint(s.Endpoint, s.EngineType()); err != nil {
		return err
	}
	if s.EngineType() == ScannerTypeLLM && (s.LLM == nil || s.LLM.Model == "") {
		return fmt.Errorf("scanner.llm.model is required for scanner.type llm")
	}
	return nil
}

// validateScannerEndpoint checks the endpoint URL of an external scanner.
func validateScannerEndpoint(endpoint, engineType string) error {
	if endpoint == "" {
		return fmt.Errorf("scanner.endpoint is required for scanner.type %s", engineType)
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("scanner.endpoint %q is not a valid URL: %w", endpoint, err)
	}
	switch u.Scheme {
	case "http", "https":
		if u.Host == "" {
			return fmt.Errorf("scanner.endpoint %q has no host", endpoint)
		}
	case "unix":
		if u.Path == "" {
			return fmt.Errorf("scanner.endpoint %q has no socket path (use unix:///path/to.sock)", endpoint)
		}
	default:
		return fmt.Errorf("scanner.endpoint scheme %q is unsupported (use http, https, or unix)", u.Scheme)
	}
	return nil
}

// validateSecretsKey accepts either 32 raw bytes or 64 hex characters (decodes to 32 bytes for AES-256).
func validateSecretsKey(key string) error {
	n := len(key)
	if n == 32 {
		return nil
	}
	if n == 64 && cryptoutil.IsHexString(key) {
		decoded, err := hex.DecodeString(key)
		if err != nil || len(decoded) != 32 {
			return fmt.Errorf("secrets_key hex must decode to 32 bytes: %w", err)
		}
		return nil
	}
	return fmt.Errorf("secrets_key must be exactly 32 bytes or 64 hex characters (got %d); set TALON_SECRETS_KEY", n)
}

// validateSigningKey accepts either ≥32 raw bytes or ≥64 hex characters (decoded length ≥32 for HMAC-SHA256).
// Hex is checked first (disjoint from raw) so that hex format is validated; raw is accepted otherwise when n ≥ 32.
func validateSigningKey(key string) error {
	n := len(key)
	if n >= 64 && n%2 == 0 && cryptoutil.IsHexString(key) {
		decoded, err := hex.DecodeString(key)
		if err != nil || len(decoded) < 32 {
			return fmt.Errorf("signing_key hex must decode to at least 32 bytes: %w", err)
		}
		return nil
	}
	if n >= 32 {
		return nil
	}
	return fmt.Errorf("signing_key must be at least 32 bytes or 64+ hex characters (got %d); set TALON_SIGNING_KEY", n)
}
