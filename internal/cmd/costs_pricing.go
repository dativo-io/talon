package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

var costsPricingJSON bool

// Pricing states of `talon costs pricing`.
const (
	pricingLoadedMatchesFile = "loaded_matches_file"
	pricingLoadedDiffers     = "loaded_differs_from_file"
	pricingNeverActivated    = "not_activated"
	pricingUnverified        = "activation_unverified"
)

// PricingStatus is the `talon costs pricing --json` contract (#583): the
// pricing a process would load from disk now, next to the pricing the last
// `talon serve` start of this installation actually loaded.
type PricingStatus struct {
	OnDisk         pricing.Provenance  `json:"on_disk"`
	Embedded       pricing.Provenance  `json:"embedded"`
	LastActivation *PricingActivatedAt `json:"last_activation,omitempty"`
	State          string              `json:"state"`
	Reason         string              `json:"reason"`
}

// PricingActivatedAt is a recorded activation, its time and whether its
// signature verifies.
type PricingActivatedAt struct {
	evidence.PricingActivation
	ActivatedAt time.Time `json:"activated_at"`
	Verified    bool      `json:"signature_verified"`
}

var costsPricingCmd = &cobra.Command{
	Use:   "pricing",
	Short: "Which pricing is on disk and which pricing Talon last loaded",
	Long: `Shows the pricing a process would load now (its source, revision and
semantic digest) next to the pricing the last ` + "`talon serve`" + ` start of this
installation recorded as loaded (#583). Pricing is restart-required: an edited
file is not in effect until the next start, and a revision that names other
prices than before is refused at start.

` + "`talon costs pricing update`" + ` adds the prices this Talon ships that the file
lacks.`,
	RunE: costsPricing,
}

func costsPricing(cmd *cobra.Command, _ []string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	// Prices can be looked at before the first start created the data folder.
	if err := cfg.EnsureDataDir(); err != nil {
		return fmt.Errorf("creating data directory: %w", err)
	}
	store, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
	if err != nil {
		return fmt.Errorf("opening evidence store: %w", err)
	}
	defer store.Close()
	act, at, verified, err := store.LatestPricingActivation(cmd.Context(), evidence.PricingProcessServe)
	if err != nil {
		return err
	}
	st := pricingStatus(loadPricingTable(cfg, "").Provenance(), act, at, verified)
	out := cmd.OutOrStdout()
	if costsPricingJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	renderPricingStatus(out, st)
	return nil
}

func pricingStatus(onDisk pricing.Provenance, act *evidence.PricingActivation, at time.Time, verified bool) PricingStatus {
	st := PricingStatus{OnDisk: onDisk, Embedded: pricing.EmbeddedProvenance()}
	if act != nil {
		st.LastActivation = &PricingActivatedAt{PricingActivation: *act, ActivatedAt: at, Verified: verified}
	}
	switch {
	case act == nil:
		st.State, st.Reason = pricingNeverActivated, "no `talon serve` start of this installation recorded its pricing"
	case !verified:
		st.State, st.Reason = pricingUnverified, "the last recorded activation fails signature verification: which pricing was loaded cannot be established"
	case act.Digest == onDisk.Digest:
		st.State, st.Reason = pricingLoadedMatchesFile, "the last start loaded the prices on disk"
	default:
		st.State, st.Reason = pricingLoadedDiffers, "the prices on disk differ from those the last start loaded: they take effect at the next start"
	}
	return st
}

func renderPricingStatus(w io.Writer, st PricingStatus) {
	line := func(label string, p pricing.Provenance) {
		where := p.Source
		if p.Path != "" {
			where += " " + p.Path
		}
		rev := p.Revision
		if rev == "" {
			rev = "(none declared)"
		}
		fmt.Fprintf(w, "  %-16s %s · revision %s · %s · %s\n", label, where, rev, p.Currency, p.Digest)
		if p.FallbackReason != "" {
			fmt.Fprintf(w, "  %-16s the configured file is %s; the embedded catalogue is used\n", "", p.FallbackReason)
		}
		if p.RevisionProblem != "" {
			fmt.Fprintf(w, "  %-16s %s: `talon serve` refuses to start on it\n", "", p.RevisionProblem)
		}
	}
	fmt.Fprintln(w, "Pricing:")
	line("on disk", st.OnDisk)
	if a := st.LastActivation; a != nil {
		line("last loaded", pricing.Provenance{Source: a.Source, Path: a.Path, Revision: a.Revision, Digest: a.Digest, Currency: a.Currency, FallbackReason: a.FallbackReason})
		fmt.Fprintf(w, "  %-16s %s\n", "loaded at", a.ActivatedAt.Format(time.RFC3339))
	}
	fmt.Fprintf(w, "  %-16s %s: %s\n", "state", st.State, st.Reason)
}

func init() {
	costsCmd.AddCommand(costsPricingCmd)
	costsPricingCmd.Flags().BoolVar(&costsPricingJSON, "json", false, "output as JSON")
}
