package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/pricing"
)

var costsPricingUpdateDryRun bool

var costsPricingUpdateCmd = &cobra.Command{
	Use:   "update",
	Short: "Add the prices this Talon ships to your price list",
	Long: `Adds to the price list of this installation (llm.pricing_file, by default
pricing/models.yaml) the models and providers that the list built into this
Talon prices and yours does not (#760). A price file replaces the built-in
list, so after an upgrade the models a new release prices are missing from it.

Your prices are never changed: an entry of yours whose price differs from the
built-in list is shown and left as it is. Comments are kept, empty lines may
not be. The result gets a new revision when your list declares one.

Without a price file, the built-in list is written as it is. To take every
price of this release instead of your own, move your file away and run this.

The gateway reads prices when it starts: restart ` + "`talon serve`" + ` afterwards.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		cfg, err := config.Load()
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		return runPriceListUpdate(cmd.OutOrStdout(), cfg.ServedPricingPath(), costsPricingUpdateDryRun)
	},
}

func init() {
	costsPricingCmd.AddCommand(costsPricingUpdateCmd)
	costsPricingUpdateCmd.Flags().BoolVar(&costsPricingUpdateDryRun, "dry-run", false, "show what would be added and write nothing")
}

// priceListUpdate is a price list with the shipped prices it lacked.
type priceListUpdate struct {
	// Added is what was added, per provider in the order of the shipped list.
	Added []addedPrices
	// Differ are the entries of the list that state other prices than the
	// shipped one. They are not changed.
	Differ []string
	// Problems are the entries that state no price. They are not changed.
	Problems []pricing.Problem
	Revision string // of the result, "" when the list declares none
	Data     []byte // the result, nil when nothing was added
}

type addedPrices struct {
	Provider string
	Models   []string // empty for an alias or a free provider
	Note     string
	// Tiered counts the models listed at the rates of their highest tier.
	Tiered int
}

func runPriceListUpdate(w io.Writer, path string, dryRun bool) error {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return writeShippedPriceList(w, path, dryRun)
	}
	if err != nil {
		return fmt.Errorf("reading the price list: %w", err)
	}
	up, err := addShippedPrices(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if up.Data != nil && !dryRun {
		if err := writePriceList(path, up.Data); err != nil {
			return err
		}
	}
	renderPriceListUpdate(w, path, up, dryRun)
	return nil
}

// writeShippedPriceList creates the price file of an installation that has
// none. The prices in use do not change: without a file they are the same.
func writeShippedPriceList(w io.Writer, path string, dryRun bool) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	list := pricing.Embedded()
	what := fmt.Sprintf("the list built into this Talon: %d models, revision %s", list.PricedModels(), list.Revision)
	if dryRun {
		fmt.Fprintf(w, "There is no price list at %s. Would write %s.\nNothing was written (--dry-run).\n", abs, what)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("creating the pricing directory: %w", err)
	}
	//nolint:gosec // G306: a price list is not secret
	if err := createNoReplace(path, pricing.DefaultModelsYAML(), 0o644); err != nil {
		return fmt.Errorf("creating the price list: %w", err)
	}
	fmt.Fprintf(w, "There was no price list at %s. Wrote %s.\nTalon already used these prices, so nothing changes until you edit the file.\n", abs, what)
	return nil
}

// writePriceList replaces the file through a temporary one beside it. A
// symbolic link keeps pointing at the file it points at.
func writePriceList(path string, data []byte) error {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolving the price list: %w", err)
	}
	tmp, err := writeTemp(target, data)
	if err != nil {
		return fmt.Errorf("writing the price list: %w", err)
	}
	defer os.Remove(tmp)
	if err := replaceFile(target, tmp); err != nil {
		return fmt.Errorf("replacing the price list: %w", err)
	}
	return nil
}

// addShippedPrices adds to the price list raw the shipped prices of the models
// it has no price for. No price the list has is changed, also not the one a
// dated model ID gets from the entry of its model.
func addShippedPrices(raw []byte) (*priceListUpdate, error) {
	before, err := pricing.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w. Correct the file, or move it away and run this command again to write the built-in list", err)
	}
	shipped := pricing.Embedded()
	if before.CurrencyCode() != shipped.CurrencyCode() {
		return nil, fmt.Errorf("this list is in %s and the built-in one in %s: Talon does not convert prices, add the missing models by hand", before.CurrencyCode(), shipped.CurrencyCode())
	}
	var doc, src yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(pricing.DefaultModelsYAML(), &src); err != nil {
		return nil, err
	}
	root := documentRoot(&doc)
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("not a price list: it has no `providers:`")
	}
	m := &priceListMerge{before: before, shipped: shipped, providers: ensureMap(root, "providers"), up: &priceListUpdate{Problems: before.Problems(), Revision: before.Revision}}
	theirs := mapValue(documentRoot(&src), "providers")
	for i := 0; i+1 < len(theirs.Content); i += 2 {
		m.provider(theirs.Content[i], theirs.Content[i+1])
	}
	if len(m.up.Added) == 0 {
		return m.up, nil
	}
	return m.up, m.finish(&doc)
}

type priceListMerge struct {
	before, shipped *pricing.PricingTable
	providers       *yaml.Node // of the operator's list
	up              *priceListUpdate
}

// provider adds what one provider of the shipped list has and the operator's
// lacks. key and entry are the nodes of the shipped list.
func (m *priceListMerge) provider(key, entry *yaml.Node) {
	id := key.Value
	mine := mapValue(m.providers, id)
	if mine == nil {
		m.newProvider(key, entry)
		return
	}
	if isAlias(mine) {
		return // it takes over what its parent gets
	}
	models := mapValue(mine, "models")
	if models == nil || models.Kind != yaml.MappingNode {
		return // it states no price: a problem of the list
	}
	if len(models.Content) == 0 {
		if n := m.shipped.ModelCount(id); n > 0 {
			m.up.Differ = append(m.up.Differ, fmt.Sprintf("%s: every model is free (built in: %d models with prices)", id, n))
		}
		return
	}
	added := addedPrices{Provider: id}
	theirs := mapValue(entry, "models")
	for i := 0; theirs != nil && i+1 < len(theirs.Content); i += 2 {
		model := theirs.Content[i].Value
		listed := mapValue(models, model) != nil
		mineAt, known, _ := m.before.Rates(id, model)
		theirsAt, _, _ := m.shipped.Rates(id, model)
		switch {
		case known && listed && mineAt != theirsAt:
			m.up.Differ = append(m.up.Differ, id+": "+model+" "+differingRates(mineAt, theirsAt))
		case known || listed:
			// it has a price, or an entry that states none (a problem)
		default:
			models.Style &^= yaml.FlowStyle // the added entries carry comments
			models.Content = append(models.Content, theirs.Content[i], theirs.Content[i+1])
			added.add(model, theirsAt)
		}
	}
	if len(added.Models) > 0 {
		m.up.Added = append(m.up.Added, added)
	}
}

// newProvider adds a provider the operator's list does not have.
func (m *priceListMerge) newProvider(key, entry *yaml.Node) {
	added := addedPrices{Provider: key.Value}
	if parent := mapValue(entry, "inherit"); parent != nil {
		if !m.pricesAlias(parent.Value) {
			return
		}
		added.Note = "priced like " + parent.Value
	} else if m.shipped.ModelCount(key.Value) == 0 {
		added.Note = "self-hosted, free"
	}
	if theirs := mapValue(entry, "models"); theirs != nil {
		for i := 0; i+1 < len(theirs.Content); i += 2 {
			rates, _, _ := m.shipped.Rates(key.Value, theirs.Content[i].Value)
			added.add(theirs.Content[i].Value, rates)
		}
	}
	m.providers.Style &^= yaml.FlowStyle
	m.providers.Content = append(m.providers.Content, key, entry)
	m.up.Added = append(m.up.Added, added)
}

// isAlias reports whether a provider's entry names one it is priced like.
func isAlias(entry *yaml.Node) bool {
	if entry == nil {
		return false
	}
	parent := mapValue(entry, "inherit")
	return parent != nil && parent.Value != "" && parent.ShortTag() != "!!null"
}

// pricesAlias reports whether parent can price an endpoint that the built-in
// list prices like it. A parent whose entry states no price cannot, nor one
// that is an alias itself: inheriting is one step deep. One that the operator
// declared free says nothing about the other endpoint.
func (m *priceListMerge) pricesAlias(parent string) bool {
	if isAlias(mapValue(m.providers, parent)) {
		return false
	}
	if mine, listed := m.before.Providers[parent]; listed {
		return len(mine.Models) > 0 || m.shipped.ModelCount(parent) == 0
	}
	for i := range m.up.Added {
		if m.up.Added[i].Provider == parent {
			return true
		}
	}
	return false
}

// writeOutNulls writes a value left empty as null, which means the same: inside
// braces the encoder would make an empty text of it, which is not a price.
func writeOutNulls(n *yaml.Node) {
	if n.Kind == yaml.ScalarNode && n.Value == "" && n.ShortTag() == "!!null" {
		n.Value = "null"
	}
	for _, child := range n.Content {
		writeOutNulls(child)
	}
}

// finish names the new prices and checks the result: it loads, and it has
// every price the list had.
func (m *priceListMerge) finish(doc *yaml.Node) error {
	writeOutNulls(doc)
	out, err := marshalYAML(doc)
	if err != nil {
		return err
	}
	after, err := pricing.Parse(out)
	if err != nil {
		return fmt.Errorf("the updated list does not load, nothing was written: %w", err)
	}
	for id, pp := range m.before.Providers {
		for model, was := range pp.Models {
			if is, known, _ := after.Rates(id, model); !known || is != was {
				return fmt.Errorf("the update would change the price of %s on %s, nothing was written", model, id)
			}
		}
	}
	if m.before.Revision != "" {
		digest := after.Provenance().Digest
		m.up.Revision = pricing.DerivedRevision(m.before.Revision, digest)
		if digest == m.shipped.Provenance().Digest {
			m.up.Revision = m.shipped.Revision
		}
		setScalar(documentRoot(doc), "revision", m.up.Revision, "!!str")
		if out, err = marshalYAML(doc); err != nil {
			return err
		}
	}
	m.up.Data = out
	return nil
}

func (a *addedPrices) add(model string, rates pricing.ModelPricing) {
	a.Models = append(a.Models, model)
	if rates.HighestPromptTier {
		a.Tiered++
	}
}

// differingRates lists the rates of an entry that differ from the built-in
// ones, by the names they have in the file.
func differingRates(mine, theirs pricing.ModelPricing) string {
	var out []string
	rate := func(name string, a, b float64) {
		if a != b {
			out = append(out, fmt.Sprintf("%s %s (built in: %s)", name, price(a), price(b)))
		}
	}
	rate("input_per_1m", mine.InputPer1M, theirs.InputPer1M)
	rate("output_per_1m", mine.OutputPer1M, theirs.OutputPer1M)
	rate("cache_read_per_1m", mine.CacheReadPer1M, theirs.CacheReadPer1M)
	rate("cache_write_per_1m", mine.CacheWritePer1M, theirs.CacheWritePer1M)
	rate("cache_write_extended_per_1m", mine.CacheWriteExtendedPer1M, theirs.CacheWriteExtendedPer1M)
	if mine.HighestPromptTier != theirs.HighestPromptTier {
		out = append(out, fmt.Sprintf("highest_prompt_tier %t (built in: %t)", mine.HighestPromptTier, theirs.HighestPromptTier))
	}
	return strings.Join(out, ", ")
}

// price prints a rate as people write it: 0.5, 16, 0.125.
func price(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

func renderPriceListUpdate(w io.Writer, path string, up *priceListUpdate, dryRun bool) {
	if len(up.Added) == 0 {
		fmt.Fprintf(w, "%s already has a price for every model this Talon prices. Nothing to add.\n", path)
	} else {
		verb := "Added to"
		if dryRun {
			verb = "Would add to"
		}
		fmt.Fprintf(w, "%s %s, with the prices of this Talon's list (revision %s):\n", verb, path, pricing.EmbeddedProvenance().Revision)
		tiered := 0
		for _, a := range up.Added {
			what := strings.Join(a.Models, ", ")
			if a.Note != "" {
				what = strings.TrimSuffix(a.Note+", "+what, ", ")
			}
			fmt.Fprintf(w, "  %-12s %s\n", a.Provider, what)
			tiered += a.Tiered
		}
		if tiered > 0 {
			fmt.Fprintf(w, "%d of them are priced by prompt length. They have the highest rates of their provider, so their costs are upper estimates. The comment above each gives the lower rates.\n", tiered)
		}
	}
	section := func(title string, lines []string) {
		if len(lines) == 0 {
			return
		}
		fmt.Fprintln(w, title)
		for _, l := range lines {
			fmt.Fprintln(w, "  "+l)
		}
	}
	section("Not changed, although the built-in list has another price:", up.Differ)
	problems := make([]string, len(up.Problems))
	for i, p := range up.Problems {
		problems[i] = p.String()
	}
	section("Correct by hand:", problems)
	switch {
	case dryRun:
		fmt.Fprintln(w, "Nothing was written (--dry-run).")
	case up.Data != nil && up.Revision != "":
		fmt.Fprintf(w, "New revision: %s. Restart talon serve to use it.\n", up.Revision)
	case up.Data != nil:
		fmt.Fprintln(w, "Restart talon serve to use it.")
	}
}
