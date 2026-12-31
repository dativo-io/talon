package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/pricecheck"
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
not be. The result gets a new revision.

Without a price file, the built-in list is written as it is. To take every
price of this release instead of your own, move your file away and run this.

The gateway reads prices when it starts: restart ` + "`talon serve`" + ` afterwards.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		cfg, err := config.Load()
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		// A gateway configuration that does not load says nothing here: talon
		// validate and talon doctor report it.
		osc, _ := offlineServeContextFromGateway()
		return runPriceListUpdate(cmd.OutOrStdout(), cfg.ServedPricingPath(), osc.Gateway, costsPricingUpdateDryRun)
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
	// Uncovered are the models of the built-in list that the result still has
	// no price for.
	Uncovered []pricing.Uncovered
	// Before and After are the list without and with the additions.
	Before, After *pricing.PricingTable
	Revision      string // of the result
	Data          []byte // the result, nil when nothing was added
}

type addedPrices struct {
	Provider string
	Models   []string // empty for an alias or a free provider
	Note     string
}

func runPriceListUpdate(w io.Writer, path string, gw *gateway.GatewayConfig, dryRun bool) error {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := writeShippedPriceList(w, path, dryRun); err != nil {
			return err
		}
		renderOpenProviders(w, gw, nil, pricing.Embedded())
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the price list: %w", err)
	}
	up, err := addShippedPrices(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if up.Data != nil && !dryRun {
		if err := writePriceList(path, up.Data, raw); err != nil {
			return err
		}
	}
	renderPriceListUpdate(w, path, up, dryRun)
	renderOpenProviders(w, gw, up.Before, up.After)
	return nil
}

// renderOpenProviders names the enabled gateway providers at which the update
// gives models a price that no company or provider rule limits: there, the
// missing price was all that stopped them.
func renderOpenProviders(w io.Writer, gw *gateway.GatewayConfig, before, after *pricing.PricingTable) {
	var names []string
	for _, o := range pricecheck.Check(pricecheck.Input{Prices: after, Gateway: gw}).Open {
		if o.Priced > before.ModelCount(o.Provider) {
			names = append(names, o.Provider)
		}
	}
	if len(names) > 0 {
		fmt.Fprintf(w, "No allowed_models for %s: a use case without a model list of its own can call every model that has a price there.\n", strings.Join(names, ", "))
	}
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

// writePriceList replaces the file in one step, when it still holds the bytes
// that were read. A symbolic link keeps pointing at the file it points at.
func writePriceList(path string, data, read []byte) error {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolving the price list: %w", err)
	}
	replaced, err := atomicReplaceFile(target, data, read)
	if !replaced {
		return fmt.Errorf("replacing the price list: %w", err)
	}
	if err != nil {
		log.Warn().Err(err).Str("path", target).Msg("the price list is written, but the disk did not confirm it")
	}
	return nil
}

// addShippedPrices adds to the price list raw what pricing.UpdatePlan says the
// list built into this Talon has and it lacks.
func addShippedPrices(raw []byte) (*priceListUpdate, error) {
	before, err := pricing.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w. Correct the file, or move it away and run this command again to write the built-in list", err)
	}
	plan, shipped := before.UpdatePlan(), pricing.Embedded()
	if plan.Refused != "" {
		return nil, errors.New(plan.Refused)
	}
	var doc, src yaml.Node
	if err := oneDocument(raw, &doc); err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(pricing.DefaultModelsYAML(), &src); err != nil {
		return nil, err
	}
	up := &priceListUpdate{Problems: plan.After.Problems(), Uncovered: plan.Uncovered, Differ: differingEntries(before, shipped), Before: before, After: plan.After}
	if len(plan.Additions) == 0 {
		return up, nil
	}
	if err := applyAdditions(documentRoot(&doc), mapValue(documentRoot(&src), "providers"), plan.Additions, up); err != nil {
		return nil, err
	}
	return up, up.finish(&doc, before, plan.After)
}

// oneDocument reads the only YAML document of raw. Talon reads the first one of
// a file with several, and writing that back would lose the others.
func oneDocument(raw []byte, doc *yaml.Node) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(doc); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return errors.New("the file has more than one YAML document (`---`), and Talon reads only the first. Remove the others and run this again")
	}
	return nil
}

// errSharedYAML: the file says the same with less text, in a way that an added
// entry would end up in another place too, or replace what is there.
func errSharedYAML(entry string) error {
	return fmt.Errorf("%s is written with a YAML anchor or merge key that this command cannot extend without changing something else, so nothing was written. Write it out in full, or add the missing models by hand", entry)
}

// differingEntries lists what the list's own entries price differently from the
// built-in ones.
func differingEntries(mine, shipped *pricing.PricingTable) []string {
	var out []string
	for _, id := range slices.Sorted(maps.Keys(shipped.Providers)) {
		theirs := shipped.Providers[id].Models
		stated, free := mine.Stated(id)
		if free && len(theirs) > 0 {
			out = append(out, fmt.Sprintf("%s: every model is free (built in: %d models with prices)", id, len(theirs)))
		}
		for _, model := range slices.Sorted(maps.Keys(theirs)) {
			if at, listed := stated[model]; listed && !at.Equal(theirs[model]) {
				out = append(out, id+": "+model+" "+differingRates(at, theirs[model]))
			}
		}
	}
	return out
}

// applyAdditions writes the additions into the providers of root. theirs are
// the providers of the shipped list, whose comments come along.
func applyAdditions(root, theirs *yaml.Node, additions []pricing.Addition, up *priceListUpdate) error {
	byProvider := make(map[string]pricing.Addition, len(additions))
	for _, a := range additions {
		byProvider[a.Provider] = a
	}
	providers := mappingAt(root, "providers")
	if shared := mapValue(root, "providers"); providers != nil && shared.Kind == yaml.AliasNode {
		// The list gets entries of its own. What the anchor names stays as it is,
		// and a file that is one alias of the whole list is not read back:
		// the YAML library takes it for an expansion attack.
		*shared = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: slices.Clone(providers.Content)}
		providers = shared
	}
	if providers == nil {
		providers = ensureMap(root, "providers") // absent or empty: the list has none
	}
	for i := 0; i+1 < len(theirs.Content); i += 2 {
		key, entry := theirs.Content[i], theirs.Content[i+1]
		add, ok := byProvider[key.Value]
		if !ok {
			continue
		}
		added := addedPrices{Provider: add.Provider}
		if add.New {
			added.Note = newProviderNote(entry)
			providers.Style &^= yaml.FlowStyle
			providers.Content = append(providers.Content, key, entry)
			for _, model := range add.Models {
				added.add(model)
			}
		} else {
			mine := mappingAt(providers, add.Provider)
			if mine == nil {
				return errSharedYAML("providers." + add.Provider)
			}
			models := mappingAt(mine, "models")
			if models == nil {
				return errSharedYAML("providers." + add.Provider + ".models")
			}
			models.Style &^= yaml.FlowStyle // the added entries carry comments
			for j, rows := 0, mapValue(entry, "models"); j+1 < len(rows.Content); j += 2 {
				if model := rows.Content[j]; slices.Contains(add.Models, model.Value) {
					models.Content = append(models.Content, model, rows.Content[j+1])
					added.add(model.Value)
				}
			}
		}
		up.Added = append(up.Added, added)
	}
	return nil
}

// mappingAt returns the mapping m has at key, followed through a YAML alias,
// and nil when there is none.
func mappingAt(m *yaml.Node, key string) *yaml.Node {
	n := mapValue(m, key)
	if n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	return n
}

func newProviderNote(entry *yaml.Node) string {
	if parent := mapValue(entry, "inherit"); parent != nil {
		return "priced like " + parent.Value
	}
	if models := mapValue(entry, "models"); models != nil && len(models.Content) == 0 {
		return "self-hosted, free"
	}
	return ""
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

// finish names the new prices, and reads the bytes that would be written: they
// must say exactly what was planned, which is everything the list said before
// and the additions.
func (up *priceListUpdate) finish(doc *yaml.Node, before, planned *pricing.PricingTable) error {
	base := before.Revision
	if base == "" {
		base = pricing.EmbeddedProvenance().Revision
	}
	digest := planned.Provenance().Digest
	up.Revision = pricing.DerivedRevision(base, digest)
	if digest == pricing.EmbeddedProvenance().Digest {
		up.Revision = pricing.EmbeddedProvenance().Revision
	}
	setRevision(documentRoot(doc), up.Revision)
	writeOutNulls(doc)
	out, err := marshalYAML(doc)
	if err != nil {
		return err
	}
	after, err := pricing.Parse(out)
	if err != nil || !after.SameEntries(planned) || after.Revision != up.Revision || after.Version != before.Version {
		return errSharedYAML("this list")
	}
	up.Data = out
	return nil
}

// setRevision names the prices of the list, above them.
func setRevision(root *yaml.Node, revision string) {
	value := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: revision}
	if mapValue(root, "revision") == nil {
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "providers" {
				root.Content = slices.Insert(root.Content, i, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "revision"}, value)
				return
			}
		}
	}
	setNode(root, "revision", value)
}

func (a *addedPrices) add(model string) {
	a.Models = append(a.Models, model)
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
	if !slices.Equal(mine.PromptTiers, theirs.PromptTiers) {
		out = append(out, fmt.Sprintf("prompt_tiers %s (built in: %s)", tierRates(mine.PromptTiers), tierRates(theirs.PromptTiers)))
	}
	return strings.Join(out, ", ")
}

// tierRates prints where the rates of longer prompts start, and the rates in
// the order of the entry's own. A cache rate that is not stated is a dash.
func tierRates(tiers []pricing.PromptTier) string {
	if len(tiers) == 0 {
		return "none"
	}
	out := make([]string, len(tiers))
	for i, t := range tiers {
		rates := []string{price(t.InputPer1M), price(t.OutputPer1M)}
		for _, cache := range []float64{t.CacheReadPer1M, t.CacheWritePer1M, t.CacheWriteExtendedPer1M} {
			if cache == 0 {
				rates = append(rates, "-")
				continue
			}
			rates = append(rates, price(cache))
		}
		out[i] = fmt.Sprintf("above %d input tokens %s", t.AboveInputTokens, strings.Join(rates, "/"))
	}
	return strings.Join(out, ", ")
}

// price prints a rate as people write it: 0.5, 16, 0.125.
func price(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

func renderPriceListUpdate(w io.Writer, path string, up *priceListUpdate, dryRun bool) {
	switch {
	case len(up.Added) == 0 && len(up.Problems)+len(up.Uncovered) == 0:
		fmt.Fprintf(w, "%s already has a price for every model this Talon prices. Nothing to add.\n", path)
	case len(up.Added) == 0:
		fmt.Fprintf(w, "Nothing to add to %s.\n", path)
	default:
		verb := "Added to"
		if dryRun {
			verb = "Would add to"
		}
		fmt.Fprintf(w, "%s %s, with the prices of this Talon's list (revision %s):\n", verb, path, pricing.EmbeddedProvenance().Revision)
		renderAddedPrices(w, up.Added)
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
	uncovered := make([]string, len(up.Uncovered))
	for i, u := range up.Uncovered {
		uncovered[i] = u.Provider + ": " + firstNames(u.Models, 5)
		if u.Inherits != "" {
			uncovered[i] += " (priced like " + u.Inherits + ", which does not list them)"
		}
	}
	section("Still without a price. Add the ones you use by hand:", uncovered)
	if up.Data != nil && dryRun {
		fmt.Fprintf(w, "The new revision would be %s.\n", up.Revision)
	}
	switch {
	case dryRun:
		fmt.Fprintln(w, "Nothing was written (--dry-run).")
	case up.Data != nil:
		fmt.Fprintf(w, "New revision: %s. Restart talon serve to use it.\n", up.Revision)
	}
}

func renderAddedPrices(w io.Writer, added []addedPrices) {
	for _, a := range added {
		what := strings.Join(a.Models, ", ")
		if a.Note != "" {
			what = strings.TrimSuffix(a.Note+", "+what, ", ")
		}
		fmt.Fprintf(w, "  %-12s %s\n", a.Provider, what)
	}
}

// firstNames lists up to n names and says how many more there are.
func firstNames(names []string, n int) string {
	if len(names) <= n {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:n], ", "), len(names)-n)
}
