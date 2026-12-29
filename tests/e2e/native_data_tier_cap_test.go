//go:build e2e

package e2e

import (
	"slices"
	"strings"
	"testing"

	"github.com/dativo-io/talon/internal/modelgov/modelgovtest"
)

// harmless is a prompt in which the scanner detects nothing: tier 0.
const harmless = "Say hello in one short sentence"

// max_data_tier binds a native run as it binds a gateway request (#432
// review). With the cap at 0, a tier 1 prompt is refused with
// data_tier_exceeded on every way in and nothing is sent; the dry run says
// DENIED and `talon validate` names the tiers no run is sent for. A tier 0
// prompt is the control: it is sent once. The cap is set once by the company
// and once by the use case, and the refusal names the layer.
func TestE2E_NativeRun_DataTierCapBindsEveryPath(t *testing.T) {
	const code = "data_tier_exceeded"
	for _, level := range []struct {
		name, layer string
		constraints map[string]any
		policies    map[string]any
	}{
		{
			name: "company", layer: "organization restriction",
			constraints: map[string]any{"max_data_tier": 0},
		},
		{
			name: "use case", layer: "agent restriction",
			policies: map[string]any{"data_classification": map[string]any{"input_scan": true, "output_scan": false, "redact_input": false, "max_data_tier": 0}},
		},
	} {
		t.Run(level.name, func(t *testing.T) {
			f := newTwoPaths(t, "", modelgovtest.OpenAIModel, level.constraints, level.policies)
			refused := func(t *testing.T, path string, o outcome) {
				t.Helper()
				if o.allowed || o.openAI != 0 || o.ollama != 0 {
					t.Errorf("%s: a tier %d prompt above the cap of 0 was not refused before a provider was called: %s", path, modelgovtest.Tier, o)
				}
				if !strings.Contains(o.reason, code) || !strings.Contains(o.reason, level.layer) {
					t.Errorf("%s: told %q, want %s and the %s", path, o.reason, code, level.layer)
				}
			}

			native := f.native(t, modelgovtest.Prompt)
			refused(t, "talon run", native)
			dry := f.native(t, "--dry-run", modelgovtest.Prompt)
			refused(t, "talon run --dry-run", dry)
			chat, api := f.served(t, modelgovtest.OpenAI, modelgovtest.OpenAIModel)
			refused(t, "Chat Completions", chat)
			refused(t, "run API", api)

			// One decision: the signed records give the gateway's reasons.
			for path, o := range map[string]outcome{"talon run": native, "run API": api} {
				if !slices.Equal(o.record.PolicyDecision.Reasons, chat.record.PolicyDecision.Reasons) {
					t.Errorf("the records disagree on the reasons:\n\t%s %q\n\tChat Completions %q", path, o.record.PolicyDecision.Reasons, chat.record.PolicyDecision.Reasons)
				}
				if o.record.Execution.ModelUsed != "" || o.record.Execution.Cost != 0 {
					t.Errorf("%s: the record of a refused run has an execution: model %q, cost %v", path, o.record.Execution.ModelUsed, o.record.Execution.Cost)
				}
			}

			// Below the cap the run is sent, once.
			if o := f.native(t, harmless); !o.allowed || o.openAI != 1 || o.ollama != 0 {
				t.Errorf("a tier 0 prompt under a cap of 0 goes to %s once: %s", modelgovtest.OpenAI, o)
			}

			// validate names both tiers above the cap, and the setting.
			f.count(outcome{})
			_, errOut, exit := RunTalon(t, f.dir, f.env, "validate")
			if exit != 0 {
				t.Fatalf("validate: exit %d\n%s", exit, errOut)
			}
			for _, want := range []string{
				"talon run refuses every run with tier 1 data",
				"talon run refuses every run with tier 2 data",
				code, "max_data_tier",
			} {
				if !strings.Contains(errOut, want) {
					t.Errorf("validate does not say %q:\n%s", want, errOut)
				}
			}
			if strings.Contains(errOut, "talon run refuses every run with tier 0 data") {
				t.Errorf("validate names tier 0, which is at the cap:\n%s", errOut)
			}
			if o := f.count(outcome{}); o.openAI != 0 || o.ollama != 0 {
				t.Errorf("validate called a provider: %s", o)
			}
		})
	}
}
