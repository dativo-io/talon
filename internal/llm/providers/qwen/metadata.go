package qwen

import "github.com/dativo-io/talon/internal/llm"

func qwenMetadata() llm.ProviderMetadata {
	return llm.ProviderMetadata{
		ID:            "qwen",
		DisplayName:   "Qwen (Alibaba Cloud)",
		Jurisdiction:  "CN",
		AIActScope:    "third_country",
		DPAAvailable:  false,
		GDPRCompliant: false,
		Wizard: llm.WizardHint{
			Suffix:          "(CN jurisdiction — blocked in EU strict mode)",
			SuggestEUStrict: false,
			Order:           80,
			// Each has an address and prices of its own. Neither is in the EU,
			// and the region changes nothing about the jurisdiction.
			AvailableRegions: []llm.WizardRegion{
				{ID: "cn-beijing", DisplayName: "China (Beijing)"},
				{ID: "ap-southeast-1", DisplayName: "International (Singapore), the prices of Talon's built-in list"},
			},
		},
	}
}
