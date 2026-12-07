package tests

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// examples/n8n/catalogue.json is the source of truth the website reads from a
// release tag. These checks keep it honest: every path resolves in the same
// tree, the metadata is complete, the workflows are valid and carry no secret,
// the order is deterministic, the advanced refund reference stays listed, and
// no template claims a validation it did not get.

type catalogueTemplate struct {
	ID               string   `json:"id"`
	Title            string   `json:"title"`
	Description      string   `json:"description"`
	Order            int      `json:"order"`
	RecommendedFirst bool     `json:"recommended_first"`
	Category         string   `json:"category"`
	Advantages       []string `json:"advantages"`
	FunctionalNodes  int      `json:"functional_nodes"`
	Credentials      []struct {
		Type string `json:"type"`
		Name string `json:"name"`
	} `json:"credentials"`
	UseCase         string   `json:"use_case"`
	Workflow        string   `json:"workflow"`
	Readme          string   `json:"readme"`
	Policy          []string `json:"policy"`
	Samples         []string `json:"samples"`
	Screenshots     []string `json:"screenshots"`
	TalonMinVersion string   `json:"talon_min_version"`
	Tested          struct {
		Talon string   `json:"talon"`
		N8n   []string `json:"n8n"`
	} `json:"tested"`
	Validation []struct {
		Profile    string `json:"profile"`
		Result     string `json:"result"`
		Evidence   string `json:"evidence"`
		Adaptation string `json:"adaptation"`
	} `json:"validation"`
	Limitations []string `json:"limitations"`
}

type catalogue struct {
	SchemaVersion      int                 `json:"schema_version"`
	Docs               string              `json:"docs"`
	ValidationProfiles map[string]string   `json:"validation_profiles"`
	Templates          []catalogueTemplate `json:"templates"`
}

func TestN8nCatalogue(t *testing.T) {
	raw := readRepoFile(t, "examples/n8n/catalogue.json")
	var c catalogue
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatalf("catalogue.json: %v", err)
	}
	if c.SchemaVersion != 1 {
		t.Errorf("schema_version = %d, want 1", c.SchemaVersion)
	}
	// Nothing machine- or lab-specific belongs in a published catalogue.
	for _, bad := range []string{"/tmp/", "/home/", "sslip.io", "app.n8n.cloud", "talon_uc_"} {
		if strings.Contains(raw, bad) {
			t.Errorf("catalogue.json contains %q", bad)
		}
	}
	mustExist(t, c.Docs)
	checkCatalogueIdentity(t, c.Templates)
	for i := range c.Templates {
		tpl := &c.Templates[i]
		checkCatalogueFields(t, tpl)
		checkCatalogueWorkflow(t, tpl)
		checkCatalogueValidation(t, tpl, c.ValidationProfiles)
	}
}

// checkCatalogueIdentity: unique ids, one recommended first workflow with
// order 1, display orders 1..n, and the refund reference kept.
func checkCatalogueIdentity(t *testing.T, templates []catalogueTemplate) {
	t.Helper()
	ids := map[string]bool{}
	var orders []int
	recommended := 0
	for i := range templates {
		tpl := &templates[i]
		if tpl.ID == "" || ids[tpl.ID] {
			t.Errorf("template id %q is empty or not unique", tpl.ID)
		}
		ids[tpl.ID] = true
		orders = append(orders, tpl.Order)
		if tpl.RecommendedFirst {
			recommended++
			if tpl.Order != 1 {
				t.Errorf("%s: the recommended first workflow must have order 1, has %d", tpl.ID, tpl.Order)
			}
		}
	}
	if recommended != 1 {
		t.Errorf("%d templates are marked recommended_first, want exactly 1", recommended)
	}
	sorted := append([]int(nil), orders...)
	sort.Ints(sorted)
	for i, o := range sorted {
		if o != i+1 {
			t.Errorf("display orders %v must be 1..%d without gaps or repeats", orders, len(orders))
			break
		}
	}
	if !ids["refund-approval"] {
		t.Error("the advanced refund-approval reference must stay in the catalogue")
	}
}

// checkCatalogueFields: the required metadata is present and every referenced
// file exists in this tree.
func checkCatalogueFields(t *testing.T, tpl *catalogueTemplate) {
	t.Helper()
	required := map[string]string{
		"title": tpl.Title, "description": tpl.Description, "category": tpl.Category,
		"use_case": tpl.UseCase, "workflow": tpl.Workflow, "readme": tpl.Readme,
		"talon_min_version": tpl.TalonMinVersion, "tested.talon": tpl.Tested.Talon,
	}
	for name, v := range required {
		if strings.TrimSpace(v) == "" {
			t.Errorf("%s: %s is empty", tpl.ID, name)
		}
	}
	if len(tpl.Advantages) == 0 || len(tpl.Credentials) == 0 || len(tpl.Tested.N8n) == 0 || len(tpl.Validation) == 0 || len(tpl.Limitations) == 0 {
		t.Errorf("%s: advantages, credentials, tested.n8n, validation and limitations must not be empty", tpl.ID)
	}
	files := append([]string{tpl.Workflow, tpl.Readme}, tpl.Policy...)
	files = append(files, tpl.Samples...)
	files = append(files, tpl.Screenshots...)
	for _, p := range files {
		mustExist(t, p)
	}
}

func mustExist(t *testing.T, rel string) {
	t.Helper()
	if rel == "" || filepath.IsAbs(rel) || strings.Contains(rel, "..") {
		t.Errorf("path %q must be repository-relative", rel)
		return
	}
	if _, err := os.Stat(filepath.Join("..", rel)); err != nil {
		t.Errorf("referenced file %s: %v", rel, err)
	}
}

// Credential-shaped values only: a Talon use-case key, a provider key, or a
// non-expression value under a credential-like parameter name.
var secretLike = regexp.MustCompile(`talon_uc_[0-9a-f]{16,}|sk-[A-Za-z0-9_-]{20,}|"(apiKey|api_key|password|secret|accessToken)"\s*:\s*"[^"={]`)

func checkCatalogueWorkflow(t *testing.T, tpl *catalogueTemplate) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", tpl.Workflow))
	if err != nil {
		return // reported by mustExist
	}
	if secretLike.Match(b) {
		t.Errorf("%s: %s contains something that looks like a credential value", tpl.ID, tpl.Workflow)
	}
	var wf struct {
		Nodes []struct {
			Type        string                           `json:"type"`
			Credentials map[string]struct{ Name string } `json:"credentials"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(b, &wf); err != nil {
		t.Errorf("%s: %s is not valid workflow JSON: %v", tpl.ID, tpl.Workflow, err)
		return
	}
	functional := 0
	referenced := map[string]bool{}
	for _, n := range wf.Nodes {
		if n.Type != "n8n-nodes-base.stickyNote" {
			functional++
		}
		for _, cred := range n.Credentials {
			referenced[cred.Name] = true
		}
	}
	if functional != tpl.FunctionalNodes {
		t.Errorf("%s: functional_nodes = %d, the workflow has %d", tpl.ID, tpl.FunctionalNodes, functional)
	}
	for _, cred := range tpl.Credentials {
		if !referenced[cred.Name] {
			t.Errorf("%s: credential %q is listed but no node of the workflow refers to it", tpl.ID, cred.Name)
		}
	}
}

// A validation claim must be backed: a self-hosted pass names an acceptance
// script that imports this very workflow file; an n8n Cloud lab pass says how
// its test copy differed from the shipped file; every other pass names its
// evidence. Profiles outside the documented vocabulary are refused.
func checkCatalogueValidation(t *testing.T, tpl *catalogueTemplate, profiles map[string]string) {
	t.Helper()
	for _, v := range tpl.Validation {
		if _, ok := profiles[v.Profile]; !ok {
			t.Errorf("%s: unknown validation profile %q", tpl.ID, v.Profile)
		}
		switch v.Result {
		case "not_run":
			continue
		case "pass":
		default:
			t.Errorf("%s: %s result %q, want pass or not_run", tpl.ID, v.Profile, v.Result)
			continue
		}
		if strings.TrimSpace(v.Evidence) == "" {
			t.Errorf("%s: %s claims a pass without evidence", tpl.ID, v.Profile)
		}
		switch v.Profile {
		case "self-hosted-acceptance":
			if !strings.HasPrefix(v.Evidence, "scripts/") {
				t.Errorf("%s: a self-hosted pass must name its acceptance script, got %q", tpl.ID, v.Evidence)
				continue
			}
			if !strings.Contains(readRepoFile(t, v.Evidence), tpl.Workflow) {
				t.Errorf("%s: %s does not import %s, so it cannot back this pass", tpl.ID, v.Evidence, tpl.Workflow)
			}
		case "n8n-cloud-lab":
			if strings.TrimSpace(v.Adaptation) == "" {
				t.Errorf("%s: an n8n Cloud lab pass must say how the test copy differed from the shipped file", tpl.ID)
			}
		}
	}
}
