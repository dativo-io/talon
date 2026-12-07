package tests

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The release attaches what scripts/n8n-template-packages.py builds (#679):
// one ZIP per catalogued template, each workflow file on its own, and
// talon-n8n-templates.SHA256SUMS. scripts/verify-release.sh (check 7) checks a
// release against the catalogue; this pins the builder itself: the same tree
// gives the same bytes, every catalogued template is packaged, and every
// packaged file is the repository file.
func TestN8nTemplatePackages(t *testing.T) {
	var c catalogue
	if err := json.Unmarshal([]byte(readRepoFile(t, "examples/n8n/catalogue.json")), &c); err != nil {
		t.Fatalf("catalogue.json: %v", err)
	}
	first, second := buildN8nPackages(t), buildN8nPackages(t)

	sums := readFile(t, filepath.Join(first, "talon-n8n-templates.SHA256SUMS"))
	if again := readFile(t, filepath.Join(second, "talon-n8n-templates.SHA256SUMS")); !bytes.Equal(sums, again) {
		t.Fatalf("two builds of the same tree differ:\n%s\n---\n%s", sums, again)
	}

	var want []string
	for _, tpl := range c.Templates {
		want = append(want, "talon-n8n-"+tpl.ID+".zip", path.Base(tpl.Workflow))
	}
	sort.Strings(want)
	var listed []string
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || len(f[0]) != 64 {
			t.Fatalf("malformed checksum line %q", line)
		}
		listed = append(listed, f[1])
	}
	sort.Strings(listed)
	if strings.Join(listed, " ") != strings.Join(want, " ") {
		t.Fatalf("checksum file names %v, catalogue implies %v", listed, want)
	}

	for i := range c.Templates {
		checkN8nPackage(t, first, &c.Templates[i])
	}
}

func buildN8nPackages(t *testing.T) string {
	t.Helper()
	out := t.TempDir()
	cmd := exec.CommandContext(context.Background(), "python3", "-I", filepath.Join("..", "scripts", "n8n-template-packages.py"), out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("running the package builder (python3 is required): %v\n%s", err, b)
	}
	return out
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// checkN8nPackage: the ZIP holds exactly the manifest and the template's
// catalogued files under one top-level directory, byte-identical to the
// repository, and the standalone workflow file is the repository file.
func checkN8nPackage(t *testing.T, dir string, tpl *catalogueTemplate) {
	t.Helper()
	z, err := zip.OpenReader(filepath.Join(dir, "talon-n8n-"+tpl.ID+".zip"))
	if err != nil {
		t.Fatalf("%s: %v", tpl.ID, err)
	}
	defer func() { _ = z.Close() }()

	files := map[string]bool{tpl.Workflow: true, tpl.Readme: true, "manifest.json": true}
	for _, p := range append(append([]string{}, tpl.Policy...), tpl.Samples...) {
		files[p] = true
	}
	seen := map[string]bool{}
	for _, f := range z.File {
		if rel := checkN8nPackageEntry(t, tpl, f, files); rel != "" {
			seen[rel] = true
		}
	}
	for rel := range files {
		if !seen[rel] {
			t.Errorf("%s: %s is not in the package", tpl.ID, rel)
		}
	}
	standalone := readFile(t, filepath.Join(dir, path.Base(tpl.Workflow)))
	if !bytes.Equal(standalone, []byte(readRepoFile(t, tpl.Workflow))) {
		t.Errorf("%s: standalone %s differs from the repository file", tpl.ID, path.Base(tpl.Workflow))
	}
}

// checkN8nPackageEntry checks one ZIP entry and returns its path relative to
// the package directory ("" when it does not belong there).
func checkN8nPackageEntry(t *testing.T, tpl *catalogueTemplate, f *zip.File, files map[string]bool) string {
	t.Helper()
	rel, ok := strings.CutPrefix(f.Name, "talon-n8n-"+tpl.ID+"/")
	if !ok || !files[rel] {
		t.Errorf("%s: entry %q is not catalogued for this template", tpl.ID, f.Name)
		return ""
	}
	rc, err := f.Open()
	if err != nil {
		t.Fatalf("%s: %s: %v", tpl.ID, f.Name, err)
	}
	data, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("%s: %s: %v", tpl.ID, f.Name, err)
	}
	if rel == "manifest.json" {
		var m struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(data, &m); err != nil || m.ID != tpl.ID {
			t.Errorf("%s: manifest.json id %q (%v)", tpl.ID, m.ID, err)
		}
	} else if !bytes.Equal(data, []byte(readRepoFile(t, rel))) {
		t.Errorf("%s: packaged %s differs from the repository file", tpl.ID, rel)
	}
	return rel
}
