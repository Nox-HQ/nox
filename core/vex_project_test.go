package core

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox/core/findings"
)

func TestRemoteName(t *testing.T) {
	for address, want := range map[string]string{
		"git@github.com:acme/shop.git":                 "github.com/acme/shop",
		"https://github.com/acme/shop":                 "github.com/acme/shop",
		"https://user:token@github.com/acme/shop.git/": "github.com/acme/shop",
		"ssh://git@git.acme.dev/acme/shop.git":         "git.acme.dev/acme/shop",
		"":                                             "",
	} {
		if got := remoteName(address); got != want {
			t.Errorf("remoteName(%q) = %q, want %q", address, got, want)
		}
	}
}

func TestVEXProjectKnowsItsNames(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{
		"go.mod":             "module go.acme.dev/shop\n\ngo 1.27\n",
		"web/package.json":   `{"name": "@acme/web"}`,
		"py/pyproject.toml":  "[project]\nname = \"shop-py\"\n",
		"po/pyproject.toml":  "[tool.poetry]\nname = \"shop-po\"\n",
		"rs/Cargo.toml":      "[package]\nname = \"shop-rs\"\n",
		"Dockerfile":         "FROM scratch\n",
		"web/api.dockerfile": "FROM scratch\n",
	} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"init", "-q"}, {"remote", "add", "origin", "git@github.com:acme/shop.git"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	for dir, own := range map[string]string{".": "", "web": "@acme/web", "py": "shop-py", "po": "shop-po", "rs": "shop-rs"} {
		p := vexProject(filepath.Join(root, dir))
		for _, want := range []string{"github.com/acme/shop", "go.acme.dev/shop", own} {
			if want != "" && !slices.Contains(p.Names, want) {
				t.Errorf("%s: names %q, want %q among them", dir, p.Names, want)
			}
		}
		if p.Owner != "acme" {
			t.Errorf("%s: owner %q", dir, p.Owner)
		}
	}
	if n := vexProject(root).Dockerfiles(); n != 2 {
		t.Errorf("%d Dockerfiles, want 2", n)
	}
}

// A waiver for one finding leaves the next one of the same rule visible, and nox says
// why it is (#1516).
func TestAPinnedStatementHidesOnlyItsFinding(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command := func(name string) string {
		return "package a\n\nimport \"os/exec\"\n\nfunc " + name + "(x string) { exec.Command(\"sh\", \"-c\", \"" + name + " \"+x).Run() }\n"
	}
	write("a.go", command("a"))
	write("b.go", command("b"))
	scan := func(vexPath string) (*ScanResult, map[string]findings.Status) {
		res, err := RunScanWithOptions(root, ScanOptions{Offline: true, VEXPath: vexPath})
		if err != nil {
			t.Fatal(err)
		}
		status := map[string]findings.Status{}
		for _, f := range res.Findings.Findings() {
			if f.RuleID == "CMDI-001" {
				status[f.Location.FilePath] = f.Status
			}
		}
		return res, status
	}
	res, before := scan("")
	if len(before) != 2 {
		t.Fatalf("CMDI-001 in %v, want both files", before)
	}
	pin := ""
	for _, f := range res.Findings.Findings() {
		if f.RuleID == "CMDI-001" && f.Location.FilePath == "a.go" {
			pin = f.Fingerprint
		}
	}
	statement := func(fingerprint string) string {
		b, err := json.Marshal(map[string]any{"statements": []map[string]string{{"vulnerability": "CMDI-001", "status": "not_affected", "_nox_fingerprint": fingerprint}}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	write("vex.json", statement(pin))
	if _, got := scan("vex.json"); got["a.go"] != findings.StatusVEXNotAffected || strings.HasPrefix(string(got["b.go"]), "vex") {
		t.Errorf("status %v, want a.go waived and b.go visible", got)
	}
	write("vex.json", statement("gone"))
	res, _ = scan("vex.json")
	if !slices.ContainsFunc(res.Degradations, func(d degrade.Degradation) bool {
		return strings.Contains(d.Detail, "1 statement for CMDI-001 pinned to a finding that is not there")
	}) {
		t.Errorf("nothing said about the statement whose finding is gone: %v", res.Degradations)
	}
}
