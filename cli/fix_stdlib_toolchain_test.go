package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
)

// #1312: the stdlib fix was `go get toolchain@goX`, which resolves the whole
// requirement graph, so a module whose requirements do not resolve could not
// take a one-line go.mod change. Checking the counterexample the issue asked
// for also showed `go get toolchain@goX` lowers a go line above X
// (go 1.27.0 => 1.26.12). `go mod edit -toolchain=goX` writes the directive
// and touches nothing else.
func TestStdlibToolchainFixApplies(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go toolchain")
	}
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOFLAGS", "-mod=mod")
	cases := []struct {
		name, gomod, wantGo string
	}{
		{"requirements that do not resolve",
			"module example.com/api\n\ngo 1.25.0\n\ntoolchain go1.25.1\n\nrequire github.com/anthropics/anthropic-sdk-go v0.0.0\n", "1.25.0"},
		{"a go line above the fixed release",
			"module example.com/api\n\ngo 1.27.0\n\ntoolchain go1.25.1\n", "1.27.0"},
	}
	goLine := regexp.MustCompile(`(?m)^go (\S+)$`)
	toolchain := regexp.MustCompile(`(?m)^toolchain (\S+)$`)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(c.gomod), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := applyChecked(dir, upgradeAction{pkg: "stdlib", ecosystem: "go", fromVer: "1.25.1", toVersion: "1.26.12", manifest: "go.mod"})
			b, _ := os.ReadFile(filepath.Join(dir, "go.mod"))
			if err != nil {
				t.Fatalf("apply: %v\n%s", err, b)
			}
			if m := toolchain.FindSubmatch(b); len(m) < 2 || string(m[1]) != "go1.26.12" {
				t.Errorf("toolchain line not moved to go1.26.12:\n%s", b)
			}
			if m := goLine.FindSubmatch(b); len(m) < 2 || string(m[1]) != c.wantGo {
				t.Errorf("go line changed, want %s:\n%s", c.wantGo, b)
			}
		})
	}
}
