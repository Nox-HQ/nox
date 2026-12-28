package core

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

// #1281: a workflow of the repository's own organisation at a movable ref is
// medium, with the reason in the text; anybody else's stays high.
func TestAWorkflowOfTheSameOrganisationIsMedium(t *testing.T) {
	scan := func(t *testing.T, remote string) map[string]findings.Finding {
		t.Helper()
		dir := t.TempDir()
		wf := filepath.Join(dir, ".github", "workflows")
		if err := os.MkdirAll(wf, 0o750); err != nil {
			t.Fatal(err)
		}
		const ci = "on: push\npermissions: {}\njobs:\n" +
			"  own:\n    uses: Acme/shared/.github/workflows/x.yml@main\n" +
			"  other:\n    uses: someone/shared/.github/workflows/x.yml@main\n" +
			"  action:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: acme/setup@main\n      - uses: acme/shared/.github/workflows/setup@main\n"
		if err := os.WriteFile(filepath.Join(wf, "ci.yml"), []byte(ci), 0o600); err != nil {
			t.Fatal(err)
		}
		if remote != "" {
			for _, args := range [][]string{{"init", "-q"}, {"remote", "add", "origin", remote}} {
				if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil { //nolint:gosec // fixed arguments
					t.Fatalf("git %v: %v %s", args, err, out)
				}
			}
		}
		res, err := RunScanWithOptions(dir, ScanOptions{Offline: true})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]findings.Finding{}
		for _, f := range res.Findings.Findings() {
			if f.RuleID == "IAC-013" {
				got[map[int]string{5: "own", 7: "other", 11: "action", 12: "action in that folder"}[f.Location.StartLine]] = f
			}
		}
		return got
	}
	t.Setenv("GITHUB_ACTIONS", "") // the tests run there too
	for remote, want := range map[string]findings.Severity{
		"https://github.com/acme/app.git":         findings.SeverityMedium,
		"git@github.com:acme/app.git":             findings.SeverityMedium,
		"https://github.com/acme-evil/app.git":    findings.SeverityHigh,
		"https://git.example.test/acme/app.git":   findings.SeverityHigh, // that acme is not GitHub's
		"https://github.com/someone-else/app.git": findings.SeverityHigh,
		"": findings.SeverityHigh,
	} {
		t.Run(remote, func(t *testing.T) {
			got := scan(t, remote)
			own := got["own"]
			if own.Severity != want {
				t.Errorf("the own workflow is %q, want %q", own.Severity, want)
			}
			if want == findings.SeverityMedium && (!strings.Contains(own.Message, "same organisation") || !strings.Contains(own.Message, "taken from the git remote origin") || own.Metadata[findings.MetaRuleSeverity] != "high") {
				t.Errorf("the reason is missing: %q %v", own.Message, own.Metadata)
			}
			for _, k := range []string{"other", "action", "action in that folder"} {
				if got[k].Severity != findings.SeverityHigh {
					t.Errorf("%s is %q, want high", k, got[k].Severity)
				}
			}
		})
	}

	// In GitHub Actions the owner it reports counts, not the one in the scanned folder.
	t.Setenv("GITHUB_ACTIONS", "true")
	for _, c := range []struct {
		reported, remote, source string
		want                     findings.Severity
	}{
		{"acme", "https://github.com/acme/app.git", "the git remote origin", findings.SeverityMedium},
		{"Acme", "https://github.com/fork/app.git", "GitHub Actions", findings.SeverityMedium},
		{"victim", "https://github.com/acme/app.git", "", findings.SeverityHigh},
		{"acme", "", "", findings.SeverityHigh},
	} {
		t.Run("Actions reports "+c.reported+", remote "+c.remote, func(t *testing.T) {
			t.Setenv("GITHUB_REPOSITORY_OWNER", c.reported)
			own := scan(t, c.remote)["own"]
			if own.Severity != c.want || !strings.Contains(own.Message, c.source) || own.Metadata["owner_source"] != c.source {
				t.Errorf("got %q from %q: %s", own.Severity, own.Metadata["owner_source"], own.Message)
			}
		})
	}
}
