package catalog

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func readYAML(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// The tag is signed and pushed by hand and release.yml publishes, so relicta
// must do neither, and must not ask for a key to write notes (#1316).
func TestRelictaOnlyPlans(t *testing.T) {
	var c struct {
		AI      struct{ Enabled bool }
		Plugins []struct {
			Name    string
			Enabled bool
		}
		Versioning struct{ GitTag, GitPush, GitSign *bool }
		Workflow   struct{ AutoCommitChangelog *bool }
	}
	readYAML(t, "../../.relicta.yaml", &c)
	if c.AI.Enabled {
		t.Error("notes need no AI provider")
	}
	for _, p := range c.Plugins {
		if p.Enabled {
			t.Errorf("plugin %s would publish beside release.yml", p.Name)
		}
	}
	for name, v := range map[string]*bool{"gittag": c.Versioning.GitTag, "gitpush": c.Versioning.GitPush, "autocommitchangelog": c.Workflow.AutoCommitChangelog} {
		if v == nil || *v {
			t.Errorf("%s has to be false: the maintainer does that", name)
		}
	}
	if c.Versioning.GitSign == nil || !*c.Versioning.GitSign {
		t.Error("gitsign has to be true: nox tags are signed")
	}
}

// One run on main has to show every check a release needs, and starting it must
// not cancel the run of the push (#1556).
func TestAManualRunOnMainHasEveryReleaseCheck(t *testing.T) {
	var ci struct {
		Concurrency struct{ Group string }
		Jobs        map[string]struct{ Name, If string }
	}
	readYAML(t, "../../.github/workflows/ci.yml", &ci)
	if g := ci.Concurrency.Group; !strings.Contains(g, "github.event_name == 'workflow_dispatch' && github.run_id") {
		t.Errorf("a manual run shares the concurrency group %q with others", g)
	}
	guide, err := os.ReadFile("../../CONTRIBUTING.md")
	if err != nil {
		t.Fatal(err)
	}
	for id, name := range map[string]string{"fuzz": "Fuzz Tests", "deps-audit": "Nox dependency CVE audit"} {
		job := ci.Jobs[id]
		if job.Name != name || !strings.Contains(job.If, "workflow_dispatch") {
			t.Errorf("job %s (%q) does not run by hand: if: %s", id, job.Name, job.If)
		}
		if !strings.Contains(string(guide), name) {
			t.Errorf("the release steps don't name %q", name)
		}
	}
}
