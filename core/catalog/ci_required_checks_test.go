package catalog

import (
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// GitHub skips a job when one it needs has failed, and counts a skipped required
// check as passed. So a job that gates a merge may only need jobs whose own
// failure blocks the merge: with `needs: [lint, test]`, a missing macOS runner
// skipped the precision gates without anybody seeing it.
func TestMergeGatesNeedOnlyRequiredJobs(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Name  string    `yaml:"name"`
			Needs yaml.Node `yaml:"needs"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &workflow); err != nil {
		t.Fatal(err)
	}
	// Required on main, and running on every pull request whatever else fails.
	required := []string{"lint"}
	for id, name := range map[string]string{"build": "Build & Scan", "pr-gate": "Nox PR Gate (high/critical)"} {
		job, ok := workflow.Jobs[id]
		if !ok || job.Name != name {
			t.Errorf("job %q is not %q any more: update this test and the branch protection", id, name)
			continue
		}
		needs := []string{job.Needs.Value}
		for _, n := range job.Needs.Content {
			needs = append(needs, n.Value)
		}
		for _, n := range needs {
			if n != "" && !slices.Contains(required, n) {
				t.Errorf("%s needs %q: when that fails, this check is skipped and counts as passed", name, n)
			}
		}
	}
}
