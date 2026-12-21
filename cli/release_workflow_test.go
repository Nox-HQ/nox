package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type workflowStep struct {
	Name string            `yaml:"name"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	Env  map[string]string `yaml:"env"`
}

// majorTagSteps returns the steps of release.yml's update-major-tag job.
func majorTagSteps(t *testing.T) []workflowStep {
	t.Helper()
	raw, err := os.ReadFile("../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			Steps []workflowStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	job, ok := wf.Jobs["update-major-tag"]
	if !ok {
		t.Fatal("release.yml has no update-major-tag job")
	}
	return job.Steps
}

// The update-major-tag job failed at checkout on every release from v1.71.0
// to v1.73.0 with git's "could not read Username": GitHub rejected
// NOX_TAG_TOKEN, and nothing said so (#1385). The job now checks the token
// before using it and names the secret when it is missing or rejected.
func TestMajorTagJobChecksItsTokenFirst(t *testing.T) {
	steps := majorTagSteps(t)
	probe, checkout := -1, -1
	for i, s := range steps {
		if strings.HasPrefix(s.Uses, "actions/checkout@") && checkout < 0 {
			checkout = i
		}
		if strings.Contains(s.Env["GH_TOKEN"], "secrets.NOX_TAG_TOKEN") && probe < 0 {
			probe = i
		}
	}
	if probe < 0 {
		t.Fatal("update-major-tag has no step that checks NOX_TAG_TOKEN")
	}
	if checkout >= 0 && probe > checkout {
		t.Fatalf("the token is checked at step %d, after the checkout at step %d that uses it", probe, checkout)
	}
	if runtime.GOOS == "windows" {
		t.Skip("the step's script is bash")
	}
	script := steps[probe].Run

	for _, c := range []struct {
		name, token, ghExit string
		wantOK               bool
	}{
		{"token accepted", "github_pat_ok", "0", true},
		{"token rejected", "github_pat_expired", "1", false},
		{"token missing", "", "0", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			bin := t.TempDir()
			gh := "#!/bin/sh\nexit " + c.ghExit + "\n"
			if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(gh), 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-e", "-c", script)
			cmd.Env = []string{
				"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
				"GH_TOKEN=" + c.token,
				"GITHUB_REPOSITORY=Nox-HQ/nox",
				"GITHUB_REF_NAME=v1.73.0",
			}
			out, err := cmd.CombinedOutput()
			if c.wantOK {
				if err != nil {
					t.Fatalf("accepted token failed the job: %v\n%s", err, out)
				}
				return
			}
			if err == nil {
				t.Fatalf("the job went on with a %s token:\n%s", c.name, out)
			}
			if !strings.Contains(string(out), "::error") || !strings.Contains(string(out), "NOX_TAG_TOKEN") {
				t.Errorf("the failure does not name the secret in an error annotation:\n%s", out)
			}
		})
	}
}
