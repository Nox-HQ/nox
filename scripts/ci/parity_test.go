// Package ci_test holds the GitHub workflows and the local check scripts in
// this directory to each other. GitHub and a developer's machine run the same
// scripts; these tests fail when the two drift apart.
package ci_test

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	root         = "../.."
	workflowsDir = root + "/.github/workflows"
)

type step struct {
	Name string         `yaml:"name"`
	Uses string         `yaml:"uses"`
	Run  string         `yaml:"run"`
	With map[string]any `yaml:"with"`
}

type job struct {
	If    string `yaml:"if"`
	Steps []step `yaml:"steps"`
}

type workflow struct {
	On   yaml.Node      `yaml:"on"`
	Jobs map[string]job `yaml:"jobs"`
}

// entry says how one job is covered on this side. Exactly one of Runs or
// Local, None, or NotOnPullRequest applies.
type entry struct {
	// Runs are the scripts the job's run steps call, all of them.
	Runs []string `yaml:"runs"`
	// Local are further scripts that stand in for the job here.
	Local []string `yaml:"local"`
	// Actions check something themselves and stay in the workflow.
	Actions []string `yaml:"actions"`
	// None says why nothing here stands in for the job.
	None             string `yaml:"none"`
	NotOnPullRequest bool   `yaml:"not_on_pull_request"`
}

type table struct {
	// SetupActions are the actions a covered job may use: they prepare the
	// runner or keep results, and decide nothing.
	SetupActions []string                    `yaml:"setup_actions"`
	Workflows    map[string]map[string]entry `yaml:"workflows"`
}

func readYAML(t *testing.T, path string, into any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, into); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func triggers(on yaml.Node) []string {
	switch on.Kind {
	case yaml.ScalarNode:
		return []string{on.Value}
	case yaml.SequenceNode:
		var out []string
		for _, n := range on.Content {
			out = append(out, n.Value)
		}
		return out
	case yaml.MappingNode:
		var out []string
		for i := 0; i < len(on.Content); i += 2 {
			out = append(out, on.Content[i].Value)
		}
		return out
	}
	return nil
}

// pullRequestWorkflows reads every workflow that runs on pull requests.
func pullRequestWorkflows(t *testing.T) map[string]workflow {
	t.Helper()
	files, err := filepath.Glob(workflowsDir + "/*.y*ml")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]workflow{}
	for _, f := range files {
		var w workflow
		readYAML(t, f, &w)
		on := triggers(w.On)
		if slices.Contains(on, "pull_request") || slices.Contains(on, "pull_request_target") {
			out[filepath.Base(f)] = w
		}
	}
	if len(out) == 0 {
		t.Fatal("no workflow runs on pull requests: the test would prove nothing")
	}
	return out
}

func readTable(t *testing.T) table {
	t.Helper()
	var tb table
	readYAML(t, "checks.yaml", &tb)
	return tb
}

// tableProblems is the comparison of workflows and table, in both directions.
func tableProblems(flows map[string]workflow, tb table) []string {
	var out []string
	for name, w := range flows {
		for id := range w.Jobs {
			if _, ok := tb.Workflows[name][id]; !ok {
				out = append(out, name+": job "+id+" runs on pull requests and has no entry in checks.yaml")
			}
		}
	}
	for name, jobs := range tb.Workflows {
		for id := range jobs {
			if _, ok := flows[name].Jobs[id]; !ok {
				out = append(out, "checks.yaml names "+name+" job "+id+", which is gone or no longer runs on pull requests")
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestEveryPullRequestJobHasALocalCounterpart(t *testing.T) {
	for _, p := range tableProblems(pullRequestWorkflows(t), readTable(t)) {
		t.Error(p)
	}
}

func TestTheTableComparisonFails(t *testing.T) {
	flows := map[string]workflow{"a.yml": {Jobs: map[string]job{"new": {}}}}
	tb := table{Workflows: map[string]map[string]entry{"a.yml": {"old": {None: "x"}}}}
	got := tableProblems(flows, tb)
	if len(got) != 2 {
		t.Fatalf("want a missing entry and a stale entry, got %q", got)
	}
}

var scriptCall = regexp.MustCompile(`^scripts/ci/([A-Za-z0-9._-]+\.sh)( [^|;&<>` + "`" + `]*)?$`)

// calledScripts returns the scripts a run step calls, and false when the step
// does anything else.
func calledScripts(run string) ([]string, bool) {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(run), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := scriptCall.FindStringSubmatch(line)
		if len(m) == 0 || strings.Contains(m[2], "$(") {
			return nil, false
		}
		out = append(out, m[1])
	}
	return out, true
}

func TestAnInlineStepIsNotAScriptCall(t *testing.T) {
	for _, run := range []string{
		"go vet ./...",
		"scripts/ci/test.sh || true",
		"scripts/ci/test.sh\ngo vet ./...",
		"scripts/ci/test.sh $(curl x)",
	} {
		if _, ok := calledScripts(run); ok {
			t.Errorf("%q passed as a script call", run)
		}
	}
}

func checkScript(t *testing.T, where, name string) {
	t.Helper()
	info, err := os.Stat(name)
	if err != nil {
		t.Errorf("%s: scripts/ci/%s does not exist", where, name)
		return
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		t.Errorf("%s: scripts/ci/%s is not executable", where, name)
	}
}

func TestCoveredJobsRunOnlyTheSharedScripts(t *testing.T) {
	flows, tb := pullRequestWorkflows(t), readTable(t)
	for name, jobs := range tb.Workflows {
		for id, e := range jobs {
			where := name + " " + id
			j := flows[name].Jobs[id]
			kinds := 0
			for _, is := range []bool{len(e.Runs)+len(e.Local) > 0, e.None != "", e.NotOnPullRequest} {
				if is {
					kinds++
				}
			}
			if kinds != 1 {
				t.Errorf("%s: needs exactly one of runs/local, none, not_on_pull_request", where)
				continue
			}
			if e.NotOnPullRequest {
				if !strings.Contains(j.If, "github.event_name ==") || strings.Contains(j.If, "pull_request") {
					t.Errorf("%s: says it does not run on pull requests, but its condition is %q", where, j.If)
				}
				continue
			}
			if e.None != "" {
				continue
			}
			for _, s := range append(slices.Clone(e.Runs), e.Local...) {
				checkScript(t, where, s)
			}
			called := map[string]bool{}
			for _, s := range j.Steps {
				if s.Run != "" {
					scripts, ok := calledScripts(s.Run)
					if !ok {
						t.Errorf("%s: step %q does its work in the workflow; move it into scripts/ci", where, s.Name)
					}
					for _, c := range scripts {
						called[c] = true
					}
				}
				if action, _, _ := strings.Cut(s.Uses, "@"); action != "" && !slices.Contains(tb.SetupActions, action) && !slices.Contains(e.Actions, action) {
					t.Errorf("%s: action %s is not in setup_actions; if it checks something, a script has to do it", where, action)
				}
			}
			for _, s := range e.Runs {
				if !called[s] {
					t.Errorf("%s: checks.yaml says the job runs %s, and it does not", where, s)
				}
				delete(called, s)
			}
			for s := range called {
				t.Errorf("%s: calls %s, which checks.yaml does not list", where, s)
			}
		}
	}
}

func pins(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("versions.env")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(k, "#") {
			out[k] = v
		}
	}
	return out
}

// A version written in a workflow has to be the one the scripts use here.
func TestWorkflowsAndScriptsPinTheSameVersions(t *testing.T) {
	want := pins(t)
	inputs := []struct{ action, input, pin string }{
		{"golangci/golangci-lint-action", "version", "GOLANGCI_LINT_VERSION"},
		{"goreleaser/goreleaser-action", "version", "GORELEASER_VERSION"},
		{"actions/setup-node", "node-version", "NODE_VERSION"},
	}
	seen := map[string]bool{}
	for name, w := range pullRequestWorkflows(t) {
		for _, j := range w.Jobs {
			for _, s := range j.Steps {
				for _, in := range inputs {
					if strings.HasPrefix(s.Uses, in.action+"@") {
						seen[in.action] = true
						if got := s.With[in.input]; got != want[in.pin] {
							t.Errorf("%s: %s %s is %v, versions.env has %s=%q", name, in.action, in.input, got, in.pin, want[in.pin])
						}
					}
				}
			}
		}
	}
	for _, in := range inputs {
		if !seen[in.action] {
			t.Errorf("no job uses %s any more; drop it from this test", in.action)
		}
	}
}

// The Linux container has to build with the Go of go.mod, as setup-go does.
func TestTheContainerUsesTheGoVersionOfGoMod(t *testing.T) {
	read := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	gomod := regexp.MustCompile(`(?m)^go (\S+)`).FindStringSubmatch(read(root + "/go.mod"))
	image := regexp.MustCompile(`(?m)^FROM golang:([0-9.]+)@sha256:[0-9a-f]{64}`).FindStringSubmatch(read("linux/Dockerfile"))
	if gomod == nil || image == nil || gomod[1] != image[1] {
		t.Errorf("go.mod says %v, linux/Dockerfile pins %v", gomod, image)
	}
}

// A job GitHub runs only for some paths must also run when the script that
// does its work changes.
func TestPathFilteredWorkflowsWatchTheirScripts(t *testing.T) {
	tb := readTable(t)
	for name := range pullRequestWorkflows(t) {
		var w workflow
		readYAML(t, filepath.Join(workflowsDir, name), &w)
		// A scalar or list trigger has no paths to check.
		for i := 0; w.On.Kind == yaml.MappingNode && i < len(w.On.Content); i += 2 {
			event, node := w.On.Content[i].Value, w.On.Content[i+1]
			if event != "pull_request" && event != "push" {
				continue
			}
			var trigger struct {
				Paths []string `yaml:"paths"`
			}
			if node.Kind == yaml.MappingNode {
				if err := node.Decode(&trigger); err != nil {
					t.Fatalf("%s: %s: %v", name, event, err)
				}
			}
			if len(trigger.Paths) == 0 {
				continue
			}
			for _, e := range tb.Workflows[name] {
				for _, s := range e.Runs {
					for _, p := range []string{"scripts/ci/" + s, "scripts/ci/lib.sh", "scripts/ci/versions.env"} {
						if !slices.Contains(trigger.Paths, p) {
							t.Errorf("%s: %s paths do not include %s", name, event, p)
						}
					}
				}
			}
		}
	}
}
