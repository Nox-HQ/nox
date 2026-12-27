package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/report"
	"github.com/nox-hq/nox/core/vex"
)

const podHead = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\nspec:\n  containers:\n"

func privilegedContainer(name string) string {
	return "    - name: " + name + "\n      image: " + name + ":1\n      securityContext:\n        privileged: true\n"
}

// Every way out of a scan shows a finding that the statements do not accept: the exit
// code, findings.json, results.sarif, the counts on the terminal and ci-gate.
func TestAFindingOverTheCountLeavesByEveryWayOut(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	pod := filepath.Join(dir, "d.yaml")
	write := func(containers ...string) {
		t.Helper()
		if err := os.WriteFile(pod, []byte(podHead+strings.Join(containers, "")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	document := filepath.Join(out, "vex.json")
	scan := func(args ...string) (int, string) {
		t.Helper()
		return captureCLI(t, func() int {
			return run(append([]string{"scan", dir, "--offline", "--format", "json,sarif", "--output", out}, args...))
		})
	}

	write(privilegedContainer("a"))
	scan()
	if code := runVexInit([]string{"--input", filepath.Join(out, "findings.json"), "--output", document}); code != 0 {
		t.Fatalf("vex init exited %d", code)
	}
	doc, err := vex.LoadVEX(document)
	if err != nil {
		t.Fatal(err)
	}
	for i := range doc.Statements {
		doc.Statements[i].Status = vex.StatusNotAffected
	}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(document, b, 0o644); err != nil {
		t.Fatal(err)
	}
	gate := []string{"ci-gate", "--strict", "--input", filepath.Join(out, "findings.json"), "--baseline", filepath.Join(out, "none.json")}
	if code, said := scan("--vex", document); code != 0 || run(gate) != 0 {
		t.Fatalf("premise: the first finding should be accepted, exit %d:\n%s", code, said)
	}

	for name, containers := range map[string][]string{
		"below": {privilegedContainer("a"), privilegedContainer("b")},
		"above": {privilegedContainer("b"), privilegedContainer("a")},
	} {
		write(containers...)
		code, said := scan("--vex", document)
		if code != 1 {
			t.Errorf("%s: scan exited %d, want 1", name, code)
		}
		if strings.Contains(said, "[results] 0 findings") {
			t.Errorf("%s: the terminal says there is nothing:\n%s", name, said)
		}
		if !strings.Contains(said, "accept 1 finding, not d.yaml:14") {
			t.Errorf("%s: the terminal does not name the finding over the count:\n%s", name, said)
		}
		rep, err := report.LoadPartialFindingsFile(filepath.Join(out, "findings.json"))
		if err != nil {
			t.Fatal(err)
		}
		open, accepted := 0, 0
		for _, f := range rep.Findings {
			if f.RuleID != "IAC-007" {
				continue
			}
			if f.Status.IsActive() {
				open++
			} else {
				accepted++
			}
		}
		if open != 1 || accepted != 1 {
			t.Errorf("%s: findings.json has %d open and %d accepted, want one of each", name, open, accepted)
		}
		named := false
		for _, d := range rep.Meta.Degradations {
			named = named || strings.Contains(d.Detail, "IAC-007") && strings.Contains(d.Detail, "accept 1 finding, not d.yaml:")
		}
		if !named {
			t.Errorf("%s: findings.json does not say which finding is over the count: %v", name, rep.Meta.Degradations)
		}
		raw, err := os.ReadFile(filepath.Join(out, "results.sarif"))
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(strings.ReplaceAll(string(raw), " ", ""), `"ruleId":"IAC-007"`); n != 1 {
			t.Errorf("%s: results.sarif has %d results for IAC-007, want 1", name, n)
		}
		if code := run(gate); code != 1 {
			t.Errorf("%s: ci-gate exited %d, want 1", name, code)
		}
	}
}

// With --fail-on-unwaived, a finding under investigation doesn't fail the scan either, so
// it is counted too.
func TestAFindingOverTheCountFailsOnUnwaived(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	document := filepath.Join(out, "vex.json")
	scan := func(containers ...string) int {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "d.yaml"), []byte(podHead+strings.Join(containers, "")), 0o644); err != nil {
			t.Fatal(err)
		}
		args := []string{"scan", dir, "--offline", "--output", out}
		if _, err := os.Stat(document); err == nil {
			args = append(args, "--vex", document, "--fail-on-unwaived")
		}
		var code int
		captureStdout(t, func() { code = run(args) })
		return code
	}
	scan(privilegedContainer("a"))
	if code := runVexInit([]string{"--input", filepath.Join(out, "findings.json"), "--output", document}); code != 0 {
		t.Fatalf("vex init exited %d", code)
	}
	if code := scan(privilegedContainer("a")); code != 0 {
		t.Fatalf("premise: all findings are under investigation, but the scan exited %d", code)
	}
	if code := scan(privilegedContainer("a"), privilegedContainer("b")); code != 1 {
		t.Errorf("with a second finding the scan exited %d, want 1", code)
	}
}

// What nox says about a VEX document is a hint: the findings decide the gate, not the hint.
func TestAHintAboutAVEXDocumentDoesNotGate(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "d.yaml"), []byte(podHead+privilegedContainer("a")), 0o644); err != nil {
		t.Fatal(err)
	}
	document := filepath.Join(out, "vex.json")
	if err := os.WriteFile(document, []byte(`{"statements": [{"vulnerability": "IAC-007", "status": "not_affected"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	captureStdout(t, func() { run([]string{"scan", dir, "--offline", "--vex", document, "--output", out}) })
	rep, err := report.LoadPartialFindingsFile(filepath.Join(out, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	said := false
	for _, d := range rep.Meta.Degradations {
		if strings.Contains(d.Detail, "without a product") {
			said = true
		}
	}
	if !said {
		t.Fatalf("premise: nox should have a hint about the statement, got %v", rep.Meta.Degradations)
	}
	if code := run([]string{"ci-gate", "--strict", "--input", filepath.Join(out, "findings.json")}); code != 0 {
		t.Errorf("ci-gate exited %d for a hint; nothing critical or high is open", code)
	}
}
