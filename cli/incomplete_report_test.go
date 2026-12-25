package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/analyzers/ai"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/report"
)

// A report in which an analyzer stopped is not a complete one. Every command that
// reads a findings.json refuses it, or says so itself.
func TestCommandsRefuseIncompleteReport(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, ds ...report.Degradation) string {
		rep := report.JSONReport{Meta: report.Meta{ToolName: "nox", ToolVersion: "1", Degradations: ds}, Findings: []findings.Finding{}}
		data, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	stopped := write("stopped.json", report.Degradation{Kind: report.AnalyzerPanic, Detail: "the odd analyzer stopped on a.go: panic"})
	complete := write("complete.json", report.Degradation{Kind: "plugin", Detail: "not listed", Advisory: true})
	out := filepath.Join(dir, "out")
	t.Setenv("GITHUB_REPOSITORY", "")
	for _, c := range []struct {
		name string
		args []string
		says bool // goes on, and says what is missing
	}{
		{name: "badge", args: []string{"badge", "--input", "IN", "--output", out + ".svg"}},
		{name: "annotate", args: []string{"annotate", "--input", "IN", "--pr", "1", "--repo", "a/b"}},
		{name: "vex init", args: []string{"vex", "init", "--input", "IN", "--output", out + ".vex"}},
		{name: "confirm", args: []string{"confirm", "--findings", "IN", "--target", "http://127.0.0.1:1", "--route", "/x", "--authorize"}},
		{name: "attack plan", args: []string{"attack", "plan", "--findings", "IN", "--output", out + ".plan"}},
		{name: "show", args: []string{"show", "--input", "IN", "--json"}},
		{name: "fix", args: []string{"fix", "--input", "IN", "--dry-run"}},
		{name: "fix plan", args: []string{"fix", "plan", "--input", "IN"}},
		{name: "verify-secrets", args: []string{"verify-secrets", "--input", "IN"}},
		{name: "compliance", args: []string{"compliance", "iso27001", "--findings", "IN", "--out", out}},
		{name: "ci-gate", args: []string{"ci-gate", "--input", "IN"}, says: true},
		{name: "advisories", args: []string{"advisories", "--input", "IN"}, says: true},
		{name: "model", args: []string{"model", "--findings", "IN", "--out", out}, says: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			with := func(path string) (int, string) {
				args := append([]string(nil), c.args...)
				for i := range args {
					if args[i] == "IN" {
						args[i] = path
					}
				}
				return captureCLI(t, func() int { return run(args) })
			}
			code, log := with(stopped)
			if !c.says && code != 2 {
				t.Errorf("exit %d on an incomplete report, want 2\n%s", code, log)
			}
			want := "the odd analyzer stopped on a.go"
			if c.name == "model" {
				log += readAll(t, out)
				want = "did not complete"
			}
			if !strings.Contains(log, want) {
				t.Errorf("does not say what is missing:\n%s", log)
			}
			if _, log := with(complete); strings.Contains(log, "incomplete, which is a defect") {
				t.Errorf("refuses a complete report:\n%s", log)
			}
		})
	}
}

func TestAgentGraphRefusesIncompleteInventory(t *testing.T) {
	for incomplete, want := range map[string]int{"": 0, "the ai analyzer stopped on a.go: panic": 2} {
		inv := ai.NewInventory()
		inv.Incomplete = incomplete
		in := filepath.Join(t.TempDir(), "ai.inventory.json")
		if err := inv.WriteFile(in); err != nil {
			t.Fatal(err)
		}
		code, log := captureCLI(t, func() int { return run([]string{"agent-graph", "--input", in}) })
		if code != want || !strings.Contains(log, incomplete) {
			t.Errorf("exit %d, want %d\n%s", code, want, log)
		}
	}
}

func readAll(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
	}
	return b.String()
}
