package ci_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	auditEmpty   = `{"meta":{"tool_name":"nox"},"findings":[]}`
	auditNoPlan  = "error: reading findings.json: unexpected end of JSON input\n"
	auditNothing = "nox fix: no eligible upgrades found.\n"
)

func auditReport(meta string) string {
	return `{"meta":{"tool_name":"nox",` + meta + `},"findings":[]}`
}

// audit runs deps-audit.py over a made-up report and plan. An empty text leaves
// that file out.
func audit(t *testing.T, report, plan string) (code int, output string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the audit runs on Linux")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	dir := t.TempDir()
	paths := []string{filepath.Join(dir, "findings.json"), filepath.Join(dir, "fix-plan.txt")}
	for i, text := range []string{report, plan} {
		if text == "" {
			continue
		}
		if err := os.WriteFile(paths[i], []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command(python, "-I", filepath.Join("..", "deps-audit.py"), paths[0], paths[1]).CombinedOutput() // #nosec G204 -- the repository's own script
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), string(out)
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0, string(out)
}

func TestDepsAudit(t *testing.T) {
	const fixable = `{"meta":{"tool_name":"nox"},"findings":[{"RuleID":"VULN-001","Status":"new","Message":"made-up advisory","Metadata":{"package":"example.invalid/a","fixed_in":"1.2.0"}}]}`
	degraded := func(kind string, advisory string) string {
		return auditReport(`"degradations":[{"kind":"` + kind + `","detail":"made-up detail","impact":"x"` + advisory + `}]`)
	}
	for name, c := range map[string]struct {
		report, plan string
		code         int
		says         string
	}{
		"complete":                 {auditEmpty, auditNothing, 0, "0 fixable"},
		"a fix to apply":           {fixable, "plan: go get example.invalid/a -> 1.2.0  (VULN-001) in .\n", 1, "fix available — made-up advisory"},
		"an advisory degradation":  {degraded("plugin", `,"advisory":true`), auditNothing, 0, "0 fixable"},
		"a waiver without finding": {degraded("suppression", ""), auditNothing, 0, "0 fixable"},
		"incomplete":               {degraded("osv_lookup", ""), auditNothing, 1, "incomplete scan — osv_lookup: made-up detail"},
		"looked up in part":        {auditReport(`"advisory_lookup":"incomplete"`), auditNothing, 1, "advisory lookup was incomplete"},
		"not looked up":            {auditReport(`"advisory_lookup":"skipped"`), auditNothing, 1, "advisory lookup was skipped"},
		"no plan":                  {auditEmpty, auditNoPlan, 1, "nox fix made no plan"},
		"an empty plan":            {auditEmpty, "\n", 1, "nox fix made no plan"},
		"only upgrades held back":  {auditEmpty, "held: a -> 1.2.0  (VULN-001) in .: held\n", 0, "0 fixable"},
		"only upgrades by hand":    {auditEmpty, "manual: a -> 1.2.0  (VULN-001) in .: edit\n", 0, "0 fixable"},
		"no directory to run in":   {auditEmpty, "skip: a [go]: no go.mod\n", 0, "0 fixable"},
		"no report":                {"", auditNothing, 1, "cannot read the scan report"},
		"a broken report":          {"{", auditNothing, 1, "cannot read the scan report"},
		"not a report":             {"{}", auditNothing, 1, "cannot read the scan report"},
		"no plan file":             {auditEmpty, "", 1, "cannot read the fix plan"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out := audit(t, c.report, c.plan)
			if code != c.code || !strings.Contains(out, c.says) {
				t.Errorf("exit %d, want %d and %q:\n%s", code, c.code, c.says, out)
			}
			if strings.Contains(out, "Traceback") {
				t.Errorf("a traceback:\n%s", out)
			}
		})
	}
}
