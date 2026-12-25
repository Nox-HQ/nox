package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A scan that stops without a report has no finding count. The action called it
// 0, the count of a clean scan, or counted, posted and handed on the reports of
// an earlier run (#1432).
func TestActionStoppedScan(t *testing.T) {
	skipActionOnWindows(t)
	const report = `printf '"RuleID"\n"RuleID"\n' > "$out/findings.json"; `
	all := []string{"findings.json", "ai.inventory.json", "results.sarif", "results.full.sarif", "sbom.cdx.json", "sbom.spdx.json", "report.html"}
	for _, tc := range []struct {
		name, format, scan string
		older              []string
		code               int
		count              string
		outputs            []string // set besides findings-count and exit-code
		left               []string // in the output directory afterwards
		annotates          bool
		summary            string
	}{
		{name: "stopped", format: "sarif", scan: "exit 2", code: 2, summary: "No report"},
		{name: "stopped by a signal", format: "sarif", scan: "exit 137", code: 137, summary: "No report"},
		{name: "stopped, older reports", format: "all", scan: "exit 2", older: all, code: 2, summary: "No report"},
		{name: "stopped, older reports it would not write", format: "json,cdx", scan: "exit 2", older: all, code: 2,
			left: []string{"report.html", "results.full.sarif", "results.sarif", "sbom.spdx.json"}, summary: "No report"},
		{name: "older sarif of another format's run", format: "json", scan: report + "exit 1", older: []string{"results.sarif"}, code: 1,
			count: "2", outputs: []string{"findings-file"}, left: []string{"findings.json", "results.sarif"}, annotates: true, summary: "2 finding(s) detected"},
		{name: "incomplete, with a report", format: "sarif", scan: report + `echo '"ruleId"' > "$out/results.sarif"; exit 2`, older: all[:4], code: 2,
			count: "2", outputs: []string{"findings-file", "sarif-file"}, left: []string{"findings.json", "results.sarif"}, annotates: true, summary: "2 finding(s) detected"},
		{name: "an analyzer stopped", format: "sarif", scan: `printf '"RuleID"\n{\n  "kind": "analyzer_panic",\n' > "$out/findings.json"; echo > "$out/results.sarif"; exit 2`, code: 2,
			left: []string{"findings.json", "results.sarif"}, annotates: true, summary: "Incomplete: a check stopped"},
		{name: "clean", format: "json", scan: `echo '{}' > "$out/findings.json"`, older: all[:1],
			count: "0", outputs: []string{"findings-file"}, left: []string{"findings.json"}, annotates: true, summary: "No findings detected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "out")
			nox := "#!/usr/bin/env bash\nout='" + out + "'\n" + `case "$*" in
"scan -h") echo '  -sarif-gating-only' >&2; exit 2 ;;
annotate*) echo annotated; exit 0 ;;
esac
` + tc.scan + "\n"
			if err := os.WriteFile(filepath.Join(dir, "nox"), []byte(nox), 0o700); err != nil { //nolint:gosec // the stand-in has to be executable
				t.Fatal(err)
			}
			writeOlderReports(t, out, tc.older)
			code, log := runAction(t, dir, "INPUT_PATH=.", "INPUT_FORMAT="+tc.format, "INPUT_SARIF_FINDINGS=all")
			if code != tc.code {
				t.Errorf("exit %d, want %d\n%s", code, tc.code, log)
			}
			got := actionOutputs(t, dir)
			if count, set := got["findings-count"]; !set || count != tc.count {
				t.Errorf("findings-count = %q (set: %v), want %q", count, set, tc.count)
			}
			for _, name := range []string{"findings-file", "sarif-file", "sarif-full-file"} {
				if want := strings.Contains(" "+strings.Join(tc.outputs, " ")+" ", " "+name+" "); (got[name] != "") != want {
					t.Errorf("%s = %q, want it set: %v", name, got[name], want)
				}
			}
			if left := dirNames(t, out); strings.Join(left, " ") != strings.Join(tc.left, " ") {
				t.Errorf("reports left: %v, want %v", left, tc.left)
			}
			if annotated := strings.Contains(log, "annotated"); annotated != tc.annotates {
				t.Errorf("annotated = %v, want %v\n%s", annotated, tc.annotates, log)
			}
			summary, _ := os.ReadFile(filepath.Join(dir, "summary"))
			if !strings.Contains(string(summary), tc.summary) {
				t.Errorf("the job summary does not say %q:\n%s", tc.summary, summary)
			}
			if tc.count == "" && strings.Contains(string(summary)+log, "finding(s)") {
				t.Errorf("counts findings nobody counted:\n%s\n%s", summary, log)
			}
		})
	}
}

// The step also stops before nox runs: on a misspelt setting, or when the
// download fails. A later step that runs always() would upload what is there.
func TestActionStoppedBeforeScan(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	writeOlderReports(t, out, []string{"findings.json", "results.sarif"})
	if code, log := runAction(t, dir, "INPUT_PATH=.", "INPUT_FORMAT=sarif", "INPUT_SARIF_FINDINGS=gate"); code != 2 {
		t.Errorf("exit %d, want 2\n%s", code, log)
	}
	if left := dirNames(t, out); len(left) != 0 {
		t.Errorf("reports of an earlier run left: %v", left)
	}
}

// If an older report cannot be removed, nothing can tell it from this scan's.
func TestActionOlderReportStays(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nox"), []byte("#!/usr/bin/env bash\necho ran\n"), 0o700); err != nil { //nolint:gosec // the stand-in has to be executable
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	for _, name := range []string{"findings.json", "results.full.sarif"} {
		if err := os.MkdirAll(filepath.Join(out, name, "x"), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	writeOlderReports(t, out, []string{"results.sarif", "sbom.cdx.json"})
	code, log := runAction(t, dir, "INPUT_PATH=.", "INPUT_FORMAT=sarif,cdx")
	if code != 2 || strings.Contains(log, "ran\n") {
		t.Errorf("exit %d, want 2 and no scan\n%s", code, log)
	}
	// The others go all the same: a later step may upload them.
	if left := strings.Join(dirNames(t, out), " "); left != "findings.json results.full.sarif" {
		t.Errorf("reports left: %s", left)
	}
	for _, name := range []string{"findings.json", "results.full.sarif"} {
		if !strings.Contains(log, "::error::Cannot remove "+filepath.Join(out, name)) {
			t.Errorf("no error names %s:\n%s", name, log)
		}
	}
}

func writeOlderReports(t *testing.T, dir string, names []string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("\"RuleID\"\n\"ruleId\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func actionOutputs(t *testing.T, dir string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "output"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Errorf("GitHub refuses the output line %q", line)
		}
		got[name] = value
	}
	return got
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}
