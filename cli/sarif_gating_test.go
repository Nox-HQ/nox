package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func sarifRuleIDs(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	ids := []string{}
	for _, r := range doc.Runs[0].Results {
		ids = append(ids, r.RuleID)
	}
	slices.Sort(ids)
	return ids
}

// GitHub opens a review thread for every finding a pull request uploads, so an
// info finding blocked merges that nox itself let pass (#1401).
func TestScanSarifGatingOnly(t *testing.T) {
	const both = "DATA-001 TAINT-002"
	for _, tc := range []struct {
		name, policy string
		args         []string
		code         int
		want, full   string
	}{
		{"below fail_on", "policy:\n  fail_on: critical\n", []string{"--sarif-gating-only"}, 0, "", both},
		{"one fails", "policy:\n  fail_on: high\n", []string{"--sarif-gating-only"}, 1, "TAINT-002", both},
		{"no policy, everything fails", "", []string{"--sarif-gating-only"}, 1, both, both},
		{"no policy, a threshold", "", []string{"--sarif-gating-only", "--severity-threshold", "high"}, 1, "TAINT-002", both},
		{"without the flag", "policy:\n  fail_on: high\n", nil, 1, both, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, out := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(src, "a.py"), []byte("contact = \"jane.doe@realcompany.org\"\nimport os\nos.system(input())\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.policy != "" {
				if err := os.WriteFile(filepath.Join(src, ".nox.yaml"), []byte(tc.policy), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			code, log := captureCLI(t, func() int {
				return runScan(append([]string{"--offline", src}, tc.args...), "json,sarif", out, "", true, false)
			})
			if code != tc.code {
				t.Fatalf("exit code %d, want %d\n%s", code, tc.code, log)
			}
			if got := strings.Join(sarifRuleIDs(t, filepath.Join(out, "results.sarif")), " "); got != tc.want {
				t.Errorf("results.sarif holds %q, want %q", got, tc.want)
			}
			full := filepath.Join(out, "results.full.sarif")
			if tc.full == "" {
				if _, err := os.Stat(full); err == nil {
					t.Error("results.full.sarif written without the flag")
				}
				return
			}
			if got := strings.Join(sarifRuleIDs(t, full), " "); got != tc.full {
				t.Errorf("results.full.sarif holds %q, want %q", got, tc.full)
			}
			if !strings.Contains(log, "results.full.sarif") {
				t.Errorf("a quiet scan does not say that results.sarif is partial:\n%s", log)
			}
		})
	}
}

func TestScanSarifGatingOnly_NeedsSarifFiles(t *testing.T) {
	for _, tc := range []struct{ format, out string }{{"json", t.TempDir()}, {"sarif", stdoutOutput}} {
		code, log := captureCLI(t, func() int {
			return runScan([]string{"--offline", "--sarif-gating-only", t.TempDir()}, tc.format, tc.out, "", true, false)
		})
		if code != 2 || !strings.Contains(log, "--sarif-gating-only") {
			t.Errorf("format %s to %q: exit %d, %q; want a refusal that names the flag", tc.format, tc.out, code, log)
		}
	}
}

// The action's own script, with a stand-in for nox that records its arguments
// and writes reports.
func TestActionSarifFindings(t *testing.T) {
	skipActionOnWindows(t)
	const pr, branch = "refs/pull/7/merge", "refs/heads/main"
	for _, tc := range []struct {
		name, scope, ref, format string
		oldNox                   bool
		flag                     bool
		says                     string
	}{
		{name: "auto on a pull request", scope: "auto", ref: pr, format: "sarif", flag: true, says: "2 more are in"},
		{name: "unset on a pull request", ref: pr, format: "all", flag: true, says: "2 more are in"},
		{name: "auto on a branch", scope: "auto", ref: branch, format: "sarif"},
		{name: "all on a pull request", scope: "all", ref: pr, format: "sarif"},
		{name: "gating on a branch", scope: "gating", ref: branch, format: "json,sarif", flag: true, says: "2 more are in"},
		{name: "no sarif asked for", scope: "gating", ref: pr, format: "json"},
		{name: "an older nox", scope: "auto", ref: pr, format: "sarif", oldNox: true, says: "::warning::"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			help := "echo '  -sarif-gating-only' >&2"
			if tc.oldNox {
				help = "echo '  -staged' >&2"
			}
			nox := `#!/usr/bin/env bash
if [[ "$*" == "scan -h" ]]; then ` + help + `; exit 2; fi
echo "$*" > "` + dir + `/args"
echo '"ruleId"' > "` + dir + `/out/results.sarif"
if [[ "$*" == *--sarif-gating-only* ]]; then printf '"ruleId"\n"ruleId"\n"ruleId"\n' > "` + dir + `/out/results.full.sarif"; fi
`
			if err := os.WriteFile(filepath.Join(dir, "nox"), []byte(nox), 0o700); err != nil { //nolint:gosec // the stand-in has to be executable
				t.Fatal(err)
			}
			script := "set -euo pipefail\n" + extractShellFunc(t, "sarif_gating_only") + "\n" + extractShellFunc(t, "as_text") + "\n" + extractShellFunc(t, "run_scan") +
				"\nrun_scan . '" + tc.format + "' '" + dir + "/out' true\n"
			cmd := exec.Command("bash", "-c", script)
			cmd.Env = append(os.Environ(), "GITHUB_ACTION_PATH="+dir, "GITHUB_REF="+tc.ref, "INPUT_SARIF_FINDINGS="+tc.scope,
				"GITHUB_OUTPUT="+dir+"/output", "GITHUB_STEP_SUMMARY="+dir+"/summary")
			log, _ := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != 0 {
				t.Fatalf("exit %d\n%s", code, log)
			}
			args, _ := os.ReadFile(filepath.Join(dir, "args"))
			if got := strings.Contains(string(args), "--sarif-gating-only"); got != tc.flag {
				t.Errorf("flag passed = %v, want %v (%s)", got, tc.flag, args)
			}
			summary, _ := os.ReadFile(filepath.Join(dir, "summary"))
			output, _ := os.ReadFile(filepath.Join(dir, "output"))
			if got := strings.Contains(string(output), "sarif-full-file="); got != tc.flag {
				t.Errorf("sarif-full-file set = %v, want %v", got, tc.flag)
			}
			if said := string(log) + string(summary); !strings.Contains(said, tc.says) {
				t.Errorf("does not say %q:\n%s", tc.says, said)
			}
			if !tc.flag && strings.Contains(string(summary), "results.full.sarif") {
				t.Errorf("the summary names a file that was not written:\n%s", summary)
			}
		})
	}
}

func skipActionOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the action refuses to run on Windows (detect_platform)")
	}
}

// runAction runs the whole of action.sh against the nox in dir, with only the
// download and the plugin install left out.
func runAction(t *testing.T, dir string, env ...string) (code int, log string) {
	t.Helper()
	skipActionOnWindows(t)
	src := readActionFile(t, "action.sh")
	body, ok := strings.CutSuffix(strings.TrimRight(src, "\n"), "\nmain")
	if !ok {
		t.Fatal("action.sh no longer ends by calling main")
	}
	script := body + `
detect_platform() { echo test; }
resolve_version() { echo test; }
install_nox() { :; }
install_plugins() { :; }
main
`
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(), "GITHUB_ACTION_PATH="+dir, "GITHUB_REF=refs/pull/7/merge", "INPUT_VERSION=latest",
		"INPUT_FAIL_ON_FINDINGS=true", "INPUT_OUTPUT="+filepath.Join(dir, "out"),
		"GITHUB_OUTPUT="+filepath.Join(dir, "output"), "GITHUB_STEP_SUMMARY="+filepath.Join(dir, "summary"))
	cmd.Env = append(cmd.Env, env...)
	out, _ := cmd.CombinedOutput()
	return cmd.ProcessState.ExitCode(), string(out)
}

// With the nox built from this tree: a stand-in that behaved better than nox
// (help exits 2) hid that the action never found the flag.
func TestActionSarifFindings_RealNox(t *testing.T) {
	skipActionOnWindows(t)
	dir, src := t.TempDir(), t.TempDir()
	if out, err := exec.Command("go", "build", "-o", filepath.Join(dir, "nox"), "../cmd/nox").CombinedOutput(); err != nil {
		t.Fatalf("build nox: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(src, "a.py"), []byte("contact = \"jane.doe@realcompany.org\"\nimport os\nos.system(input())\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(policy string, wantCode int, wantSarif, wantSummary string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(src, ".nox.yaml"), []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(filepath.Join(dir, "summary"))
		code, log := runAction(t, dir, "INPUT_PATH="+src, "INPUT_FORMAT=sarif", "INPUT_OFFLINE=true", "INPUT_ANNOTATE=false")
		if code != wantCode {
			t.Fatalf("exit %d, want %d\n%s", code, wantCode, log)
		}
		if got := strings.Join(sarifRuleIDs(t, filepath.Join(dir, "out", "results.sarif")), " "); got != wantSarif {
			t.Errorf("results.sarif holds %q, want %q\n%s", got, wantSarif, log)
		}
		if got := strings.Join(sarifRuleIDs(t, filepath.Join(dir, "out", "results.full.sarif")), " "); got != "DATA-001 TAINT-002" {
			t.Errorf("results.full.sarif holds %q", got)
		}
		summary, _ := os.ReadFile(filepath.Join(dir, "summary"))
		for _, want := range strings.Split(wantSummary, "|") {
			if !strings.Contains(string(summary), want) {
				t.Errorf("the job summary does not say %q:\n%s", want, summary)
			}
		}
	}
	run("policy:\n  fail_on: high\n", 1, "TAINT-002", "2 finding(s) detected|1 more are in")
	run("policy:\n  fail_on: critical\n", 0, "", "2 finding(s), none of which fail the scan|2 more are in")

	// A run that stops leaves neither a count nor the reports of the run above.
	_ = os.Remove(filepath.Join(dir, "output"))
	code, log := runAction(t, dir, "INPUT_PATH="+src, "INPUT_FORMAT=sarif", "INPUT_OFFLINE=true", "INPUT_SEVERITY_THRESHOLD=bogus")
	if got := actionOutputs(t, dir); code != 2 || got["findings-count"] != "" || got["findings-file"] != "" || got["sarif-file"] != "" {
		t.Errorf("a stopped scan: exit %d, outputs %v\n%s", code, got, log)
	}
}

// A misspelt setting stops the step before nox runs: a findings.json left from
// an earlier run must not be posted to the pull request.
func TestActionSarifFindings_MisspeltValue(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nox"), []byte("#!/usr/bin/env bash\necho \"$*\" >> \""+dir+"/args\"\n"), 0o700); err != nil { //nolint:gosec // the stand-in has to be executable
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "out"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "out", "findings.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, log := runAction(t, dir, "INPUT_PATH=.", "INPUT_FORMAT=sarif", "INPUT_SARIF_FINDINGS=gate")
	if code != 2 || !strings.Contains(log, "::error::sarif-findings") {
		t.Errorf("exit %d, want 2 and an error that names the setting\n%s", code, log)
	}
	if args, err := os.ReadFile(filepath.Join(dir, "args")); err == nil {
		t.Errorf("nox ran: %s", args)
	}
}
