package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// nox does its whole job on its own: the finished program, with nothing on the PATH but
// what the system brings and with an empty home, scans, reports and exits as documented.
func TestTheProgramNeedsNoOtherTool(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "nox")
	path := "/usr/bin:/bin"
	if runtime.GOOS == "windows" {
		bin += ".exe"
		path = filepath.Join(os.Getenv("SystemRoot"), "System32")
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil { //nolint:gosec // fixed arguments
		t.Fatalf("building nox: %v\n%s", err, out)
	}
	t.Setenv("PATH", path)
	for _, tool := range []string{"warden", "kiln", "netrun", "rollops", "vee", "mnemos", "roady", "relicta", "coverctl"} {
		if at, err := exec.LookPath(tool); err == nil {
			t.Fatalf("%s is on the system's own path, at %s: the test would prove nothing", tool, at)
		}
	}

	for _, tc := range []struct {
		name, file, src string
		exit            int
		rule            string
	}{
		{"with a finding", "app.py", "import subprocess\nfrom flask import request\n\n\n@app.route(\"/r\")\ndef r():\n    subprocess.run(request.args.get(\"c\"), shell=True)\n", 1, "TAINT-002"},
		{"without one", "sum.py", "def add(a, b):\n    return a + b\n", 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, home, out := t.TempDir(), t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(root, tc.file), []byte(tc.src), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bin, "scan", root, "--offline", "--format", "sarif", "--output", out) //nolint:gosec // the program just built
			cmd.Dir = root
			cmd.Env = []string{"PATH=" + path, "HOME=" + home, "USERPROFILE=" + home, "LOCALAPPDATA=" + home, "TMPDIR=" + home, "TEMP=" + home, "TMP=" + home, "SystemRoot=" + os.Getenv("SystemRoot")}
			log, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				t.Fatal(err)
			}
			if got := cmd.ProcessState.ExitCode(); got != tc.exit {
				t.Fatalf("exit code %d, want %d\n%s", got, tc.exit, log)
			}
			raw, err := os.ReadFile(filepath.Join(out, "results.sarif")) //nolint:gosec // written by the program just run
			if err != nil {
				t.Fatalf("%v\n%s", err, log)
			}
			var report struct {
				Version string
				Runs    []struct {
					Results []struct{ RuleID string }
				}
			}
			if err := json.Unmarshal(raw, &report); err != nil || report.Version != "2.1.0" || len(report.Runs) != 1 {
				t.Fatalf("no SARIF 2.1.0 report with one run: %v", err)
			}
			found := false
			for _, r := range report.Runs[0].Results {
				found = found || r.RuleID == tc.rule
			}
			if results := len(report.Runs[0].Results); found != (tc.rule != "") || tc.rule == "" && results != 0 {
				t.Errorf("results %+v, want %q", report.Runs[0].Results, tc.rule)
			}
		})
	}
}
