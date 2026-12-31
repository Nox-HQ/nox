package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A failing gate names the findings it counts, so the operator does not have
// to download the report and diff it against the baseline by hand (#1460).
// The counts alone — "1 net-new critical/high finding(s)" — say how many,
// not which one.
func TestCIGateNamesTheFindingsItCounts(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "findings.json")
	if err := os.WriteFile(input, []byte(`{"findings":[
		{"RuleID":"SEC-001","Severity":"critical","Status":"new","Location":{"FilePath":"app.go","StartLine":42}},
		{"RuleID":"SEC-002","Severity":"high","Status":"new","Location":{"FilePath":"lib.go","StartLine":7}},
		{"RuleID":"SEC-003","Severity":"low","Status":"new","Location":{"FilePath":"other.go","StartLine":1}},
		{"RuleID":"SEC-004","Severity":"high","Status":"baselined","Location":{"FilePath":"old.go","StartLine":3}}
	]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// A committed baseline that matched something, so the gate is not
	// report-only and the net-new findings actually fail it.
	baseline := filepath.Join(dir, "baseline.json")
	if err := os.WriteFile(baseline, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out := captureCLI(t, func() int {
		return runCIGate([]string{"--input", input, "--baseline", baseline})
	})
	if code != 1 {
		t.Fatalf("exit %d, want 1 (gate failed)\n%s", code, out)
	}
	for _, want := range []string{"SEC-001", "critical", "app.go:42", "SEC-002", "high", "lib.go:7"} {
		if !strings.Contains(out, want) {
			t.Errorf("failing gate does not name %q\n%s", want, out)
		}
	}
	// The low finding is not counted by the gate, so it is not named.
	if strings.Contains(out, "SEC-003") {
		t.Errorf("gate named a finding it does not count (SEC-003)\n%s", out)
	}
	// Nor is the baselined one: it was accepted, not counted.
	if strings.Contains(out, "old.go:3") {
		t.Errorf("gate named a baselined finding it does not count\n%s", out)
	}
}

// Code-security findings fail the gate at any severity, so a failing gate
// names those too — not only the critical/high ones.
func TestCIGateNamesCodeSecurityFindings(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "findings.json")
	if err := os.WriteFile(input, []byte(`{"findings":[
		{"RuleID":"HARDEN-001","Severity":"medium","Status":"new","Location":{"FilePath":"tls.go","StartLine":12}},
		{"RuleID":"SEC-001","Severity":"low","Status":"new","Location":{"FilePath":"app.go","StartLine":1}},
		{"RuleID":"SEC-002","Severity":"high","Status":"baselined","Location":{"FilePath":"old.go","StartLine":3}}
	]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	baseline := filepath.Join(dir, "baseline.json")
	if err := os.WriteFile(baseline, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out := captureCLI(t, func() int {
		return runCIGate([]string{"--input", input, "--baseline", baseline})
	})
	if code != 1 {
		t.Fatalf("exit %d, want 1 (gate failed)\n%s", code, out)
	}
	for _, want := range []string{"HARDEN-001", "medium", "tls.go:12"} {
		if !strings.Contains(out, want) {
			t.Errorf("failing gate does not name the code-security finding %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "SEC-001") {
		t.Errorf("gate named a finding it does not count (SEC-001)\n%s", out)
	}
}

// A long list is cut after a fixed number, and the output says how many more
// there are, rather than scrolling the whole scan.
func TestCIGateTruncatesTheNamedFindings(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString(`{"findings":[`)
	for i := 0; i < 25; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		_, _ = fmt.Fprintf(&b, `{"RuleID":"SEC-%02d","Severity":"high","Status":"new","Location":{"FilePath":"app.go","StartLine":%d}}`, i, i+1)
	}
	_, _ = fmt.Fprintf(&b, `,{"RuleID":"SEC-999","Severity":"high","Status":"baselined","Location":{"FilePath":"old.go","StartLine":1}}]}`)
	input := filepath.Join(dir, "findings.json")
	if err := os.WriteFile(input, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	baseline := filepath.Join(dir, "baseline.json")
	if err := os.WriteFile(baseline, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out := captureCLI(t, func() int {
		return runCIGate([]string{"--input", input, "--baseline", baseline})
	})
	if code != 1 {
		t.Fatalf("exit %d, want 1 (gate failed)\n%s", code, out)
	}
	if !strings.Contains(out, "and 15 more") {
		t.Errorf("truncated list does not say how many more there are\n%s", out)
	}
}

// A passing gate names nothing: there is nothing to fix, and listing the
// baselined findings would read as if they were still open.
func TestCIGatePassingNamesNoFindings(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "findings.json")
	if err := os.WriteFile(input, []byte(`{"findings":[
		{"RuleID":"SEC-001","Severity":"critical","Status":"baselined","Location":{"FilePath":"app.go","StartLine":42}}
	]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	baseline := filepath.Join(dir, "baseline.json")
	if err := os.WriteFile(baseline, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out := captureCLI(t, func() int {
		return runCIGate([]string{"--input", input, "--baseline", baseline})
	})
	if code != 0 {
		t.Fatalf("exit %d, want 0 (gate passed)\n%s", code, out)
	}
	if strings.Contains(out, "app.go:42") {
		t.Errorf("passing gate named a baselined finding it does not count\n%s", out)
	}
}

// A gate that failed for another reason does not blame the findings that it
// only reports: without a baseline they gate nothing.
func TestCIGateFailedForAnotherReasonNamesNoFindings(t *testing.T) {
	input := filepath.Join(t.TempDir(), "findings.json")
	if err := os.WriteFile(input, []byte(`{"findings":[
		{"RuleID":"SEC-001","Severity":"critical","Status":"new","Location":{"FilePath":"app.go","StartLine":42}}
	],"meta":{"degradations":[{"kind":"required-analyzer","detail":"x","impact":"y"}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := captureCLI(t, func() int {
		return runCIGate([]string{"--input", input, "--baseline", filepath.Join(t.TempDir(), "none.json")})
	})
	if code != 1 || !strings.Contains(out, "DEGRADED") {
		t.Fatalf("exit %d, want a gate failed by the degradation\n%s", code, out)
	}
	if strings.Contains(out, "app.go:42") {
		t.Errorf("the gate named a finding that did not fail it\n%s", out)
	}
}
