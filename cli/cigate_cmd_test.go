package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// The gate learns from the report itself that the scan read something (#1542).
func TestCIGateWithAnOutdatedBaseline(t *testing.T) {
	for name, tc := range map[string]struct {
		report string
		want   int
	}{
		"clean, two files read": {`{"meta":{"source_files":{"go":1,"python":1}},"findings":[]}`, 0},
		"clean, nothing read":   {`{"meta":{},"findings":[]}`, 1},
		"a high finding open":   {`{"meta":{"source_files":{"go":1}},"findings":[{"RuleID":"SEC-001","Severity":"high","Status":"new"}]}`, 1},
	} {
		dir := t.TempDir()
		in, base := filepath.Join(dir, "findings.json"), filepath.Join(dir, "baseline.json")
		for p, s := range map[string]string{in: tc.report, base: `{"schema_version":"1.0.0","entries":[]}`} {
			if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := runCIGate([]string{"--input", in, "--baseline", base}); got != tc.want {
			t.Errorf("%s: exit code %d, want %d", name, got, tc.want)
		}
	}
}
