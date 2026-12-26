package secrets

import "testing"

// TestSEC161_ShellVariablePathNotReported covers #1456: a value made of a
// shell variable and a path (`$dir/name.ext`, `${dir}/name.ext`) is a
// path, not a secret, and the entropy rules must not report it.
func TestSEC161_ShellVariablePathNotReported(t *testing.T) {
	a := NewAnalyzer()
	content := []byte(`- run: |
    key_dir="$RUNNER_TEMP/dry-run-cosign"
    {
      echo "COSIGN_DRYRUN_KEY=$key_dir/dry-run.key"
      echo "COSIGN_DRYRUN_PUB=${key_dir}/dry-run.pub"
      echo "COSIGN_DRYRUN_SIGNING_CONFIG=$key_dir/no-services.json"
    } >> "$GITHUB_ENV"
`)
	results, err := a.ScanFile("workflow.yml", content)
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	for _, f := range results {
		if f.RuleID == "SEC-161" || f.RuleID == "SEC-162" || f.RuleID == "SEC-163" {
			t.Errorf("expected no entropy finding, got %s at line %d: %q", f.RuleID, f.Location.StartLine, f.Message)
		}
	}
}

// TestSEC161_RealKeyAfterShellVariableStillReported covers the other half
// of #1456: a real key after a variable (`KEY=$prefix<high-entropy text>`)
// is still reported.
func TestSEC161_RealKeyAfterShellVariableStillReported(t *testing.T) {
	a := NewAnalyzer()
	content := []byte("api_key=\"$prefixaK3jR8mZ2pL5nW9xQ4vB7yD1sF6hT0c\"\n")
	results, err := a.ScanFile("config.env", content)
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	for _, f := range results {
		if f.RuleID == "SEC-161" {
			return
		}
	}
	t.Fatalf("expected SEC-161 for a real key after a shell variable, got %d findings", len(results))
}
