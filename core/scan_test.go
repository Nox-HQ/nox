package core

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/internal/testkey"
)

// ---------------------------------------------------------------------------
// filterArtifactsByType tests
// ---------------------------------------------------------------------------

func TestFilterArtifactsByType_Empty(t *testing.T) {
	t.Parallel()

	artifacts := []discovery.Artifact{
		{Path: "a.go", Type: discovery.Source},
		{Path: "b.yaml", Type: discovery.Config},
	}

	result := filterArtifactsByType(artifacts, nil)
	if len(result) != 2 {
		t.Fatalf("expected 2 artifacts, got %d", len(result))
	}
}

func TestFilterArtifactsByType_ExcludeSome(t *testing.T) {
	t.Parallel()

	artifacts := []discovery.Artifact{
		{Path: "a.go", Type: discovery.Source},
		{Path: "b.yaml", Type: discovery.Config},
		{Path: "c.lock", Type: discovery.Lockfile},
	}

	result := filterArtifactsByType(artifacts, []string{"config", "lockfile"})
	if len(result) != 1 {
		t.Fatalf("expected 1 artifact, got %d", len(result))
	}
	if result[0].Type != discovery.Source {
		t.Errorf("expected source artifact, got %s", result[0].Type)
	}
}

func TestFilterArtifactsByType_ExcludeAll(t *testing.T) {
	t.Parallel()

	artifacts := []discovery.Artifact{
		{Path: "a.go", Type: discovery.Source},
	}

	result := filterArtifactsByType(artifacts, []string{"source"})
	if len(result) != 0 {
		t.Fatalf("expected 0 artifacts, got %d", len(result))
	}
}

// ---------------------------------------------------------------------------
// RunScan tests
// ---------------------------------------------------------------------------

func TestRunScan_EmptyDirectory(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if result.Findings == nil {
		t.Fatal("expected non-nil findings set")
	}
	if result.Inventory == nil {
		t.Fatal("expected non-nil inventory")
	}
	if result.AIInventory == nil {
		t.Fatal("expected non-nil AI inventory")
	}
	if result.Rules == nil {
		t.Fatal("expected non-nil rules")
	}
}

func TestRunScan_DetectsSecrets(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a file with a known AWS Access Key pattern (SEC-001).
	testFile := filepath.Join(tmpDir, "config.go")
	awsKey := testkey.AWSAccessKeyID()
	content := `package main

const apiKey = "` + awsKey + `"
`
	if err := os.WriteFile(testFile, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if len(result.Findings.Findings()) == 0 {
		t.Fatal("expected at least one finding, got none")
	}

	// Verify we got a SEC-001 finding.
	found := false
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			found = true
			if f.Location.FilePath != "config.go" {
				t.Errorf("expected file path config.go, got %s", f.Location.FilePath)
			}
			if f.Severity != findings.SeverityHigh {
				t.Errorf("expected severity high, got %s", f.Severity)
			}
			break
		}
	}
	if !found {
		t.Error("expected SEC-001 finding for AWS Access Key")
	}
}

func TestRunScan_SASTOffSkipsLanguage(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Turn Go off; Python stays at its default (deep). Both files carry the same
	// detectable secret, so only the Python finding must survive.
	configContent := `scan:
  sast:
    languages:
      go: off
`
	if err := os.WriteFile(filepath.Join(tmpDir, ".nox.yaml"), []byte(configContent), 0o644); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}
	awsKey := testkey.AWSAccessKeyID()
	goFile := "package main\n\nconst apiKey = \"" + awsKey + "\"\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "main.go"), []byte(goFile), 0o644); err != nil {
		t.Fatalf("failed to write go file: %v", err)
	}
	pyFile := "api_key = \"" + awsKey + "\"\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "app.py"), []byte(pyFile), 0o644); err != nil {
		t.Fatalf("failed to write py file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	var goFindings, pyFindings int
	for _, f := range result.Findings.Findings() {
		switch f.Location.FilePath {
		case "main.go":
			goFindings++
		case "app.py":
			pyFindings++
		}
	}
	if goFindings != 0 {
		t.Errorf("go=off must yield zero findings on main.go, got %d", goFindings)
	}
	if pyFindings == 0 {
		t.Error("python (default deep) must still produce findings on app.py, got none")
	}

	// The resolved profile is recorded for audit.
	if result.SASTProfile["go"] != "off" {
		t.Errorf("result.SASTProfile[go] = %q, want off", result.SASTProfile["go"])
	}
	if result.SASTProfile["python"] != "deep" {
		t.Errorf("result.SASTProfile[python] = %q, want deep", result.SASTProfile["python"])
	}
}

func TestRunScan_SASTInvalidDepthFailsScan(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	configContent := `scan:
  sast:
    languages:
      go: shallow
`
	if err := os.WriteFile(filepath.Join(tmpDir, ".nox.yaml"), []byte(configContent), 0o644); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	_, err := RunScan(tmpDir)
	if err == nil {
		t.Fatal("expected error for invalid SAST depth, got nil")
	}
}

func TestRunScan_NonExistentDirectory(t *testing.T) {
	t.Parallel()

	_, err := RunScan("/nonexistent/path/that/does/not/exist")
	if err == nil {
		t.Fatal("expected error for non-existent directory, got nil")
	}
}

func TestRunScan_ConfigExcludePatterns(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create .nox.yaml with exclude patterns.
	noxConfig := filepath.Join(tmpDir, ".nox.yaml")
	configContent := `scan:
  exclude:
    - "vendor/**"
    - "*.test.go"
`
	if err := os.WriteFile(noxConfig, []byte(configContent), 0o644); err != nil {
		t.Fatalf("failed to write .nox.yaml: %v", err)
	}

	// Create a file in vendor/ with a secret.
	vendorDir := filepath.Join(tmpDir, "vendor")
	if err := os.MkdirAll(vendorDir, 0o755); err != nil {
		t.Fatalf("failed to create vendor dir: %v", err)
	}
	vendorFile := filepath.Join(vendorDir, "dep.go")
	if err := os.WriteFile(vendorFile, []byte(`const key = "`+testkey.AWSAccessKeyID()+`"`), 0o644); err != nil {
		t.Fatalf("failed to write vendor file: %v", err)
	}

	// Create a normal file with a secret.
	normalFile := filepath.Join(tmpDir, "main.go")
	if err := os.WriteFile(normalFile, []byte(`const key = "`+testkey.AWSAccessKeyID()+`"`), 0o644); err != nil {
		t.Fatalf("failed to write normal file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Check that findings only come from main.go, not vendor/.
	for _, f := range result.Findings.Findings() {
		if filepath.Base(f.Location.FilePath) == "dep.go" {
			t.Error("expected vendor/dep.go to be excluded, but found a finding")
		}
	}
}

func TestRunScan_ConfigDisableRule(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create .nox.yaml that disables SEC-001.
	noxConfig := filepath.Join(tmpDir, ".nox.yaml")
	configContent := `scan:
  rules:
    disable:
      - "SEC-001"
`
	if err := os.WriteFile(noxConfig, []byte(configContent), 0o644); err != nil {
		t.Fatalf("failed to write .nox.yaml: %v", err)
	}

	// Create a file with an AWS key.
	testFile := filepath.Join(tmpDir, "config.go")
	if err := os.WriteFile(testFile, []byte(`const key = "`+testkey.AWSAccessKeyID()+`"`), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify SEC-001 findings are removed.
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			t.Error("expected SEC-001 to be disabled, but found a finding")
		}
	}
}

// The generated-paths filter drops content-rule findings (AI-*, MCP-*) on
// generated/vendored files but leaves them in human-authored source — and
// never touches dependency findings, so a lockfile is still CVE-scanned.
func TestGeneratedPathsFilter_ScopedToContentRules(t *testing.T) {
	t.Parallel()

	fs := findings.NewFindingSet()
	fs.Add(findings.Finding{RuleID: "AI-026", Location: findings.Location{FilePath: "pnpm-lock.yaml", StartLine: 1}, Message: "logger noise"})
	fs.Add(findings.Finding{RuleID: "AI-026", Location: findings.Location{FilePath: "src/app.ts", StartLine: 1}, Message: "real"})
	fs.Add(findings.Finding{RuleID: "MCP-022", Location: findings.Location{FilePath: "worker-configuration.d.ts", StartLine: 1}, Message: "gen types"})
	fs.Add(findings.Finding{RuleID: "VULN-001", Location: findings.Location{FilePath: "package-lock.json", StartLine: 1}, Message: "real CVE"})

	fs.RemoveByRuleIDsAndPaths([]string{"AI-*", "MCP-*"}, DefaultGeneratedPaths())

	got := map[string]bool{}
	for _, f := range fs.Findings() {
		got[f.RuleID+"@"+f.Location.FilePath] = true
	}
	if got["AI-026@pnpm-lock.yaml"] {
		t.Error("AI finding on a lockfile should be filtered")
	}
	if got["MCP-022@worker-configuration.d.ts"] {
		t.Error("MCP finding on generated type defs should be filtered")
	}
	if !got["AI-026@src/app.ts"] {
		t.Error("AI finding in real source must be kept")
	}
	if !got["VULN-001@package-lock.json"] {
		t.Error("dependency finding on a lockfile must be kept (CVE scanning intact)")
	}
}

// Offline scan over a project containing a lockfile must complete without
// reaching the network. The authoritative no-egress assertion lives in the
// deps package (TestOSVDisabled_NoNetworkEgress); this is the integration
// smoke that the Offline option threads through RunScan.
func TestRunScanWithOptions_OfflineSucceeds(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "package-lock.json"),
		[]byte(`{"packages":{"node_modules/express":{"version":"4.18.2"}}}`), 0o644); err != nil {
		t.Fatalf("write lockfile: %v", err)
	}

	result, err := RunScanWithOptions(tmpDir, ScanOptions{Offline: true})
	if err != nil {
		t.Fatalf("offline scan failed: %v", err)
	}
	if result == nil {
		t.Fatal("expected a scan result")
	}
}

// Regression: skip_analyzer was documented and parsed but never applied.
func TestRunScan_ConfigSkipAnalyzer(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// skip the entire secrets analyzer for files under generated/.
	noxConfig := filepath.Join(tmpDir, ".nox.yaml")
	configContent := `scan:
  analyzer_rules:
    - analyzer: secrets
      action: skip_analyzer
      paths:
        - "generated/*"
`
	if err := os.WriteFile(noxConfig, []byte(configContent), 0o644); err != nil {
		t.Fatalf("write .nox.yaml: %v", err)
	}

	genDir := filepath.Join(tmpDir, "generated")
	if err := os.MkdirAll(genDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// A secret under generated/ (skipped) and one under src/ (kept).
	if err := os.WriteFile(filepath.Join(genDir, "g.go"), []byte(`const key = "`+testkey.AWSAccessKeyID()+`"`), 0o644); err != nil {
		t.Fatalf("write generated file: %v", err)
	}
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "s.go"), []byte(`const key = "`+testkey.AWSAccessKeyID()+`"`), 0o644); err != nil {
		t.Fatalf("write src file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	var genSecrets, srcSecrets int
	for _, f := range result.Findings.Findings() {
		if !strings.HasPrefix(f.RuleID, "SEC-") {
			continue
		}
		if strings.Contains(f.Location.FilePath, "generated/") {
			genSecrets++
		}
		if strings.Contains(f.Location.FilePath, "src/") {
			srcSecrets++
		}
	}
	if genSecrets != 0 {
		t.Errorf("skip_analyzer should remove SEC findings under generated/, got %d", genSecrets)
	}
	if srcSecrets == 0 {
		t.Error("secrets analyzer must still run for non-skipped paths (src/)")
	}
}

func TestRunScan_ConfigSeverityOverride(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create .nox.yaml that overrides SEC-001 severity.
	noxConfig := filepath.Join(tmpDir, ".nox.yaml")
	configContent := `scan:
  rules:
    severity_override:
      SEC-001: "low"
`
	if err := os.WriteFile(noxConfig, []byte(configContent), 0o644); err != nil {
		t.Fatalf("failed to write .nox.yaml: %v", err)
	}

	// Create a file with an AWS key.
	testFile := filepath.Join(tmpDir, "config.go")
	if err := os.WriteFile(testFile, []byte(`const key = "`+testkey.AWSAccessKeyID()+`"`), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify SEC-001 severity is overridden to low.
	found := false
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			found = true
			if f.Severity != findings.SeverityLow {
				t.Errorf("expected severity low, got %s", f.Severity)
			}
			break
		}
	}
	if !found {
		t.Error("expected to find SEC-001 finding")
	}
}

// ---------------------------------------------------------------------------
// RunScanWithOptions tests
// ---------------------------------------------------------------------------

func TestRunScanWithOptions_CustomRulesFile(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a custom rules file.
	customRulesFile := filepath.Join(tmpDir, "custom.yaml")
	customRulesContent := `rules:
  - id: "CUSTOM-001"
    version: "1.0"
    description: "Detect TODO comments"
    severity: "info"
    confidence: "high"
    matcher_type: "regex"
    pattern: "TODO"
    file_patterns:
      - "*.go"
`
	if err := os.WriteFile(customRulesFile, []byte(customRulesContent), 0o644); err != nil {
		t.Fatalf("failed to write custom rules file: %v", err)
	}

	// Create a file with TODO comment.
	testFile := filepath.Join(tmpDir, "main.go")
	if err := os.WriteFile(testFile, []byte("// TODO: implement feature\n"), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScanWithOptions(tmpDir, ScanOptions{
		CustomRulesPath: customRulesFile,
	})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify CUSTOM-001 finding exists.
	found := false
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "CUSTOM-001" {
			found = true
			if f.Severity != findings.SeverityInfo {
				t.Errorf("expected severity info, got %s", f.Severity)
			}
			break
		}
	}
	if !found {
		t.Error("expected CUSTOM-001 finding for TODO comment")
	}

	// Verify custom rule is in the rule set.
	_, ok := result.Rules.ByID("CUSTOM-001")
	if !ok {
		t.Error("expected CUSTOM-001 rule in result rule set")
	}
}

func TestRunScanWithOptions_CustomRulesDir(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a custom rules directory.
	customRulesDir := filepath.Join(tmpDir, "rules")
	if err := os.MkdirAll(customRulesDir, 0o755); err != nil {
		t.Fatalf("failed to create custom rules dir: %v", err)
	}

	customRulesFile := filepath.Join(customRulesDir, "custom1.yaml")
	customRulesContent := `rules:
  - id: "CUSTOM-002"
    version: "1.0"
    description: "Detect FIXME comments"
    severity: "low"
    confidence: "medium"
    matcher_type: "regex"
    pattern: "FIXME"
    file_patterns:
      - "*.go"
`
	if err := os.WriteFile(customRulesFile, []byte(customRulesContent), 0o644); err != nil {
		t.Fatalf("failed to write custom rules file: %v", err)
	}

	// Create a file with FIXME comment.
	testFile := filepath.Join(tmpDir, "main.go")
	if err := os.WriteFile(testFile, []byte("// FIXME: bug here\n"), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScanWithOptions(tmpDir, ScanOptions{
		CustomRulesPath: customRulesDir,
	})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify CUSTOM-002 finding exists.
	found := false
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "CUSTOM-002" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected CUSTOM-002 finding for FIXME comment")
	}
}

func TestRunScanWithOptions_CustomRulesConflictWithBuiltin(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a custom rules file with a conflicting rule ID.
	customRulesFile := filepath.Join(tmpDir, "custom.yaml")
	customRulesContent := `rules:
  - id: "SEC-001"
    version: "2.0"
    description: "Conflicting rule"
    severity: "critical"
    confidence: "high"
    matcher_type: "regex"
    pattern: "conflict"
    file_patterns:
      - "*.go"
`
	if err := os.WriteFile(customRulesFile, []byte(customRulesContent), 0o644); err != nil {
		t.Fatalf("failed to write custom rules file: %v", err)
	}

	_, err := RunScanWithOptions(tmpDir, ScanOptions{
		CustomRulesPath: customRulesFile,
	})
	if err == nil {
		t.Fatal("expected error for conflicting rule ID, got nil")
	}
	if err.Error() == "" {
		t.Error("expected non-empty error message")
	}
}

func TestRunScanWithOptions_CustomRulesNonExistent(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	_, err := RunScanWithOptions(tmpDir, ScanOptions{
		CustomRulesPath: "/nonexistent/rules.yaml",
	})
	if err == nil {
		t.Fatal("expected error for non-existent custom rules path, got nil")
	}
}

func TestRunScanWithOptions_CustomRulesRelativePath(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a custom rules file in the scan target.
	customRulesFile := filepath.Join(tmpDir, "my-rules.yaml")
	customRulesContent := `rules:
  - id: "CUSTOM-003"
    version: "1.0"
    description: "Detect DEBUG logs"
    severity: "info"
    confidence: "low"
    matcher_type: "regex"
    pattern: "DEBUG"
    file_patterns:
      - "*.go"
`
	if err := os.WriteFile(customRulesFile, []byte(customRulesContent), 0o644); err != nil {
		t.Fatalf("failed to write custom rules file: %v", err)
	}

	// Create a file with DEBUG log.
	testFile := filepath.Join(tmpDir, "main.go")
	if err := os.WriteFile(testFile, []byte("log.Println(\"DEBUG: test\")\n"), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScanWithOptions(tmpDir, ScanOptions{
		CustomRulesPath: "my-rules.yaml", // relative path
	})
	if err != nil {
		t.Fatalf("expected no error with relative path, got: %v", err)
	}

	// Verify CUSTOM-003 finding exists.
	found := false
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "CUSTOM-003" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected CUSTOM-003 finding for DEBUG log")
	}
}

func TestRunScanWithOptions_ConfigRulesDirTakesPrecedence(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create .nox.yaml with rules_dir.
	noxConfig := filepath.Join(tmpDir, ".nox.yaml")
	configContent := `scan:
  rules_dir: "config-rules"
`
	if err := os.WriteFile(noxConfig, []byte(configContent), 0o644); err != nil {
		t.Fatalf("failed to write .nox.yaml: %v", err)
	}

	// Create config-rules directory.
	configRulesDir := filepath.Join(tmpDir, "config-rules")
	if err := os.MkdirAll(configRulesDir, 0o755); err != nil {
		t.Fatalf("failed to create config-rules dir: %v", err)
	}

	configRulesFile := filepath.Join(configRulesDir, "rules.yaml")
	configRulesContent := `rules:
  - id: "CONFIG-001"
    version: "1.0"
    description: "Config rule"
    severity: "medium"
    confidence: "high"
    matcher_type: "regex"
    pattern: "CONFIG"
    file_patterns:
      - "*.go"
`
	if err := os.WriteFile(configRulesFile, []byte(configRulesContent), 0o644); err != nil {
		t.Fatalf("failed to write config rules file: %v", err)
	}

	// Create cli-rules directory for CLI option.
	cliRulesDir := filepath.Join(tmpDir, "cli-rules")
	if err := os.MkdirAll(cliRulesDir, 0o755); err != nil {
		t.Fatalf("failed to create cli-rules dir: %v", err)
	}

	cliRulesFile := filepath.Join(cliRulesDir, "rules.yaml")
	cliRulesContent := `rules:
  - id: "CLI-001"
    version: "1.0"
    description: "CLI rule"
    severity: "high"
    confidence: "high"
    matcher_type: "regex"
    pattern: "CLI"
    file_patterns:
      - "*.go"
`
	if err := os.WriteFile(cliRulesFile, []byte(cliRulesContent), 0o644); err != nil {
		t.Fatalf("failed to write cli rules file: %v", err)
	}

	// Create a test file.
	testFile := filepath.Join(tmpDir, "main.go")
	if err := os.WriteFile(testFile, []byte("// CONFIG and CLI\n"), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScanWithOptions(tmpDir, ScanOptions{
		CustomRulesPath: cliRulesDir,
	})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// CLI option should take precedence, so CLI-001 should be present.
	foundCLI := false
	foundConfig := false
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "CLI-001" {
			foundCLI = true
		}
		if f.RuleID == "CONFIG-001" {
			foundConfig = true
		}
	}

	if !foundCLI {
		t.Error("expected CLI-001 finding from CLI rules")
	}
	if foundConfig {
		t.Error("did not expect CONFIG-001 finding (CLI should override config)")
	}
}

// ---------------------------------------------------------------------------
// RunStagedScan tests
// ---------------------------------------------------------------------------

func TestRunStagedScan_NoGitRepo(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	_, err := RunStagedScan(tmpDir)
	if err == nil {
		t.Fatal("expected error for non-git directory, got nil")
	}
}

func TestRunStagedScan_NoStagedFiles(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"clean.go": "package main\n",
	})

	result, err := RunStagedScan(dir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if len(result.Findings.Findings()) != 0 {
		t.Errorf("expected 0 findings for no staged files, got %d", len(result.Findings.Findings()))
	}
	if result.Inventory == nil {
		t.Fatal("expected non-nil inventory")
	}
	if result.AIInventory == nil {
		t.Fatal("expected non-nil AI inventory")
	}
	if result.Rules == nil {
		t.Fatal("expected non-nil rules")
	}
}

func TestRunStagedScanWithOptions_DetectsSecret(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"clean.go": "package main\n",
	})

	// Write a new file with a secret and stage it (but don't commit).
	secretFile := filepath.Join(dir, "secret.go")
	if err := os.WriteFile(secretFile, []byte("package main\nconst key = \""+testkey.AWSAccessKeyID()+"\"\n"), 0o644); err != nil {
		t.Fatalf("writing secret file: %v", err)
	}
	cmd := exec.Command("git", "add", "secret.go")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}

	result, err := RunStagedScanWithOptions(dir, ScanOptions{})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}

	// Should detect the AWS key in the staged file.
	found := false
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected SEC-001 finding in staged file")
	}
}

func TestRunStagedScanWithOptions_CopiesNoxYaml(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"clean.go": "package main\n",
	})

	// Write .nox.yaml that excludes "vendor/**".
	noxYaml := filepath.Join(dir, ".nox.yaml")
	if err := os.WriteFile(noxYaml, []byte("scan:\n  exclude:\n    - \"vendor/**\"\n"), 0o644); err != nil {
		t.Fatalf("writing .nox.yaml: %v", err)
	}

	// Write a secret file in vendor/ and stage it.
	vendorDir := filepath.Join(dir, "vendor")
	if err := os.MkdirAll(vendorDir, 0o755); err != nil {
		t.Fatalf("creating vendor dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(vendorDir, "dep.go"), []byte("const key = \""+testkey.AWSAccessKeyID()+"\"\n"), 0o644); err != nil {
		t.Fatalf("writing vendor file: %v", err)
	}
	cmd := exec.Command("git", "add", "-A")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}

	result, err := RunStagedScanWithOptions(dir, ScanOptions{})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Vendor files should be excluded thanks to .nox.yaml being copied.
	for _, f := range result.Findings.Findings() {
		if f.Location.FilePath == "vendor/dep.go" {
			t.Error("expected vendor/dep.go to be excluded via .nox.yaml")
		}
	}
}

func TestRunScanWithOptions_DisableOSV(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a go.mod file to exercise dependency scanning.
	goMod := filepath.Join(tmpDir, "go.mod")
	if err := os.WriteFile(goMod, []byte("module example.com/test\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatalf("writing go.mod: %v", err)
	}

	result, err := RunScanWithOptions(tmpDir, ScanOptions{DisableOSV: true})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
}

func TestRunScanWithOptions_TerraformPlanPath(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a minimal terraform plan JSON file.
	planContent := `{
		"format_version": "1.0",
		"resource_changes": [
			{
				"address": "aws_s3_bucket.example",
				"type": "aws_s3_bucket",
				"change": {
					"actions": ["create"],
					"after": {
						"bucket": "my-bucket",
						"acl": "public-read"
					}
				}
			}
		]
	}`
	planPath := filepath.Join(tmpDir, "plan.json")
	if err := os.WriteFile(planPath, []byte(planContent), 0o644); err != nil {
		t.Fatalf("writing plan file: %v", err)
	}

	result, err := RunScanWithOptions(tmpDir, ScanOptions{
		TerraformPlanPath: planPath,
	})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
}

func TestRunScanWithOptions_VEXPath(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a minimal VEX document.
	vexContent := `{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"@id": "https://example.com/vex/test",
		"author": "test",
		"timestamp": "2024-01-01T00:00:00Z",
		"statements": []
	}`
	vexPath := filepath.Join(tmpDir, "vex.json")
	if err := os.WriteFile(vexPath, []byte(vexContent), 0o644); err != nil {
		t.Fatalf("writing vex file: %v", err)
	}

	result, err := RunScanWithOptions(tmpDir, ScanOptions{
		VEXPath: vexPath,
	})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
}

func TestRunScanWithOptions_EntropyConfig(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Write .nox.yaml with entropy overrides.
	noxYaml := filepath.Join(tmpDir, ".nox.yaml")
	configContent := `scan:
  entropy:
    threshold: 6.0
    hex_threshold: 5.5
    base64_threshold: 6.5
    require_context: true
`
	if err := os.WriteFile(noxYaml, []byte(configContent), 0o644); err != nil {
		t.Fatalf("writing .nox.yaml: %v", err)
	}

	result, err := RunScanWithOptions(tmpDir, ScanOptions{})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
}

func TestRunScanWithOptions_PolicyBaselineMode(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Write .nox.yaml with policy settings.
	noxYaml := filepath.Join(tmpDir, ".nox.yaml")
	configContent := `policy:
  fail_on: "high"
  baseline_mode: "strict"
`
	if err := os.WriteFile(noxYaml, []byte(configContent), 0o644); err != nil {
		t.Fatalf("writing .nox.yaml: %v", err)
	}

	result, err := RunScanWithOptions(tmpDir, ScanOptions{})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	// Policy result should be non-nil when fail_on is set.
	if result.PolicyResult == nil {
		t.Fatal("expected non-nil policy result when fail_on is configured")
	}
}

func TestRunScanWithOptions_VEXPathFromConfig(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a VEX file.
	vexContent := `{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"@id": "https://example.com/vex/test",
		"author": "test",
		"timestamp": "2024-01-01T00:00:00Z",
		"statements": []
	}`
	vexPath := filepath.Join(tmpDir, "my-vex.json")
	if err := os.WriteFile(vexPath, []byte(vexContent), 0o644); err != nil {
		t.Fatalf("writing vex file: %v", err)
	}

	// Write .nox.yaml with VEX path.
	noxYaml := filepath.Join(tmpDir, ".nox.yaml")
	configContent := `policy:
  vex_path: "my-vex.json"
`
	if err := os.WriteFile(noxYaml, []byte(configContent), 0o644); err != nil {
		t.Fatalf("writing .nox.yaml: %v", err)
	}

	result, err := RunScanWithOptions(tmpDir, ScanOptions{})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
}

// ---------------------------------------------------------------------------
// SeverityMeetsThreshold tests
// ---------------------------------------------------------------------------

func TestSeverityMeetsThreshold(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		severity  findings.Severity
		threshold findings.Severity
		want      bool
	}{
		{
			name:      "critical meets critical",
			severity:  findings.SeverityCritical,
			threshold: findings.SeverityCritical,
			want:      true,
		},
		{
			name:      "critical meets high",
			severity:  findings.SeverityCritical,
			threshold: findings.SeverityHigh,
			want:      true,
		},
		{
			name:      "critical meets medium",
			severity:  findings.SeverityCritical,
			threshold: findings.SeverityMedium,
			want:      true,
		},
		{
			name:      "critical meets low",
			severity:  findings.SeverityCritical,
			threshold: findings.SeverityLow,
			want:      true,
		},
		{
			name:      "critical meets info",
			severity:  findings.SeverityCritical,
			threshold: findings.SeverityInfo,
			want:      true,
		},
		{
			name:      "high meets critical",
			severity:  findings.SeverityHigh,
			threshold: findings.SeverityCritical,
			want:      false,
		},
		{
			name:      "high meets high",
			severity:  findings.SeverityHigh,
			threshold: findings.SeverityHigh,
			want:      true,
		},
		{
			name:      "high meets medium",
			severity:  findings.SeverityHigh,
			threshold: findings.SeverityMedium,
			want:      true,
		},
		{
			name:      "medium meets critical",
			severity:  findings.SeverityMedium,
			threshold: findings.SeverityCritical,
			want:      false,
		},
		{
			name:      "medium meets high",
			severity:  findings.SeverityMedium,
			threshold: findings.SeverityHigh,
			want:      false,
		},
		{
			name:      "medium meets medium",
			severity:  findings.SeverityMedium,
			threshold: findings.SeverityMedium,
			want:      true,
		},
		{
			name:      "medium meets low",
			severity:  findings.SeverityMedium,
			threshold: findings.SeverityLow,
			want:      true,
		},
		{
			name:      "low meets critical",
			severity:  findings.SeverityLow,
			threshold: findings.SeverityCritical,
			want:      false,
		},
		{
			name:      "low meets low",
			severity:  findings.SeverityLow,
			threshold: findings.SeverityLow,
			want:      true,
		},
		{
			name:      "low meets info",
			severity:  findings.SeverityLow,
			threshold: findings.SeverityInfo,
			want:      true,
		},
		{
			name:      "info meets critical",
			severity:  findings.SeverityInfo,
			threshold: findings.SeverityCritical,
			want:      false,
		},
		{
			name:      "info meets info",
			severity:  findings.SeverityInfo,
			threshold: findings.SeverityInfo,
			want:      true,
		},
		{
			name:      "invalid severity",
			severity:  findings.Severity("invalid"),
			threshold: findings.SeverityCritical,
			want:      false,
		},
		{
			name:      "invalid threshold",
			severity:  findings.SeverityCritical,
			threshold: findings.Severity("invalid"),
			want:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := SeverityMeetsThreshold(tt.severity, tt.threshold)
			if got != tt.want {
				t.Errorf("SeverityMeetsThreshold(%q, %q) = %v, want %v",
					tt.severity, tt.threshold, got, tt.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Suppression tests (via applySuppressions)
// ---------------------------------------------------------------------------

func TestRunScan_InlineSuppression(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a file with a secret and a nox:ignore comment.
	testFile := filepath.Join(tmpDir, "config.go")
	content := `package main

// nox:ignore SEC-001 -- false positive
const apiKey = "` + testkey.AWSAccessKeyID() + `"
`
	if err := os.WriteFile(testFile, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify the finding is suppressed.
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			if f.Status != findings.StatusSuppressed {
				t.Errorf("expected status suppressed, got %s", f.Status)
			}
			return
		}
	}
	t.Error("expected SEC-001 finding to be present but suppressed")
}

func TestRunScan_InlineSuppressionMultipleRules(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create files with multiple suppressions on separate lines.
	testFile := filepath.Join(tmpDir, "config.go")
	content := `package main

// nox:ignore SEC-001 -- false positive
const apiKey = "` + testkey.AWSAccessKeyID() + `"
`
	if err := os.WriteFile(testFile, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	testFile2 := filepath.Join(tmpDir, "secret.go")
	content2 := `package main

// nox:ignore SEC-002 -- false positive
const secretKey = "aws_secret_access_key=` + testkey.AWSSecretAccessKey() + `"
`
	if err := os.WriteFile(testFile2, []byte(content2), 0o644); err != nil {
		t.Fatalf("failed to write test file 2: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify both findings are suppressed.
	suppressedCount := 0
	totalCount := 0
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" || f.RuleID == "SEC-002" {
			totalCount++
			if f.Status == findings.StatusSuppressed {
				suppressedCount++
			} else {
				t.Logf("Finding %s not suppressed: status=%q, line=%d", f.RuleID, f.Status, f.Location.StartLine)
			}
		}
	}
	if totalCount < 2 {
		t.Fatalf("expected at least 2 findings (SEC-001 and SEC-002), got %d", totalCount)
	}
	if suppressedCount != 2 {
		t.Errorf("expected 2 suppressed findings, got %d out of %d total", suppressedCount, totalCount)
	}
}

func TestRunScan_InlineSuppressionExpired(t *testing.T) {
	// NOT parallel: this test mutates the package-level timeNow variable,
	// which would race with other tests calling RunScanWithOptions.

	// Override timeNow for testing expired suppressions.
	oldTimeNow := timeNow
	defer func() { timeNow = oldTimeNow }()

	// Set current time to after the expiration date.
	timeNow = func() time.Time {
		return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}

	tmpDir := t.TempDir()

	// Create a file with an expired suppression.
	testFile := filepath.Join(tmpDir, "config.go")
	content := `package main

// nox:ignore SEC-001 -- temporary fix expires:2025-12-31
const apiKey = "` + testkey.AWSAccessKeyID() + `"
`
	if err := os.WriteFile(testFile, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify the finding is NOT suppressed (expired).
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			if f.Status == findings.StatusSuppressed {
				t.Error("expected finding to not be suppressed (expired)")
			}
			return
		}
	}
}

// ---------------------------------------------------------------------------
// Baseline tests (via applyBaseline)
// ---------------------------------------------------------------------------

func TestRunScan_BaselineMatching(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a file with a secret.
	testFile := filepath.Join(tmpDir, "config.go")
	content := `package main

const apiKey = "` + testkey.AWSAccessKeyID() + `"
`
	if err := os.WriteFile(testFile, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	// First scan to get findings.
	result1, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if len(result1.Findings.Findings()) == 0 {
		t.Fatal("expected at least one finding")
	}

	// Get the fingerprint of the first finding.
	fingerprint := result1.Findings.Findings()[0].Fingerprint

	// Create a baseline file in the correct location: .nox/baseline.json
	noxDir := filepath.Join(tmpDir, ".nox")
	if err := os.MkdirAll(noxDir, 0o755); err != nil {
		t.Fatalf("failed to create .nox directory: %v", err)
	}

	baselineFile := filepath.Join(noxDir, "baseline.json")
	baselineContent := `{
  "schema_version": "1.0.0",
  "entries": [
    {
      "fingerprint": "` + fingerprint + `",
      "rule_id": "SEC-001",
      "file_path": "config.go",
      "severity": "high",
      "created_at": "2024-01-01T00:00:00Z"
    }
  ]
}`
	if err := os.WriteFile(baselineFile, []byte(baselineContent), 0o644); err != nil {
		t.Fatalf("failed to write baseline file: %v", err)
	}

	// Second scan with baseline.
	result2, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify the finding is baselined.
	for _, f := range result2.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			if f.Status != findings.StatusBaselined {
				t.Errorf("expected status baselined, got %s", f.Status)
			}
			return
		}
	}
	t.Error("expected SEC-001 finding to be baselined")
}

func TestRunScan_BaselineCustomPath(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a file with a secret first.
	testFile := filepath.Join(tmpDir, "config.go")
	content := `package main

const apiKey = "` + testkey.AWSAccessKeyID() + `"
`
	if err := os.WriteFile(testFile, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	// First scan to get findings.
	result1, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if len(result1.Findings.Findings()) == 0 {
		t.Fatal("expected at least one finding")
	}

	fingerprint := result1.Findings.Findings()[0].Fingerprint

	// Create a custom baseline file.
	customBaselineFile := filepath.Join(tmpDir, "custom-baseline.json")
	baselineContent := `{
  "schema_version": "1.0.0",
  "entries": [
    {
      "fingerprint": "` + fingerprint + `",
      "rule_id": "SEC-001",
      "file_path": "config.go",
      "severity": "high",
      "created_at": "2024-01-01T00:00:00Z"
    }
  ]
}`
	if err := os.WriteFile(customBaselineFile, []byte(baselineContent), 0o644); err != nil {
		t.Fatalf("failed to write custom baseline file: %v", err)
	}

	// Create .nox.yaml with custom baseline path.
	noxConfig := filepath.Join(tmpDir, ".nox.yaml")
	configContent := `policy:
  baseline_path: "custom-baseline.json"
`
	if err := os.WriteFile(noxConfig, []byte(configContent), 0o644); err != nil {
		t.Fatalf("failed to write .nox.yaml: %v", err)
	}

	// Second scan with custom baseline.
	result2, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify the finding is baselined.
	for _, f := range result2.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			if f.Status != findings.StatusBaselined {
				t.Errorf("expected status baselined, got %s", f.Status)
			}
			return
		}
	}
	t.Error("expected SEC-001 finding to be baselined")
}

// ---------------------------------------------------------------------------
// Policy evaluation tests
// ---------------------------------------------------------------------------

func TestRunScan_PolicyFailOn(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create .nox.yaml with fail_on policy.
	noxConfig := filepath.Join(tmpDir, ".nox.yaml")
	configContent := `policy:
  fail_on: "high"
`
	if err := os.WriteFile(noxConfig, []byte(configContent), 0o644); err != nil {
		t.Fatalf("failed to write .nox.yaml: %v", err)
	}

	// Create a file with a high-severity secret.
	testFile := filepath.Join(tmpDir, "config.go")
	if err := os.WriteFile(testFile, []byte(`const key = "`+testkey.AWSAccessKeyID()+`"`), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if result.PolicyResult == nil {
		t.Fatal("expected policy result to be non-nil")
	}
}

func TestRunScan_Deduplication(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create two files with the same secret at the same location.
	testFile1 := filepath.Join(tmpDir, "file1.go")
	testFile2 := filepath.Join(tmpDir, "file2.go")
	content := `package main

const apiKey = "` + testkey.AWSAccessKeyID() + `"
`
	if err := os.WriteFile(testFile1, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file 1: %v", err)
	}
	if err := os.WriteFile(testFile2, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file 2: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Count SEC-001 findings.
	count := 0
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			count++
		}
	}

	// Should find 2 findings (one per file).
	if count != 2 {
		t.Errorf("expected 2 SEC-001 findings, got %d", count)
	}
}

func TestRunScan_DeterministicSorting(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create multiple files with secrets.
	files := []string{"z.go", "a.go", "m.go"}
	for _, name := range files {
		testFile := filepath.Join(tmpDir, name)
		if err := os.WriteFile(testFile, []byte(`const key = "`+testkey.AWSAccessKeyID()+`"`), 0o644); err != nil {
			t.Fatalf("failed to write test file %s: %v", name, err)
		}
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify findings are sorted by file path.
	prevFile := ""
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			if prevFile != "" && f.Location.FilePath < prevFile {
				t.Errorf("findings not sorted: %s came after %s", f.Location.FilePath, prevFile)
			}
			prevFile = f.Location.FilePath
		}
	}
}

// ---------------------------------------------------------------------------
// loadCustomRules tests (indirectly via RunScanWithOptions)
// ---------------------------------------------------------------------------

func TestLoadCustomRules_InvalidYAML(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create an invalid YAML file.
	customRulesFile := filepath.Join(tmpDir, "invalid.yaml")
	if err := os.WriteFile(customRulesFile, []byte("invalid: yaml: content: ["), 0o644); err != nil {
		t.Fatalf("failed to write invalid YAML file: %v", err)
	}

	_, err := RunScanWithOptions(tmpDir, ScanOptions{
		CustomRulesPath: customRulesFile,
	})
	if err == nil {
		t.Fatal("expected error for invalid YAML, got nil")
	}
}

func TestLoadCustomRules_InvalidRule(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a rules file with an invalid rule (missing ID).
	customRulesFile := filepath.Join(tmpDir, "invalid-rule.yaml")
	customRulesContent := `rules:
  - version: "1.0"
    description: "Missing ID"
    severity: "high"
    confidence: "medium"
    matcher_type: "regex"
    pattern: "test"
`
	if err := os.WriteFile(customRulesFile, []byte(customRulesContent), 0o644); err != nil {
		t.Fatalf("failed to write invalid rule file: %v", err)
	}

	_, err := RunScanWithOptions(tmpDir, ScanOptions{
		CustomRulesPath: customRulesFile,
	})
	if err == nil {
		t.Fatal("expected error for invalid rule, got nil")
	}
}

func TestLoadCustomRules_EmptyRulesArray(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a rules file with an empty rules array.
	customRulesFile := filepath.Join(tmpDir, "empty.yaml")
	customRulesContent := `rules: []`
	if err := os.WriteFile(customRulesFile, []byte(customRulesContent), 0o644); err != nil {
		t.Fatalf("failed to write empty rules file: %v", err)
	}

	result, err := RunScanWithOptions(tmpDir, ScanOptions{
		CustomRulesPath: customRulesFile,
	})
	if err != nil {
		t.Fatalf("expected no error for empty rules, got: %v", err)
	}

	// Should succeed with no custom rules.
	if result == nil {
		t.Fatal("expected non-nil result")
	}
}

func TestRunScanWithOptions_CustomRulesFileReadError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod and permission errors are unreliable on Windows")
	}
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a file with a secret.
	testFile := filepath.Join(tmpDir, "config.go")
	if err := os.WriteFile(testFile, []byte(`const key = "`+testkey.AWSAccessKeyID()+`"`), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	// Create a custom rules file.
	customRulesFile := filepath.Join(tmpDir, "custom.yaml")
	customRulesContent := `rules:
  - id: "CUSTOM-001"
    version: "1.0"
    description: "Test rule"
    severity: "info"
    confidence: "high"
    matcher_type: "regex"
    pattern: "test"
    file_patterns:
      - "*.txt"
`
	if err := os.WriteFile(customRulesFile, []byte(customRulesContent), 0o644); err != nil {
		t.Fatalf("failed to write custom rules file: %v", err)
	}

	// Make the file unreadable to trigger an error during artifact reading.
	if err := os.Chmod(testFile, 0o000); err != nil {
		t.Fatalf("failed to chmod test file: %v", err)
	}
	defer func() {
		if err := os.Chmod(testFile, 0o644); err != nil {
			t.Errorf("failed to restore permissions: %v", err)
		}
	}()

	_, err := RunScanWithOptions(tmpDir, ScanOptions{
		CustomRulesPath: customRulesFile,
	})
	if err == nil {
		t.Fatal("expected error for unreadable file, got nil")
	}
}

func TestRunScanWithOptions_ConfigReadError(t *testing.T) {
	// Not parallel: relies on filesystem permission errors.
	if runtime.GOOS == "windows" {
		t.Skip("chmod and permission errors are unreliable on Windows")
	}

	tmpDir := t.TempDir()
	noxPath := filepath.Join(tmpDir, ".nox.yaml")

	if err := os.Mkdir(noxPath, 0o755); err != nil {
		t.Fatalf("failed to create .nox.yaml dir: %v", err)
	}

	_, err := RunScanWithOptions(tmpDir, ScanOptions{})
	if err == nil {
		t.Fatal("expected error when .nox.yaml is a directory, got nil")
	}
}

func TestRunScanWithOptions_SecretsReadError(t *testing.T) {
	// Not parallel: relies on filesystem permission errors.
	if runtime.GOOS == "windows" {
		t.Skip("chmod and permission errors are unreliable on Windows")
	}

	tmpDir := t.TempDir()

	secretFile := filepath.Join(tmpDir, "secret.go")
	if err := os.WriteFile(secretFile, []byte(`const key = "`+testkey.AWSAccessKeyID()+`"`), 0o644); err != nil {
		t.Fatalf("failed to write secret file: %v", err)
	}

	if err := os.Chmod(secretFile, 0o000); err != nil {
		t.Fatalf("failed to chmod secret file: %v", err)
	}
	defer func() {
		if err := os.Chmod(secretFile, 0o644); err != nil {
			t.Errorf("failed to restore permissions: %v", err)
		}
	}()

	_, err := RunScanWithOptions(tmpDir, ScanOptions{})
	if err == nil {
		t.Fatal("expected error when secret file is unreadable, got nil")
	}
}

func TestRunScan_SuppressionOnPreviousLine(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a file with suppression on previous line.
	testFile := filepath.Join(tmpDir, "config.go")
	content := `package main

// nox:ignore SEC-001 -- intentional for testing
const apiKey = "` + testkey.AWSAccessKeyID() + `"
`
	if err := os.WriteFile(testFile, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify the finding is suppressed.
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			if f.Status != findings.StatusSuppressed {
				t.Errorf("expected status suppressed, got %s", f.Status)
			}
			return
		}
	}
	t.Error("expected SEC-001 finding to be present but suppressed")
}

func TestRunScan_BaselineNotFound(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a file with a secret.
	testFile := filepath.Join(tmpDir, "config.go")
	if err := os.WriteFile(testFile, []byte(`const key = "`+testkey.AWSAccessKeyID()+`"`), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error when baseline not found, got: %v", err)
	}

	// All findings should be active (not baselined).
	for _, f := range result.Findings.Findings() {
		if f.Status == findings.StatusBaselined {
			t.Error("expected no findings to be baselined when baseline file doesn't exist")
		}
	}
}

func TestRunScan_MultipleSecrets(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a file with multiple different secrets.
	testFile := filepath.Join(tmpDir, "multi.go")
	content := `package main

const awsKey = "` + testkey.AWSAccessKeyID() + `"
const awsSecret = "aws_secret_access_key=` + testkey.AWSSecretAccessKey() + `"
`
	if err := os.WriteFile(testFile, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Count different rule IDs.
	ruleIDs := make(map[string]int)
	for _, f := range result.Findings.Findings() {
		ruleIDs[f.RuleID]++
	}

	if len(ruleIDs) < 2 {
		t.Errorf("expected at least 2 different rule IDs, got %d", len(ruleIDs))
	}
}

func TestRunScan_EmptySuppressionFile(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a file with a secret but no suppression.
	testFile := filepath.Join(tmpDir, "config.go")
	if err := os.WriteFile(testFile, []byte(`const key = "`+testkey.AWSAccessKeyID()+`"`), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify finding is not suppressed.
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" && f.Status == findings.StatusSuppressed {
			t.Error("expected finding to not be suppressed")
		}
	}
}

func TestRunScan_BaselineSuppressedDoesNotApplyBaseline(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// Create a file with a secret.
	testFile := filepath.Join(tmpDir, "config.go")
	content := `package main

// nox:ignore SEC-001 -- suppressed
const apiKey = "` + testkey.AWSAccessKeyID() + `"
`
	if err := os.WriteFile(testFile, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	// First scan to get the fingerprint.
	result1, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if len(result1.Findings.Findings()) == 0 {
		t.Fatal("expected at least one finding")
	}

	fingerprint := result1.Findings.Findings()[0].Fingerprint

	// Create a baseline file.
	noxDir := filepath.Join(tmpDir, ".nox")
	if err := os.MkdirAll(noxDir, 0o755); err != nil {
		t.Fatalf("failed to create .nox directory: %v", err)
	}

	baselineFile := filepath.Join(noxDir, "baseline.json")
	baselineContent := `{
  "schema_version": "1.0.0",
  "entries": [
    {
      "fingerprint": "` + fingerprint + `",
      "rule_id": "SEC-001",
      "file_path": "config.go",
      "severity": "high",
      "created_at": "2024-01-01T00:00:00Z"
    }
  ]
}`
	if err := os.WriteFile(baselineFile, []byte(baselineContent), 0o644); err != nil {
		t.Fatalf("failed to write baseline file: %v", err)
	}

	// Second scan.
	result2, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Verify the finding is suppressed (not baselined, because suppression takes precedence).
	for _, f := range result2.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			if f.Status != findings.StatusSuppressed {
				t.Errorf("expected status suppressed (not baselined), got %s", f.Status)
			}
			return
		}
	}
}

// ---------------------------------------------------------------------------
// RunHistoryScan tests
// ---------------------------------------------------------------------------

// initGitRepo creates a git repo with an initial commit containing the given
// files. Each key in files is a relative path and each value is the content.
// TestRunScanWithOptions_TrackedOnly verifies that --tracked-only scans only
// git-tracked files: an untracked working-tree file (scratch, build output, an
// un-added draft) is excluded, while committed files are still scanned. This
// makes a CI gate reproducible — it sees exactly what a reviewer sees.
func TestRunScanWithOptions_TrackedOnly(t *testing.T) {
	t.Parallel()

	secret := "package main\nconst key = \"" + testkey.AWSAccessKeyID() + "\"\n"
	dir := initGitRepo(t, map[string]string{"tracked.go": secret})

	// An untracked working-tree file with its own secret.
	if err := os.WriteFile(filepath.Join(dir, "untracked.go"), []byte(secret), 0o644); err != nil {
		t.Fatalf("writing untracked file: %v", err)
	}

	scanned := func(res *ScanResult, name string) bool {
		for _, f := range res.Findings.Findings() {
			if strings.HasSuffix(f.Location.FilePath, name) {
				return true
			}
		}
		return false
	}

	// A default scan sees both the tracked and the untracked file.
	full, err := RunScanWithOptions(dir, ScanOptions{})
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}
	if !scanned(full, "untracked.go") {
		t.Fatal("default scan should include the untracked file (sanity check)")
	}

	// --tracked-only drops the untracked file but keeps the tracked one.
	tracked, err := RunScanWithOptions(dir, ScanOptions{TrackedOnly: true})
	if err != nil {
		t.Fatalf("tracked-only scan: %v", err)
	}
	if scanned(tracked, "untracked.go") {
		t.Error("tracked-only scan must exclude the untracked working-tree file")
	}
	if !scanned(tracked, "tracked.go") {
		t.Error("tracked-only scan must still include the tracked file")
	}
}

// TestRunScan_SingleFileTarget verifies `nox scan path/to/file` scans just that
// file — loading config from the file's directory (not `file/.nox.yaml`) and
// producing findings for the file. This is the basis for fast pre-commit hooks
// and editor integrations. Previously a file target failed on config loading
// and the walker skipped its own root, yielding nothing.
func TestRunScan_SingleFileTarget(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	file := filepath.Join(dir, "app.py")
	if err := os.WriteFile(file, []byte("import os\neval(response)\nkey = \""+testkey.AWSAccessKeyID()+"\"\n"), 0o644); err != nil {
		t.Fatalf("writing file: %v", err)
	}
	// A sibling file that must NOT be scanned when a single file is targeted.
	if err := os.WriteFile(filepath.Join(dir, "other.py"), []byte("key = \""+testkey.AWSAccessKeyID()+"\"\n"), 0o644); err != nil {
		t.Fatalf("writing sibling: %v", err)
	}

	result, err := RunScan(file)
	if err != nil {
		t.Fatalf("RunScan(file): %v", err)
	}
	ff := result.Findings.Findings()
	if len(ff) == 0 {
		t.Fatal("expected findings for the single file")
	}
	for _, f := range ff {
		if strings.Contains(f.Location.FilePath, "other.py") {
			t.Errorf("single-file scan must not include the sibling other.py: %s", f.Location.FilePath)
		}
	}
}

func initGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()

	dir := t.TempDir()

	// git init
	cmd := exec.Command("git", "init")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		// Git may fork `gc --auto` on commit, which keeps writing into
		// .git/objects after the command returns; t.TempDir cleanup then
		// races it and RemoveAll fails with "directory not empty".
		"GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=gc.auto", "GIT_CONFIG_VALUE_0=0",
		"GIT_CONFIG_KEY_1=maintenance.auto", "GIT_CONFIG_VALUE_1=false")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}

	// Configure git user (required for commits).
	for _, args := range [][]string{
		{"config", "user.email", "test@nox.dev"},
		{"config", "user.name", "Nox Test"},
	} {
		cmd = exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git config: %v\n%s", err, out)
		}
	}

	// Write files.
	for path, content := range files {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	// Stage and commit.
	cmd = exec.Command("git", "add", "-A")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}

	cmd = exec.Command("git", "commit", "-m", "initial commit")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}

	return dir
}

// addCommit stages and commits files with the given message. Each key in
// files is a relative path and each value is the content.
func addCommit(t *testing.T, dir, message string, files map[string]string) {
	t.Helper()

	for path, content := range files {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	cmd := exec.Command("git", "add", "-A")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}

	cmd = exec.Command("git", "commit", "-m", message)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}
}

func TestRunHistoryScan_DetectsSecretInHistory(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"config.go": `package main

const apiKey = "` + testkey.AWSAccessKeyID() + `"
`,
	})

	result, err := RunHistoryScan(dir, &HistoryScanOptions{})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if result == nil {
		t.Fatal("expected non-nil result")
	}

	// Should find at least one SEC-001 finding.
	found := false
	for _, f := range result.Findings.Findings() {
		if f.RuleID != "SEC-001" {
			continue
		}
		found = true

		// Verify commit metadata is attached.
		if f.Metadata["commit_sha"] == "" {
			t.Error("expected commit_sha in metadata")
		}
		if f.Metadata["commit_author"] == "" {
			t.Error("expected non-empty commit_author in metadata")
		}
		if f.Metadata["commit_date"] == "" {
			t.Error("expected commit_date in metadata")
		}
		if f.Metadata["commit_message"] != "initial commit" {
			t.Errorf("expected commit_message 'initial commit', got %q", f.Metadata["commit_message"])
		}
		break
	}
	if !found {
		t.Error("expected SEC-001 finding for AWS key in history")
	}
}

func TestRunHistoryScan_EmptyRepo(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	// Init an empty repo with no commits.
	cmd := exec.Command("git", "init")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		// Git may fork `gc --auto` on commit, which keeps writing into
		// .git/objects after the command returns; t.TempDir cleanup then
		// races it and RemoveAll fails with "directory not empty".
		"GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=gc.auto", "GIT_CONFIG_VALUE_0=0",
		"GIT_CONFIG_KEY_1=maintenance.auto", "GIT_CONFIG_VALUE_1=false")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}

	result, err := RunHistoryScan(dir, &HistoryScanOptions{})
	if err != nil {
		t.Fatalf("expected no error for empty repo, got: %v", err)
	}

	if len(result.Findings.Findings()) != 0 {
		t.Errorf("expected 0 findings, got %d", len(result.Findings.Findings()))
	}
}

func TestRunHistoryScan_MaxDepth(t *testing.T) {
	t.Parallel()

	// Create repo with 3 commits, each introducing a secret.
	dir := initGitRepo(t, map[string]string{
		"file1.go": `const k1 = "` + testkey.AWSAccessKeyID() + `"`,
	})

	addCommit(t, dir, "second commit", map[string]string{
		"file2.go": `const k2 = "AKIAIOSFODNN7EXAMPL2"`,
	})

	addCommit(t, dir, "third commit", map[string]string{
		"file3.go": `const k3 = "AKIAIOSFODNN7EXAMPL3"`,
	})

	// Scan only the first commit.
	result, err := RunHistoryScan(dir, &HistoryScanOptions{
		MaxDepth: 1,
	})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Should only have findings from the first commit (file1.go).
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" && f.Location.FilePath != "file1.go" {
			t.Errorf("expected findings only from file1.go with MaxDepth=1, got %s", f.Location.FilePath)
		}
	}
}

func TestRunHistoryScan_CleanHistory(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"clean.go": `package main

func main() {
    println("hello")
}
`,
	})

	result, err := RunHistoryScan(dir, &HistoryScanOptions{})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if len(result.Findings.Findings()) != 0 {
		t.Errorf("expected 0 findings for clean history, got %d", len(result.Findings.Findings()))
	}
}

func TestRunHistoryScan_MultipleCommitsAccumulate(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"file1.go": `const k1 = "` + testkey.AWSAccessKeyID() + `"`,
	})

	addCommit(t, dir, "add second secret", map[string]string{
		"file2.go": `const k2 = "AKIAIOSFODNN7EXAMPL2"`,
	})

	result, err := RunHistoryScan(dir, &HistoryScanOptions{})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Should find secrets from both commits.
	files := make(map[string]bool)
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "SEC-001" {
			files[f.Location.FilePath] = true
		}
	}

	if !files["file1.go"] {
		t.Error("expected finding from file1.go")
	}
	if !files["file2.go"] {
		t.Error("expected finding from file2.go")
	}
}

func TestRunHistoryScan_NotAGitRepo(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	_, err := RunHistoryScan(dir, &HistoryScanOptions{})
	if err == nil {
		t.Fatal("expected error for non-git directory, got nil")
	}
}

func TestRunHistoryScan_ResultHasRules(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"clean.go": `package main`,
	})

	result, err := RunHistoryScan(dir, &HistoryScanOptions{})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	// Even with no findings, the result should have the secrets rules loaded.
	if result.Rules == nil {
		t.Fatal("expected non-nil rules")
	}
	if len(result.Rules.Rules()) == 0 {
		t.Error("expected rules to be populated")
	}
	if result.Inventory == nil {
		t.Fatal("expected non-nil inventory")
	}
	if result.AIInventory == nil {
		t.Fatal("expected non-nil AI inventory")
	}
}

func TestRunScanContext_CanceledContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel before running
	_, err := RunScanContext(ctx, t.TempDir(), ScanOptions{})
	if err == nil {
		t.Fatal("expected error from a canceled context")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func TestConfidenceMeetsThreshold(t *testing.T) {
	cases := []struct {
		conf, thresh findings.Confidence
		want         bool
	}{
		{findings.ConfidenceHigh, findings.ConfidenceHigh, true},
		{findings.ConfidenceMedium, findings.ConfidenceHigh, false},
		{findings.ConfidenceLow, findings.ConfidenceHigh, false},
		{findings.ConfidenceMedium, findings.ConfidenceMedium, true},
		{findings.ConfidenceLow, findings.ConfidenceMedium, false},
		{findings.ConfidenceLow, findings.ConfidenceLow, true},
		{findings.ConfidenceHigh, findings.ConfidenceLow, true},
		{findings.ConfidenceMedium, "", true}, // empty threshold = pass-through
	}
	for _, c := range cases {
		if got := ConfidenceMeetsThreshold(c.conf, c.thresh); got != c.want {
			t.Errorf("ConfidenceMeetsThreshold(%q,%q)=%v want %v", c.conf, c.thresh, got, c.want)
		}
	}
}

// TestRunScan_PostScanPluginHook verifies the post-scan hook (which runs
// context-requiring plugins like reachability that need the scan's findings)
// fires when plugins are required, and that a finding it adds flows through the
// rest of the pipeline into the result.
func TestRunScan_PostScanPluginHook(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".nox.yaml"),
		[]byte("plugins:\n  required:\n    - nox/reachability\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	called := false
	var gotRequired []string
	PostScanPluginHook = func(_ context.Context, result *ScanResult, _ string, required []string) error {
		called = true
		gotRequired = required
		result.Findings.Add(findings.Finding{
			RuleID: "REACH-001", Severity: findings.SeverityInfo, Confidence: findings.ConfidenceHigh,
			Message: "unreachable (test)", Location: findings.Location{FilePath: "app.py", StartLine: 1},
			Metadata: map[string]string{"reachable": "false"},
		})
		return nil
	}
	defer func() { PostScanPluginHook = nil }()

	res, err := RunScan(dir)
	if err != nil {
		t.Fatalf("RunScan: %v", err)
	}
	if !called {
		t.Fatal("post-scan hook was not called despite plugins.required being set")
	}
	if len(gotRequired) != 1 || gotRequired[0] != "nox/reachability" {
		t.Errorf("hook got required=%v, want [nox/reachability]", gotRequired)
	}
	found := false
	for _, f := range res.Findings.Findings() {
		if f.RuleID == "REACH-001" {
			found = true
		}
	}
	if !found {
		t.Error("finding added by the post-scan hook did not reach the result")
	}
}

// refineContextDowngradeFixture builds a finding set exercising every branch of
// the context-gated downgrade: an in-scope code-pattern family in a
// non-production tree (downgrades), the same family in real source (kept), an
// out-of-scope SEC-* in tests (kept), and a VULN-* dependency fact in vendor
// (kept).
//
// Paths avoid the default noise-dir names (test/, examples/, ...) because the
// pre-existing GeneratedPaths noise filter already *removes* AI-*/MCP-* findings
// there. We use docs/ and dist/ — non-production for the downgrade but not on
// the noise-dir list — so the downgrade is what we observe, not the removal.
func refineContextDowngradeFixture() *findings.FindingSet {
	fs := findings.NewFindingSet()
	// In-scope code-pattern family, non-production path -> downgrades.
	fs.Add(findings.Finding{RuleID: "IAC-010", Severity: findings.SeverityHigh, Confidence: findings.ConfidenceHigh, Location: findings.Location{FilePath: "docs/main.tf", StartLine: 1}, Message: "iac misconfig in docs"})
	// Same family + severity, real source -> kept.
	fs.Add(findings.Finding{RuleID: "IAC-010", Severity: findings.SeverityHigh, Confidence: findings.ConfidenceHigh, Location: findings.Location{FilePath: "src/main.tf", StartLine: 1}, Message: "iac misconfig in source"})
	// Out-of-scope family in a non-production tree -> kept (test secrets are real).
	// SEC-* survives the noise-dir filter (that filter only drops AI-*/MCP-*), so
	// tests/ is a valid place to assert SEC is neither removed nor downgraded.
	fs.Add(findings.Finding{RuleID: "SEC-001", Severity: findings.SeverityCritical, Confidence: findings.ConfidenceHigh, Location: findings.Location{FilePath: "tests/creds_test.py", StartLine: 1}, Message: "hardcoded key in test"})
	// Dependency fact in vendor/ -> kept (risk is a property of the package).
	fs.Add(findings.Finding{RuleID: "VULN-001", Severity: findings.SeverityHigh, Confidence: findings.ConfidenceHigh, Location: findings.Location{FilePath: "vendor/x/pkg.json", StartLine: 1}, Message: "vulnerable dep"})
	return fs
}

func findBy(fs *findings.FindingSet, ruleID, path string) *findings.Finding {
	for i := range fs.Findings() {
		f := fs.Findings()[i]
		if f.RuleID == ruleID && f.Location.FilePath == path {
			return &f
		}
	}
	return nil
}

func TestRefineFindings_ContextDowngrade_Default(t *testing.T) {
	t.Parallel()

	fs := refineContextDowngradeFixture()
	if err := refineFindings(fs, &ScanConfig{}, ScanOptions{}, t.TempDir(), nil, nil, nil); err != nil {
		t.Fatalf("refineFindings: %v", err)
	}

	// IAC-010 in docs/ downgrades high->medium and records provenance.
	ex := findBy(fs, "IAC-010", "docs/main.tf")
	if ex == nil {
		t.Fatal("IAC-010 in docs/ missing")
	}
	if ex.Severity != findings.SeverityMedium {
		t.Errorf("docs IAC-010 severity = %q, want medium", ex.Severity)
	}
	if ex.Metadata["original_severity"] != "high" {
		t.Errorf("docs IAC-010 original_severity = %q, want high", ex.Metadata["original_severity"])
	}
	if ex.Metadata["context"] != "non-production" {
		t.Errorf("docs IAC-010 context = %q, want non-production", ex.Metadata["context"])
	}

	// IAC-010 in src/ is untouched — real shipping source.
	src := findBy(fs, "IAC-010", "src/main.tf")
	if src == nil || src.Severity != findings.SeverityHigh {
		t.Errorf("src IAC-010 must stay high, got %+v", src)
	}
	if src != nil && src.Metadata["original_severity"] != "" {
		t.Error("src IAC-010 must not carry original_severity")
	}

	// SEC-001 in tests/ is out of scope — a leaked key in a test is often real.
	sec := findBy(fs, "SEC-001", "tests/creds_test.py")
	if sec == nil || sec.Severity != findings.SeverityCritical {
		t.Errorf("SEC-001 in tests must stay critical, got %+v", sec)
	}

	// VULN-001 in vendor/ is a dependency fact — not downgraded.
	vuln := findBy(fs, "VULN-001", "vendor/x/pkg.json")
	if vuln == nil || vuln.Severity != findings.SeverityHigh {
		t.Errorf("VULN-001 in vendor must stay high, got %+v", vuln)
	}
}

func TestRefineFindings_ContextDowngrade_Disabled(t *testing.T) {
	t.Parallel()

	fs := refineContextDowngradeFixture()
	off := false
	cfg := &ScanConfig{}
	cfg.Scan.ContextDowngrade = &off
	if err := refineFindings(fs, cfg, ScanOptions{}, t.TempDir(), nil, nil, nil); err != nil {
		t.Fatalf("refineFindings: %v", err)
	}

	ex := findBy(fs, "IAC-010", "docs/main.tf")
	if ex == nil || ex.Severity != findings.SeverityHigh {
		t.Errorf("with context_downgrade:false, docs IAC-010 must stay high, got %+v", ex)
	}
	if ex != nil && ex.Metadata["original_severity"] != "" {
		t.Error("disabled downgrade must not stamp original_severity")
	}
}

// TestScan_TrackedOnlyOutsideRepoIsError guards a silent scope inversion.
//
// --tracked-only seeds the walker's allow-list from `git ls-files`. On a git
// failure the previous code skipped that block, leaving the allow-list empty —
// which the walker reads as "no restriction", so --tracked-only silently
// scanned the ENTIRE working tree including the untracked and generated files
// the flag exists to exclude. An operator got the opposite of what they asked
// for. It is now a hard error, matching --vex / --terraform-plan.
func TestScan_TrackedOnlyOutsideRepoIsError(t *testing.T) {
	t.Parallel()

	dir := t.TempDir() // a temp dir is not a git repository
	if err := os.WriteFile(filepath.Join(dir, "untracked.py"),
		[]byte("x = 1\n"), 0o644); err != nil {
		t.Fatalf("writing file: %v", err)
	}

	_, err := RunScanWithOptions(dir, ScanOptions{TrackedOnly: true, Offline: true})
	if err == nil {
		t.Fatal("expected an error for --tracked-only outside a git repository, got nil")
	}
	if !strings.Contains(err.Error(), "tracked-only") {
		t.Errorf("expected the error to name --tracked-only, got: %v", err)
	}
}

// TestRunScan_EmailInFixtureTreeIsNoise: DATA-001 is dropped inside fixture
// trees, downgraded in docs, and reported at low in shipping source. Registry
// mocks carry one maintainer address per package version; one package
// manager's test tree produced 184,599 of them before this held.
func TestRunScan_EmailInFixtureTreeIsNoise(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	body := `{"maintainers": [{"email": "maintainer@some-registry-user.io"}]}` + "\n"
	files := map[string]string{
		"test/fixtures/registry/pkg.json": body,
		"docs/contributors.json":          body,
		"src/notify.json":                 body,
	}
	for rel, content := range files {
		path := filepath.Join(tmpDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	result, err := RunScan(tmpDir)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	got := map[string]findings.Severity{}
	for _, f := range result.Findings.Findings() {
		if f.RuleID == "DATA-001" {
			got[filepath.ToSlash(f.Location.FilePath)] = f.Severity
		}
	}
	if _, ok := got["test/fixtures/registry/pkg.json"]; ok {
		t.Errorf("DATA-001 reported inside a fixture tree: %v", got)
	}
	if sev := got["docs/contributors.json"]; sev != findings.SeverityInfo {
		t.Errorf("DATA-001 in docs: got %q, want info (downgraded)", sev)
	}
	if sev := got["src/notify.json"]; sev != findings.SeverityLow {
		t.Errorf("DATA-001 in source: got %q, want low", sev)
	}
}

// gitIn runs git in dir for a test, failing it on error.
func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=gc.auto", "GIT_CONFIG_VALUE_0=0",
		"GIT_CONFIG_KEY_1=maintenance.auto", "GIT_CONFIG_VALUE_1=false")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// A linked worktree under a directory the parent .gitignores must not be
// scanned, even when the parent's index names it. `git ls-files
// --recurse-submodules` expands a gitlink registered in .gitmodules into the
// worktree's files, which made every one of them look tracked and so exempt
// from the parent's ignore: each finding of the real tree was reported twice,
// the copy under a path no waiver could stay ahead of (#830).
func TestWalkArtifacts_IgnoredLinkedWorktreeNotScanned(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		".gitignore":     ".claude/\n",
		"scripts/run.py": "import os\n",
	})
	gitIn(t, repo, "worktree", "add", "-q", ".claude/worktrees/agent-1", "-b", "wt1")
	// The ways a worktree ends up in the parent's index: `git add` of the
	// embedded checkout, with its path registered as a submodule.
	gitIn(t, repo, "add", "-f", ".claude/worktrees/agent-1")
	if err := os.WriteFile(filepath.Join(repo, ".gitmodules"),
		[]byte("[submodule \".claude/worktrees/agent-1\"]\n\tpath = .claude/worktrees/agent-1\n\turl = ./\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "submodule", "init")

	artifacts, err := walkArtifacts(repo, &ScanConfig{}, ScanOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var sawReal bool
	for _, a := range artifacts {
		if strings.HasPrefix(a.Path, ".claude/") {
			t.Errorf("file under a gitignored linked worktree was scanned: %s", a.Path)
		}
		if a.Path == "scripts/run.py" {
			sawReal = true
		}
	}
	if !sawReal {
		t.Fatalf("the real tree must still be scanned: %+v", artifacts)
	}
}
