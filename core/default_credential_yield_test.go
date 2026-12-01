package core

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// APPCFG-011 reports a default password once: where IAC-225 already reports
// the YAML password literal on that line, APPCFG-011 yields; where nothing
// else reports the line (a Python default argument), APPCFG-011 stands.
func TestDefaultCredentialYieldsToSameLineCredentialFinding(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"docker-compose.yml": "services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: postgres\n",
		"manage.py":          "def add_admin(password='admin'):\n    return password\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := RunScanWithOptions(dir, ScanOptions{Offline: true, DisableOSV: true})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	byLine := map[string][]string{}
	for _, f := range result.Findings.Findings() {
		k := filepath.Base(f.Location.FilePath)
		if f.Location.StartLine == 5 && k == "docker-compose.yml" || f.Location.StartLine == 1 && k == "manage.py" {
			byLine[k] = append(byLine[k], f.RuleID)
		}
	}
	compose := byLine["docker-compose.yml"]
	if !slices.Contains(compose, "IAC-225") {
		t.Fatalf("compose line 5: want IAC-225 to report the password literal, got %v", compose)
	}
	if slices.Contains(compose, "APPCFG-011") {
		t.Fatalf("compose line 5: APPCFG-011 must yield to IAC-225 on the same line, got %v", compose)
	}
	if !slices.Contains(byLine["manage.py"], "APPCFG-011") {
		t.Fatalf("manage.py line 1: want APPCFG-011 where no other rule reports the line, got %v", byLine["manage.py"])
	}
}
