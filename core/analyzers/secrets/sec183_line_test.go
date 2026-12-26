package secrets

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

func TestSEC183ReportsHeaderLineNotEarlierCurl(t *testing.T) {
	script := `#!/bin/sh
for i in $(seq 1 30); do
  if curl -s -o /dev/null "http://127.0.0.1:8200/v1/sys/health"; then break; fi
  sleep 1
done

curl -s -H "X-Vault-Token: roottoken" -X POST \
  -d '{"data":{"k":"v"}}' "http://127.0.0.1:8200/v1/secret/data/x"
`
	dir := t.TempDir()
	abs := filepath.Join(dir, "deploy.sh")
	if err := os.WriteFile(abs, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	a := NewAnalyzer()
	fs, err := a.ScanArtifacts(context.Background(), []discovery.Artifact{
		{Path: "deploy.sh", AbsPath: abs},
	})
	if err != nil {
		t.Fatal(err)
	}
	var hits []int
	for _, f := range fs.Findings() {
		if f.RuleID == "SEC-183" {
			hits = append(hits, f.Location.StartLine)
		}
	}
	if len(hits) != 1 || hits[0] != 7 {
		t.Fatalf("SEC-183 lines = %v, want [7]", hits)
	}
}
