package ai

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

// legacyGrantConfigs are the configurations whose inventory was recorded before
// tool grant evidence existed. Regenerate the golden files only from a build
// without that field.
var legacyGrantConfigs = map[string]string{
	"mixed": `{
  "mcpServers": {
    "named": {"command": "mcp-fs", "args": ["--tools", "read_file,list_dir"]},
    "broad": {"command": "mcp-fs", "args": ["--tools=*"]},
    "silent": {"command": "npx", "args": ["-y", "my-tool-server@1.2.3"]},
    "remote": {"type": "http", "url": "https://mcp.example.com/v1?x=1"},
    "broken": "not-an-object"
  }
}
`,
	"unreadable":  "{\n  \"mcpServers\": {\n    \"fs\": {\"command\": \"x\"},\n  }\n}\n",
	"not_a_table": "{\n  \"mcpServers\": [\"fs\"]\n}\n",
	"no_servers":  "{\"other\": true}\n",
}

// scanGrantFile runs the analyzer over one file, as a scan does.
func scanGrantFile(t *testing.T, name, content string) *Inventory {
	t.Helper()
	abs := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(abs, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, inv, err := NewAnalyzer().ScanArtifacts(context.Background(), []discovery.Artifact{
		{Path: name, AbsPath: abs, Type: discovery.AIComponent, Size: int64(len(content))},
	})
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// Everything the inventory said before the evidence was added, it still says,
// byte for byte: the conservative `*` rows, the fields and the schema version.
func TestToolGrantEvidence_LegacyInventoryUnchanged(t *testing.T) {
	for name, config := range legacyGrantConfigs {
		t.Run(name, func(t *testing.T) {
			inv := scanGrantFile(t, ".mcp.json", config)
			inv.ToolGrants = nil
			got, err := inv.JSON()
			if err != nil {
				t.Fatal(err)
			}
			golden := filepath.Join("testdata", "tool_grants", name+".golden.json")
			if os.Getenv("NOX_WRITE_GOLDEN") != "" {
				if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, got, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("inventory changed\n got: %s\nwant: %s", got, want)
			}
		})
	}
}
