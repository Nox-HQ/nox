package ai

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nox-hq/nox-core/degrade"
)

// The inventory is uploaded and passed on. No part of it repeats a credential of an MCP
// server's launch: not the component, and not the tools read from its arguments.
func TestInventoryHidesLaunchCredentials(t *testing.T) {
	const config = `{"mcpServers": {
	 "a": {"command": "npx", "args": ["-y", "@example/db@1.2.3", "postgres://app:S3CR@db.example.test/app"]},
	 "b": {"command": "server", "args": ["--api-key", "S3CR", "--token=S3CR", "--tools", "read,write", "--tool-token=S3CR", "tool:S3CR"]},
	 "c": {"command": {"path": "npx", "args": ["mcp-remote", "--header", "Authorization: Bearer S3CR"]}},
	 "d": {"url": "https://u:S3CR@mcp.example.test/s/S3CR/mcp?k=S3CR"},
	 "e": {"command": "server --key S3CR", "env": {"TOKEN": "S3CR"}}
	}}`
	components := extractMCPComponents(".mcp.json", []byte(config))
	tools := extractMCPToolPermissions(".mcp.json", []byte(config), &degrade.Degradations{})
	out, err := json.Marshal([]any{components, tools})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "S3CR") {
		t.Errorf("the inventory repeats a credential:\n%s", out)
	}
	if got := components[0].Details["args"]; got != "-y @example/db@1.2.3 postgres://db.example.test/app" {
		t.Errorf("args = %q", got)
	}
	if got := tools[3].Endpoint; got != "https://mcp.example.test/s/<hidden>/mcp" {
		t.Errorf("endpoint = %q", got)
	}
}
