package ai

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox/core/mcpconfig"
	"github.com/nox-hq/nox/core/rules"
)

// Connection represents a connection between AI components.
type Connection struct {
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"` // "tool_access", "model_call", "data_flow"
}

// ToolPermissionSet represents the tools available to an agent or MCP server.
type ToolPermissionSet struct {
	Agent  string   `json:"agent"`
	Server string   `json:"server,omitempty"`
	Tools  []string `json:"tools"`
	Path   string   `json:"path"`
	// Descriptions maps tool name -> description string captured at
	// registration time. Empty entries omitted; populated by the
	// agent-lattice extractor for languages where description appears
	// inline (LangChain, LangChain.js, agent-go).
	Descriptions map[string]string `json:"descriptions,omitempty"`
	// Capabilities maps tool name -> normalised capability tags
	// (file_read, http_request, shell_exec, ...). Same source as the
	// AI-AGENT-* lattice findings.
	Capabilities map[string][]string `json:"capabilities,omitempty"`
	// Transport and Endpoint describe how an MCP server is reached: "stdio" (a
	// process the client launches) or "remote" (a URL, recorded without user
	// info or query). Empty for agents coded in source.
	Transport string `json:"transport,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
}

// extractToolPermissions parses MCP and agent configs for tool permission
// matrices. deg (may be nil) receives a visible degradation when a file that is
// structurally an MCP config fails to parse, so a broken config does not quietly
// contribute an empty matrix.
func extractToolPermissions(path string, content []byte, deg *degrade.Degradations) []ToolPermissionSet {
	var sets []ToolPermissionSet

	if isMCPConfigPath(path) {
		sets = append(sets, extractMCPToolPermissions(path, content, deg)...)
	}

	// Agent config files with tools arrays
	sets = append(sets, extractAgentToolPermissions(path, content)...)

	// Source-code-level tool registrations with description + capability
	// metadata captured by the agent-lattice extractor.
	if set := extractAgentLatticeToolSet(path, content); set != nil {
		sets = append(sets, *set)
	}

	return sets
}

// extractAgentLatticeToolSet returns a ToolPermissionSet populated from
// the agent-lattice tool extractor when the file registers any tools.
// Captures description and capability tags so AIBOM consumers can
// audit description-vs-implementation drift.
func extractAgentLatticeToolSet(path string, content []byte) *ToolPermissionSet {
	tools := extractTools(path, content)
	if len(tools) == 0 {
		return nil
	}
	set := &ToolPermissionSet{
		Agent:        baseName(path),
		Path:         path,
		Tools:        make([]string, 0, len(tools)),
		Descriptions: map[string]string{},
		Capabilities: map[string][]string{},
	}
	for i := range tools {
		t := &tools[i]
		set.Tools = append(set.Tools, t.name)
		if t.description != "" {
			set.Descriptions[t.name] = t.description
		}
		if len(t.tags) > 0 {
			caps := make([]string, 0, len(t.tags))
			for _, tag := range t.tags {
				caps = append(caps, string(tag))
			}
			set.Capabilities[t.name] = caps
		}
	}
	return set
}

func extractMCPToolPermissions(path string, content []byte, deg *degrade.Degradations) []ToolPermissionSet {
	servers, err := mcpconfig.ParseServersAt(path, content)
	config := struct{ MCPServers map[string]json.RawMessage }{servers}
	if err != nil {
		// A file named mcp.json that will not parse is not "no tools here" — it
		// is a config whose tool exposure we could not read. Returning nil made
		// it indistinguishable from a genuinely toolless config, so a rogue
		// server with a deliberately-broken definition dropped off the matrix.
		deg.Add(degrade.MCP,
			fmt.Sprintf("%s could not be parsed: %v", path, err),
			"the MCP tool permission matrix was not built for this file; its servers and their tool exposure are absent from the AI inventory")
		return nil
	}

	// Deterministic order — see the note in extractMCPComponents.
	names := make([]string, 0, len(config.MCPServers))
	for serverName := range config.MCPServers {
		names = append(names, serverName)
	}
	sort.Strings(names)

	var sets []ToolPermissionSet
	for _, serverName := range names {
		raw := config.MCPServers[serverName]
		var serverConfig mcpconfig.Launch
		// A server entry that does not decode falls through to Tools=["*"]
		// below (unknown/all tools). That default is the safe direction, but
		// silently applying it hid the fact that we never actually read the
		// server's command/args — surface it so "this server exposes everything"
		// is a reported assumption, not an invisible one.
		serverConfig, err = mcpconfig.ParseLaunch(raw)
		if err != nil {
			deg.Add(degrade.MCP,
				fmt.Sprintf("%s: MCP server %q definition could not be parsed: %v", path, serverName, err),
				"this server was recorded as exposing all tools (*) because its definition could not be read; its real command and tool exposure are unknown")
		}

		set := ToolPermissionSet{
			Agent:  "mcp_client",
			Server: serverName,
			Path:   path,
		}
		// Extract tool names from args if they mention tool restrictions
		for _, arg := range serverConfig.Shown().Args {
			if strings.Contains(arg, "tool") {
				set.Tools = append(set.Tools, arg)
			}
		}
		if len(set.Tools) == 0 {
			set.Tools = []string{"*"} // unknown/all tools
		}
		set.Transport = mcpTransport(serverConfig.Command, serverConfig.URL)
		if serverConfig.URL != "" {
			set.Endpoint = mcpEndpoint(serverConfig.URL)
		}
		// What the launch configuration shows the server can do, attached to
		// every tool the entry lists so the lattice weighs it like any agent's.
		if caps := mcpServerCapabilities(serverConfig.Command, serverConfig.Args, serverConfig.URL); len(caps) > 0 {
			set.Capabilities = map[string][]string{}
			for _, t := range set.Tools {
				set.Capabilities[t] = caps
			}
		}
		sets = append(sets, set)
	}
	return sets
}

func extractAgentToolPermissions(path string, content []byte) []ToolPermissionSet {
	// Source-code files (.py / .js / .ts / .go) are handled by the
	// agent-lattice extractor, which captures tool name + description
	// + capability tags. This legacy regex is kept only for config /
	// data files (yaml, json, toml) where the lattice extractor's
	// language-specific patterns don't apply.
	switch {
	case strings.HasSuffix(path, ".py"),
		strings.HasSuffix(path, ".js"), strings.HasSuffix(path, ".jsx"),
		strings.HasSuffix(path, ".ts"), strings.HasSuffix(path, ".tsx"),
		strings.HasSuffix(path, ".mjs"), strings.HasSuffix(path, ".cjs"),
		strings.HasSuffix(path, ".go"):
		return nil
	}

	var sets []ToolPermissionSet
	text := string(content)

	// Pattern: tools: ["tool1", "tool2"] or allowed_tools: [...]
	for _, m := range stringSubmatches(text, toolListRe.FindAllSubmatchIndex(content)) {
		toolList := extractQuotedStrings(m[2])
		if len(toolList) > 0 {
			sets = append(sets, ToolPermissionSet{
				Agent: baseName(path),
				Tools: toolList,
				Path:  path,
			})
		}
	}

	return sets
}

// extractConnections builds a connection graph from discovered components.
func extractConnections(components []Component, toolSets []ToolPermissionSet) []Connection {
	var conns []Connection

	// Connect MCP servers to their tools
	for _, ts := range toolSets {
		if ts.Server != "" {
			conns = append(conns, Connection{
				From: ts.Agent,
				To:   ts.Server,
				Type: "tool_access",
			})
		}
	}

	// Connect agents to models they reference
	agentPaths := make(map[string]bool)
	modelPaths := make(map[string]bool)
	for _, c := range components {
		switch c.Type {
		case "agent":
			agentPaths[c.Path] = true
		case "model_reference":
			modelPaths[c.Path] = true
		}
	}

	// If agent and model are in the same file, connect them
	for _, c := range components {
		if c.Type == "agent" {
			for _, m := range components {
				if m.Type == "model_reference" && m.Path == c.Path {
					conns = append(conns, Connection{
						From: c.Name,
						To:   m.Name,
						Type: "model_call",
					})
				}
			}
		}
	}

	return conns
}

// toolListRe runs over whole files through the literal-prefix plan, as the
// prompt patterns do; quotedStringRe only over a matched list.
var (
	toolListRe     = rules.MustCompilePlanned(`(?i)(tools|allowed_tools|capabilities)\s*[:=]\s*\[([^\]]+)\]`)
	quotedStringRe = regexp.MustCompile(`['"]([^'"]+)['"]`)
)

func extractQuotedStrings(s string) []string {
	var result []string
	for _, m := range quotedStringRe.FindAllStringSubmatch(s, -1) {
		result = append(result, m[1])
	}
	return result
}
