package ai

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/mcpconfig"
)

// Tool grant evidence says what one checked-in MCP configuration declares about
// the tools each server may expose, and how sure that reading is. It sits beside
// the tool permission matrix rather than inside it: the matrix keeps its
// conservative `*` row for every server it cannot resolve, and consumers that
// read it see exactly what they saw before.
//
// The matrix cannot tell four situations apart, and they mean different things
// to a reviewer:
//
//   - explicit_named_grant: a recognised tool-selection argument names tools.
//   - explicit_broad_grant: a recognised tool-selection argument grants all.
//   - unresolved_restriction: the server definition was read, but no tool
//     restriction nox recognises could be resolved from it. That is not a
//     finding that every tool is exposed, and not one that none is.
//   - parse_failure: the server definition, or the whole file, could not be
//     read. Nothing is known about its tools; it is not an absence of tools.
//
// Every grant is read from launch arguments by name, so it is inferred: the
// configuration says what the server is asked to expose, not what it does. No
// entry says anything about runtime enforcement, which is never observed here.

// Grant reasons.
const (
	GrantExplicitNamed = "explicit_named_grant"
	GrantExplicitBroad = "explicit_broad_grant"
	GrantUnresolved    = "unresolved_restriction"
	GrantParseFailure  = "parse_failure"
)

// Grant details: why an entry has its reason. A fixed vocabulary, so nothing
// from the configuration file is echoed through it.
const (
	grantDetailToolArgument      = "tool_argument"            // a recognised flag with a readable value
	grantDetailNoToolArgument    = "no_tool_argument"         // nothing in the launch selects tools
	grantDetailUnrecognized      = "unrecognized_tool_argument"
	grantDetailUnresolvableValue = "unresolvable_value"       // a recognised flag whose value is missing or not a list of names
	grantDetailServerDefinition  = "server_definition_invalid" // one server entry did not decode
	grantDetailFileInvalid       = "file_invalid_json"         // the whole file did not parse
	grantDetailServersNotObject  = "servers_not_object"        // the servers key holds something other than a table
)

// Grant scopes.
const (
	grantScopeServer = "server"
	grantScopeFile   = "file"
)

// RuntimeNotVerified is the only runtime state a configuration can support:
// whether a server enforces what its arguments ask for is never observed by a
// static scan.
const RuntimeNotVerified = "not_verified"

// grantProviderClaudeCodeProject names the one configuration this slice reads:
// Claude Code's project-scoped .mcp.json, the MCP config a repository checks in
// for every collaborator.
const grantProviderClaudeCodeProject = "claude_code_project_mcp_json"

// ToolGrantEvidence is one server's (or one unreadable file's) declared tool
// exposure, with where it was read and how far it can be trusted.
type ToolGrantEvidence struct {
	Provider string `json:"provider"`
	Path     string `json:"path"`
	// Line is the 1-based line of the server's key, or of the parse error for
	// a file that does not parse. 0 (omitted) when it cannot be located.
	Line int `json:"line,omitempty"`
	// Scope is "server" for one server entry, "file" for a file whose servers
	// could not be read at all.
	Scope  string `json:"scope"`
	Server string `json:"server,omitempty"`
	Reason string `json:"reason"`
	Detail string `json:"detail"`
	// Flags lists the recognised tool-selection arguments that were read. Only
	// names from a fixed list appear here, never a value from the file.
	Flags []string `json:"flags,omitempty"`
	// Tools are the named tools of an explicit_named_grant, sorted. A value
	// appears only when it has the shape of a tool name.
	Tools []string `json:"tools,omitempty"`
	// Inferred is true for every grant read from launch arguments: the meaning
	// of the argument is inferred from its name, it is not resolved policy.
	Inferred bool `json:"inferred"`
	// RuntimeEnforcement is always RuntimeNotVerified.
	RuntimeEnforcement string `json:"runtime_enforcement"`
}

// isGrantEvidencePath reports whether p is the configuration this slice reads:
// a file named exactly .mcp.json, which Claude Code reads from a project.
func isGrantEvidencePath(p string) bool {
	return baseName(strings.ReplaceAll(p, `\`, "/")) == ".mcp.json"
}

// toolGrantFlags are the launch arguments read as tool selection. They are the
// spellings MCP servers commonly accept for "expose only these tools" (the
// GitHub MCP server's --toolsets and --tools among them).
var toolGrantFlags = map[string]bool{
	"--tools":         true,
	"--toolsets":      true,
	"--allowed-tools": true,
	"--enabled-tools": true,
}

// toolNameRe is the shape a value must have to be reported as a tool name.
// Anything else (an environment reference, a path, a sentence) leaves the grant
// unresolved and is never copied into the evidence.
var toolNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}$`)

// extractToolGrantEvidence reads the tool grants of a checked-in Claude Code
// .mcp.json. It returns nil for any other path, and for a file that parses and
// declares no servers. Output is sorted by server name, so it is deterministic.
func extractToolGrantEvidence(path string, content []byte) []ToolGrantEvidence {
	if !isGrantEvidencePath(path) {
		return nil
	}
	servers, err := mcpconfig.ParseServersAt(path, content)
	if err != nil {
		return []ToolGrantEvidence{newFileFailure(path, grantDetailFileInvalid, errorLine(content, err))}
	}
	if servers == nil {
		// ParseServersAt answers nil both for a file with no servers key and for
		// a servers key that is not a table. Only the first is an absence.
		if line, bad := serversNotObject(path, content); bad {
			return []ToolGrantEvidence{newFileFailure(path, grantDetailServersNotObject, line)}
		}
		return nil
	}

	lines := serverKeyLines(path, content)
	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]ToolGrantEvidence, 0, len(names))
	for _, name := range names {
		ev := ToolGrantEvidence{
			Provider:           grantProviderClaudeCodeProject,
			Path:               path,
			Line:               lines[name],
			Scope:              grantScopeServer,
			Server:             name,
			RuntimeEnforcement: RuntimeNotVerified,
		}
		launch, err := mcpconfig.ParseLaunch(servers[name])
		if err != nil {
			ev.Reason, ev.Detail = GrantParseFailure, grantDetailServerDefinition
		} else {
			classifyLaunchGrant(&ev, launch.Args)
		}
		out = append(out, ev)
	}
	return out
}

func newFileFailure(path, detail string, line int) ToolGrantEvidence {
	return ToolGrantEvidence{
		Provider:           grantProviderClaudeCodeProject,
		Path:               path,
		Line:               line,
		Scope:              grantScopeFile,
		Reason:             GrantParseFailure,
		Detail:             detail,
		RuntimeEnforcement: RuntimeNotVerified,
	}
}

// classifyLaunchGrant sets the reason of a decoded server from its arguments.
// Where readings disagree the less resolved one wins: any broad grant makes the
// server broad, and anything unresolved keeps named tools from being claimed.
func classifyLaunchGrant(ev *ToolGrantEvidence, args []string) {
	var (
		flags                    []string
		tools                    = map[string]bool{}
		broad, unresolvedValue   bool
		unrecognized, recognised bool
	)
	for i := 0; i < len(args); i++ {
		flag, value, hasValue := strings.Cut(args[i], "=")
		if toolGrantFlags[flag] {
			recognised = true
			flags = append(flags, flag)
			if !hasValue && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				value, hasValue = args[i+1], true
				i++
			}
			named, isBroad, ok := parseToolList(value, hasValue)
			switch {
			case !ok:
				unresolvedValue = true
			case isBroad:
				broad = true
			default:
				for _, t := range named {
					tools[t] = true
				}
			}
			continue
		}
		if strings.Contains(strings.ToLower(args[i]), "tool") {
			unrecognized = true
		}
	}

	if recognised {
		ev.Inferred = true
		ev.Flags = uniqueSorted(flags)
	}
	switch {
	case broad:
		ev.Reason, ev.Detail = GrantExplicitBroad, grantDetailToolArgument
	case unresolvedValue:
		ev.Reason, ev.Detail = GrantUnresolved, grantDetailUnresolvableValue
	case unrecognized:
		ev.Reason, ev.Detail = GrantUnresolved, grantDetailUnrecognized
	case recognised:
		ev.Reason, ev.Detail = GrantExplicitNamed, grantDetailToolArgument
		ev.Tools = make([]string, 0, len(tools))
		for t := range tools {
			ev.Tools = append(ev.Tools, t)
		}
		sort.Strings(ev.Tools)
	default:
		ev.Reason, ev.Detail = GrantUnresolved, grantDetailNoToolArgument
	}
}

// parseToolList reads a comma-separated tool selection. ok is false when there
// is no value, or when any element is not shaped like a tool name; broad is
// true when an element is `*` or `all`.
func parseToolList(value string, hasValue bool) (named []string, broad, ok bool) {
	if !hasValue {
		return nil, false, false
	}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		switch {
		case part == "*" || strings.EqualFold(part, "all"):
			broad = true
		case toolNameRe.MatchString(part):
			named = append(named, part)
		default:
			return nil, false, false
		}
	}
	return named, broad, true
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// errorLine is the 1-based line of a JSON decode error, or 0 when the error
// carries no offset.
func errorLine(content []byte, err error) int {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return lineAt(content, syn.Offset)
	case errors.As(err, &typ):
		return lineAt(content, typ.Offset)
	}
	return 0
}

func lineAt(content []byte, offset int64) int {
	if offset < 0 {
		return 0
	}
	if offset > int64(len(content)) {
		offset = int64(len(content))
	}
	return bytes.Count(content[:offset], []byte("\n")) + 1
}

// serversNotObject reports whether the file's servers key is present and holds
// something other than an object or null, with the line of that key.
func serversNotObject(path string, content []byte) (int, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(content, &top) != nil {
		return 0, false
	}
	raw, ok := top[mcpconfig.ServersKey(path)]
	if !ok {
		return 0, false
	}
	v := bytes.TrimSpace(raw)
	if len(v) == 0 || v[0] == '{' || bytes.Equal(v, []byte("null")) {
		return 0, false
	}
	return topLevelKeyLines(content)[mcpconfig.ServersKey(path)], true
}

// topLevelKeyLines maps each top-level key of a JSON object to the line it is
// written on. The last occurrence wins, as it does when the object is decoded.
func topLevelKeyLines(content []byte) map[string]int {
	lines := map[string]int{}
	dec := json.NewDecoder(bytes.NewReader(content))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return lines
	}
	for dec.More() {
		start := dec.InputOffset()
		tok, err := dec.Token()
		if err != nil {
			return lines
		}
		key, _ := tok.(string)
		lines[key] = lineAt(content, keyOffset(content, start))
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return lines
		}
	}
	return lines
}

// serverKeyLines maps each server name under the file's servers key to the line
// its key is written on.
func serverKeyLines(path string, content []byte) map[string]int {
	lines := map[string]int{}
	want := mcpconfig.ServersKey(path)
	dec := json.NewDecoder(bytes.NewReader(content))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return lines
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return lines
		}
		if key, _ := tok.(string); key != want {
			var skip json.RawMessage
			if dec.Decode(&skip) != nil {
				return lines
			}
			continue
		}
		if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
			return lines
		}
		// A repeated servers key replaces the earlier table when decoded.
		lines = map[string]int{}
		for dec.More() {
			start := dec.InputOffset()
			tok, err := dec.Token()
			if err != nil {
				return lines
			}
			name, _ := tok.(string)
			lines[name] = lineAt(content, keyOffset(content, start))
			var skip json.RawMessage
			if dec.Decode(&skip) != nil {
				return lines
			}
		}
		if _, err := dec.Token(); err != nil { // closing '}'
			return lines
		}
	}
	return lines
}

// keyOffset skips the separator and whitespace the decoder has not consumed
// before a key, so the offset lands on the key's opening quote.
func keyOffset(content []byte, start int64) int64 {
	for start < int64(len(content)) {
		switch content[start] {
		case ' ', '\t', '\r', '\n', ',':
			start++
		default:
			return start
		}
	}
	return start
}
