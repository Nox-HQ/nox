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
	grantDetailToolArgument      = "tool_argument"              // a recognised option with a readable value
	grantDetailNoToolArgument    = "no_tool_argument"           // no option in the launch selects tools
	grantDetailUnrecognized      = "unrecognized_tool_argument" // an option names tools in a way nox does not know
	grantDetailUnresolvableValue = "unresolvable_value"         // the value is missing, empty or not a list of names
	grantDetailAmbiguousValue    = "ambiguous_value"            // a name follows the value and may belong to it
	grantDetailSecretLikeValue   = "secret_like_value"          // a value looks like a credential, so none is repeated
	grantDetailServerDefinition  = "server_definition_invalid"  // one server entry did not decode
	grantDetailServerLimit       = "server_limit"               // more than maxGrantServers; the rest are only counted
	grantDetailFileInvalid       = "file_invalid_json"          // the file is not JSON
	grantDetailFileNotObject     = "file_not_object"            // valid JSON, but not an object
	grantDetailFileTooLarge      = "file_too_large"             // larger than maxGrantFileBytes, so not read
	grantDetailServersNotObject  = "servers_not_object"         // the servers key holds something other than a table
)

// serverOmittedSecretLike is why an entry has no server name.
const serverOmittedSecretLike = "secret_like_name"

// Bounds. A checked-in .mcp.json holds a handful of servers in a few KB; these
// keep a hostile one from deciding how long a scan takes or how much it writes.
const (
	maxGrantFileBytes = 256 << 10
	maxGrantServers   = 200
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
	// a file that does not parse. Omitted when there is no such line.
	Line int `json:"line,omitempty"`
	// Scope is "server" for one server entry, "file" for a statement about the
	// whole file: its servers could not be read, or not all are listed.
	Scope  string `json:"scope"`
	Server string `json:"server,omitempty"`
	// ServerOmitted says why Server is empty in a server entry.
	ServerOmitted string `json:"server_omitted,omitempty"`
	Reason        string `json:"reason"`
	Detail        string `json:"detail"`
	// Flags lists the recognised tool-selection arguments that were read. Only
	// names from a fixed list appear here, never a value from the file.
	Flags []string `json:"flags,omitempty"`
	// Tools are the named tools of an explicit_named_grant, sorted. A value
	// appears only when it has the shape of a tool name and not of a secret.
	Tools []string `json:"tools,omitempty"`
	// OmittedServers counts the servers a server_limit entry stands for.
	OmittedServers int `json:"omitted_servers,omitempty"`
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
	if len(content) > maxGrantFileBytes {
		return []ToolGrantEvidence{newFileEvidence(path, GrantParseFailure, grantDetailFileTooLarge, 0)}
	}
	servers, err := mcpconfig.ParseServersAt(path, content)
	if err != nil {
		detail, line := describeJSONError(content, err)
		return []ToolGrantEvidence{newFileEvidence(path, GrantParseFailure, detail, line)}
	}
	if servers == nil && serversNotObject(path, content) {
		// ParseServersAt answers nil both for a file with no servers key and for
		// a servers key that is not a table. Only the first is an absence.
		line, _ := grantKeyLines(path, content)
		return []ToolGrantEvidence{newFileEvidence(path, GrantParseFailure, grantDetailServersNotObject, line)}
	}
	if len(servers) == 0 {
		return nil
	}

	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)
	omitted := max(0, len(names)-maxGrantServers)
	names = names[:len(names)-omitted]

	_, lines := grantKeyLines(path, content)
	out := make([]ToolGrantEvidence, 0, len(names)+1)
	for _, name := range names {
		ev := ToolGrantEvidence{
			Provider:           grantProviderClaudeCodeProject,
			Path:               path,
			Line:               lines[name],
			Scope:              grantScopeServer,
			Server:             name,
			RuntimeEnforcement: RuntimeNotVerified,
		}
		if args, ok := launchArgs(servers[name]); ok {
			classifyLaunchGrant(&ev, args)
		} else {
			ev.Reason, ev.Detail = GrantParseFailure, grantDetailServerDefinition
		}
		out = append(out, ev)
	}
	withholdSecrets(out)
	if omitted > 0 {
		ev := newFileEvidence(path, GrantUnresolved, grantDetailServerLimit, 0)
		ev.OmittedServers = omitted
		out = append(out, ev)
	}
	return out
}

func newFileEvidence(path, reason, detail string, line int) ToolGrantEvidence {
	return ToolGrantEvidence{
		Provider:           grantProviderClaudeCodeProject,
		Path:               path,
		Line:               line,
		Scope:              grantScopeFile,
		Reason:             reason,
		Detail:             detail,
		RuntimeEnforcement: RuntimeNotVerified,
	}
}

// launchArgs reads the arguments of one server definition; ok is false when the
// definition does not decode. mcpconfig.ParseLaunch is not used because it takes
// what any client accepts: another client's `command` object, and `ARGS` for
// `args`, which Claude Code ignores and which could make a grant look narrower
// than it is.
func launchArgs(raw json.RawMessage) (args []string, ok bool) {
	var def map[string]json.RawMessage
	if json.Unmarshal(raw, &def) != nil || def == nil {
		return nil, false
	}
	for _, key := range []string{"command", "url"} {
		var text string
		if v, has := def[key]; has && json.Unmarshal(v, &text) != nil {
			return nil, false
		}
	}
	if v, has := def["args"]; has && json.Unmarshal(v, &args) != nil {
		return nil, false
	}
	return args, true
}

// classifyLaunchGrant sets the reason of a decoded server from its arguments.
// Where readings disagree the less resolved one wins: any broad grant makes the
// server broad, and anything unresolved keeps named tools from being claimed.
func classifyLaunchGrant(ev *ToolGrantEvidence, args []string) {
	var (
		flags, tools []string
		broad        bool
		unresolved   string // the detail of the first thing that could not be read
		unrecognized bool
	)
	for i := 0; i < len(args); i++ {
		flag, value, hasValue := strings.Cut(args[i], "=")
		if !toolGrantFlags[flag] {
			// Only an option's own name says that it selects tools. A package
			// called my-tool-server, or an option's value, does not.
			if strings.HasPrefix(flag, "-") && strings.Contains(strings.ToLower(flag), "tool") {
				unrecognized = true
			}
			continue
		}
		flags = append(flags, flag)
		ambiguous := false
		if !hasValue && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			i++
			value = args[i]
			// `--tools a b` may grant b as well, or b may be an operand.
			if i+1 < len(args) {
				more, all, _ := parseToolList(args[i+1])
				ambiguous = all || len(more) > 0
			}
		}
		named, isBroad, ok := parseToolList(value)
		tools = append(tools, named...)
		broad = broad || isBroad
		if unresolved == "" {
			switch {
			case !ok:
				unresolved = grantDetailUnresolvableValue
			case ambiguous:
				unresolved = grantDetailAmbiguousValue
			}
		}
	}

	ev.Inferred = len(flags) > 0
	ev.Flags = uniqueSorted(flags)
	switch {
	case broad:
		ev.Reason, ev.Detail = GrantExplicitBroad, grantDetailToolArgument
	case unresolved != "":
		ev.Reason, ev.Detail = GrantUnresolved, unresolved
	case unrecognized:
		ev.Reason, ev.Detail = GrantUnresolved, grantDetailUnrecognized
	case len(flags) > 0:
		ev.Reason, ev.Detail = GrantExplicitNamed, grantDetailToolArgument
		ev.Tools = uniqueSorted(tools)
	default:
		ev.Reason, ev.Detail = GrantUnresolved, grantDetailNoToolArgument
	}
}

// parseToolList reads a comma-separated tool selection. ok is false when any
// element, an empty one included, is not shaped like a tool name; broad is true
// when an element is `*` or `all`, whatever the others are.
func parseToolList(value string) (named []string, broad, ok bool) {
	ok = true
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		switch {
		case part == "*" || strings.EqualFold(part, "all"):
			broad = true
		case toolNameRe.MatchString(part):
			named = append(named, part)
		default:
			ok = false
		}
	}
	return named, broad, ok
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

// describeJSONError names what is wrong with a file that is not a JSON object,
// and the 1-based line, or 0 when the error carries no offset.
func describeJSONError(content []byte, err error) (detail string, line int) {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return grantDetailFileInvalid, (&lineCounter{content: content}).at(syn.Offset)
	case errors.As(err, &typ):
		return grantDetailFileNotObject, (&lineCounter{content: content}).at(typ.Offset)
	}
	return grantDetailFileInvalid, 0
}

// serversNotObject reports whether the file's servers key is present and holds
// something other than an object or null.
func serversNotObject(path string, content []byte) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal(content, &top) != nil {
		return false
	}
	v := bytes.TrimSpace(top[mcpconfig.ServersKey(path)])
	return len(v) > 0 && v[0] != '{' && !bytes.Equal(v, []byte("null"))
}

// lineCounter turns growing offsets into 1-based lines, reading the content
// once however many it is asked for.
type lineCounter struct {
	content []byte
	offset  int64
	breaks  int
}

func (c *lineCounter) at(offset int64) int {
	offset = min(offset, int64(len(c.content)))
	if offset > c.offset {
		c.breaks += bytes.Count(c.content[c.offset:offset], []byte("\n"))
		c.offset = offset
	}
	return c.breaks + 1
}

// grantKeyLines returns the line of the file's servers key, and of each server's
// key below it. The last of repeated keys wins, as it does when the object is
// decoded. The content must be valid JSON; anything else ends the walk early.
func grantKeyLines(path string, content []byte) (table int, servers map[string]int) {
	servers = map[string]int{}
	dec := json.NewDecoder(bytes.NewReader(content))
	count := &lineCounter{content: content}
	eachKey(dec, content, func(key string, offset int64) bool {
		if key != mcpconfig.ServersKey(path) {
			return false
		}
		table = count.at(offset)
		eachKey(dec, content, func(name string, offset int64) bool {
			servers[name] = count.at(offset)
			return false
		})
		return true
	})
	return table, servers
}

// eachKey reads the next value of dec. If it is an object, visit gets every key
// with the offset of its opening quote, and returns true when it has read the
// key's value itself; otherwise the value is skipped.
func eachKey(dec *json.Decoder, content []byte, visit func(key string, offset int64) bool) {
	tok, err := dec.Token()
	if err != nil {
		return
	}
	if delim, nested := tok.(json.Delim); !nested {
		return
	} else if delim == '[' {
		for dec.More() {
			if !skipValue(dec) {
				return
			}
		}
	}
	for dec.More() {
		start := dec.InputOffset()
		tok, err := dec.Token()
		if err != nil {
			return
		}
		key, _ := tok.(string)
		if !visit(key, keyOffset(content, start)) && !skipValue(dec) {
			return
		}
	}
	_, _ = dec.Token() // the closing bracket
}

func skipValue(dec *json.Decoder) bool {
	var skip json.RawMessage
	return dec.Decode(&skip) == nil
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
