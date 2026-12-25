package ai

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// grantServer is a .mcp.json with one server, "s", started with args.
func grantServer(t *testing.T, args ...string) []byte {
	t.Helper()
	return grantConfig(t, map[string]any{"s": map[string]any{"command": "mcp", "args": args}})
}

func grantConfig(t *testing.T, servers map[string]any) []byte {
	t.Helper()
	data, err := json.MarshalIndent(map[string]any{"mcpServers": servers}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// oneGrant reads the single entry content must give.
func oneGrant(t *testing.T, content []byte) ToolGrantEvidence {
	t.Helper()
	got := extractToolGrantEvidence(".mcp.json", content)
	if len(got) != 1 {
		t.Fatalf("want one entry, got %+v\n%s", got, content)
	}
	if got[0].RuntimeEnforcement != RuntimeNotVerified {
		t.Errorf("runtime_enforcement = %q", got[0].RuntimeEnforcement)
	}
	return got[0]
}

// The reason of a server follows from its arguments alone.
func TestToolGrant_Reasons(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		reason string
		detail string
		tools  []string
	}{
		{"named, separate value", []string{"--tools", "write_file,read_file"}, GrantExplicitNamed, grantDetailToolArgument, []string{"read_file", "write_file"}},
		{"named, joined value", []string{"--toolsets=repos,issues"}, GrantExplicitNamed, grantDetailToolArgument, []string{"issues", "repos"}},
		{"named twice", []string{"--tools", "b", "--allowed-tools", "a,b"}, GrantExplicitNamed, grantDetailToolArgument, []string{"a", "b"}},
		{"named, then a path", []string{"--tools", "read_file", "/srv/data"}, GrantExplicitNamed, grantDetailToolArgument, []string{"read_file"}},
		{"star", []string{"--tools", "*"}, GrantExplicitBroad, grantDetailToolArgument, nil},
		{"all", []string{"--toolsets=ALL"}, GrantExplicitBroad, grantDetailToolArgument, nil},
		{"star among names", []string{"--tools=a,*"}, GrantExplicitBroad, grantDetailToolArgument, nil},
		{"named, then star", []string{"--tools", "a", "--tools", "*"}, GrantExplicitBroad, grantDetailToolArgument, nil},
		{"star, then named", []string{"--tools", "*", "--tools", "a"}, GrantExplicitBroad, grantDetailToolArgument, nil},

		{"no arguments", nil, GrantUnresolved, grantDetailNoToolArgument, nil},
		{"unrelated arguments", []string{"--port", "80"}, GrantUnresolved, grantDetailNoToolArgument, nil},
		{"empty joined value", []string{"--tools="}, GrantUnresolved, grantDetailUnresolvableValue, nil},
		{"empty separate value", []string{"--tools", ""}, GrantUnresolved, grantDetailUnresolvableValue, nil},
		{"no value", []string{"--tools"}, GrantUnresolved, grantDetailUnresolvableValue, nil},
		{"an option instead of a value", []string{"--tools", "--verbose"}, GrantUnresolved, grantDetailUnresolvableValue, nil},
		{"environment reference", []string{"--tools", "${TOOLS}"}, GrantUnresolved, grantDetailUnresolvableValue, nil},
		{"named and an unreadable value", []string{"--tools", "a", "--tools", "${MORE}"}, GrantUnresolved, grantDetailUnresolvableValue, nil},
		// `--tools a b` may grant b as well; naming only a would claim too little.
		{"a second bare name", []string{"--tools", "a", "b"}, GrantUnresolved, grantDetailAmbiguousValue, nil},
		{"a star after the value", []string{"--tools", "a", "*"}, GrantUnresolved, grantDetailAmbiguousValue, nil},
		{"a list after the value", []string{"--tools", "a", "b,c"}, GrantUnresolved, grantDetailAmbiguousValue, nil},

		{"unknown tool option", []string{"--exclude-tools", "x"}, GrantUnresolved, grantDetailUnrecognized, nil},
		{"named and an unknown tool option", []string{"--tools", "a", "--exclude-tools=x"}, GrantUnresolved, grantDetailUnrecognized, nil},
		// Only the option's own name counts, not a package or a value.
		{"package called tool", []string{"-y", "my-tool-server"}, GrantUnresolved, grantDetailNoToolArgument, nil},
		{"tool in an option's value", []string{"--package=my-tool-server", "--from", "toolbox"}, GrantUnresolved, grantDetailNoToolArgument, nil},
		{"named beside such a package", []string{"-y", "my-tool-server", "--tools", "a"}, GrantExplicitNamed, grantDetailToolArgument, []string{"a"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev := oneGrant(t, grantServer(t, c.args...))
			if ev.Reason != c.reason || ev.Detail != c.detail || !reflect.DeepEqual(ev.Tools, c.tools) {
				t.Errorf("got %s/%s %v, want %s/%s %v", ev.Reason, ev.Detail, ev.Tools, c.reason, c.detail, c.tools)
			}
			if ev.Scope != grantScopeServer || ev.Server != "s" || ev.Line != 3 {
				t.Errorf("location = %s %q line %d", ev.Scope, ev.Server, ev.Line)
			}
			if wantInferred := len(ev.Flags) > 0; ev.Inferred != wantInferred {
				t.Errorf("inferred = %v with flags %v", ev.Inferred, ev.Flags)
			}
			if ev.Reason != GrantUnresolved && !ev.Inferred {
				t.Error("a grant read from an argument's name must be marked inferred")
			}
		})
	}
}

// A definition that cannot be read is neither a wildcard nor an absence.
func TestToolGrant_UnreadableDefinition(t *testing.T) {
	for _, def := range []string{`"text"`, `null`, `[]`, `7`, `{"command":"x","args":"--tools a"}`, `{"command":"x","args":["--tools",5]}`} {
		ev := oneGrant(t, []byte(`{"mcpServers":{"s":`+def+`}}`))
		if ev.Reason != GrantParseFailure || ev.Detail != grantDetailServerDefinition || ev.Server != "s" || ev.Tools != nil {
			t.Errorf("%s: %+v", def, ev)
		}
	}
}

// Claude Code reads `args`, not `Args`; Go's decoder would take either.
func TestToolGrant_KeysAreCaseSensitive(t *testing.T) {
	ev := oneGrant(t, []byte(`{"mcpServers":{"s":{"command":"x","args":["--tools","*"],"ARGS":["--tools","a"]}}}`))
	if ev.Reason != GrantExplicitBroad {
		t.Errorf("a misspelt key decided the grant: %+v", ev)
	}
}

func TestToolGrant_UnreadableFile(t *testing.T) {
	cases := []struct {
		name, content, detail string
		line                  int
	}{
		{"trailing comma", "{\n  \"mcpServers\": {\n    \"fs\": {},\n  }\n}\n", grantDetailFileInvalid, 4},
		{"empty", "", grantDetailFileInvalid, 1},
		{"cut off", "{\n\"mcpServers\": {", grantDetailFileInvalid, 2},
		{"a list", "[]", grantDetailFileNotObject, 1},
		{"servers is a list", "{\n  \"x\": 1,\n  \"mcpServers\": [\"fs\"]\n}", grantDetailServersNotObject, 3},
		{"servers is a text", "{\"mcpServers\": \"fs\"}", grantDetailServersNotObject, 1},
		{"too large", `{"mcpServers":{"s":{}},"pad":"` + strings.Repeat("x", maxGrantFileBytes) + `"}`, grantDetailFileTooLarge, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev := oneGrant(t, []byte(c.content))
			want := ToolGrantEvidence{
				Provider: grantProviderClaudeCodeProject, Path: ".mcp.json", Line: c.line, Scope: grantScopeFile,
				Reason: GrantParseFailure, Detail: c.detail, RuntimeEnforcement: RuntimeNotVerified,
			}
			if !reflect.DeepEqual(ev, want) {
				t.Errorf("got  %+v\nwant %+v", ev, want)
			}
		})
	}
}

// Nothing to say, and other providers' files: no evidence at all.
func TestToolGrant_NoEvidence(t *testing.T) {
	for _, content := range []string{`{}`, `{"other":1}`, `{"mcpServers":{}}`, `{"mcpServers":null}`} {
		if got := extractToolGrantEvidence(".mcp.json", []byte(content)); got != nil {
			t.Errorf("%s: %+v", content, got)
		}
	}
	for _, path := range []string{"mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", "team.mcp.json", ".mcp.json.bak", ".mcp.json/x.json"} {
		for _, content := range []string{string(grantServer(t, "--tools", "a")), "{"} {
			if got := extractToolGrantEvidence(path, []byte(content)); got != nil {
				t.Errorf("%s: %+v", path, got)
			}
		}
	}
	for _, path := range []string{".mcp.json", "services/api/.mcp.json", `services\api\.mcp.json`} {
		if got := extractToolGrantEvidence(path, grantServer(t)); len(got) != 1 || got[0].Path != path {
			t.Errorf("%s: %+v", path, got)
		}
	}
}

// A repeated key replaces the earlier one, as it does for the client; the line
// is that of the one that counts.
func TestToolGrant_RepeatedKeys(t *testing.T) {
	ev := oneGrant(t, []byte("{\"mcpServers\":{\n\"s\":{\"args\":[\"--tools\",\"a\"]},\n\"s\":{\"args\":[\"--tools\",\"*\"]}\n}}"))
	if ev.Reason != GrantExplicitBroad || ev.Line != 3 {
		t.Errorf("repeated server: %+v", ev)
	}
	ev = oneGrant(t, []byte("{\"mcpServers\":{\n\"old\":{}},\n\"mcpServers\":{\n\"new\":{}}}"))
	if ev.Server != "new" || ev.Line != 4 {
		t.Errorf("repeated table: %+v", ev)
	}
}

func TestToolGrant_SortedAndDeterministic(t *testing.T) {
	content := []byte("{\"mcpServers\":{\n\"zeta\":{},\n\"alpha\":{\"args\":[\"--tools\",\"c,a,b,a\"]},\n\"mid\":7}}")
	first := extractToolGrantEvidence(".mcp.json", content)
	var got []string
	for _, ev := range first {
		got = append(got, fmt.Sprintf("%s:%d", ev.Server, ev.Line))
	}
	if want := []string{"alpha:3", "mid:4", "zeta:2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
	for range 20 {
		if again := extractToolGrantEvidence(".mcp.json", content); !reflect.DeepEqual(first, again) {
			t.Fatalf("differs between runs:\n%+v\n%+v", first, again)
		}
	}
}

// Past the limit the file says so itself: servers left out must not look like
// servers that are not there.
func TestToolGrant_ManyServers(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"mcpServers":{`)
	n := 0
	for ; b.Len() < maxGrantFileBytes-100; n++ {
		if n > 0 {
			b.WriteString(",\n")
		}
		b.WriteString(`"s` + strconv.Itoa(n) + `":{}`)
	}
	b.WriteString(`}}`)
	got := extractToolGrantEvidence(".mcp.json", []byte(b.String()))
	if len(got) != maxGrantServers+1 {
		t.Fatalf("%d entries for %d servers", len(got), n)
	}
	last := got[len(got)-1]
	if last.Scope != grantScopeFile || last.Reason != GrantUnresolved || last.Detail != grantDetailServerLimit || last.OmittedServers != n-maxGrantServers {
		t.Errorf("limit entry = %+v", last)
	}
}

// secretSamples are made up at run time, so no credential-shaped text stands in
// this file.
func secretSamples() map[string]string {
	r := rand.New(rand.NewSource(1354))
	draw := func(alphabet string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[r.Intn(len(alphabet))]
		}
		return string(b)
	}
	const hex = "0123456789abcdef"
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	return map[string]string{
		"github":       "gh" + "p_" + draw(alnum, 36),
		"aws":          "AK" + "IA" + draw("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16),
		"gitlab":       "gl" + "pat-" + draw(alnum, 20),
		"hex 32":       draw(hex, 32),
		"hex 40":       draw(hex, 40),
		"hex 64":       draw(hex, 64),
		"random 24":    draw(alnum, 24),
		"random 40":    draw(alnum, 40),
		"random 64":    draw(alnum, 64),
		"inside words": "read_" + "gh" + "p_" + draw(alnum, 36),
	}
}

// A secret written where a tool or a server is named reaches no field of the
// evidence, and the entry says that something was left out.
func TestToolGrant_NoSecretValues(t *testing.T) {
	for kind, secret := range secretSamples() {
		for form, args := range map[string][]string{
			"separate":         {"--tools", secret},
			"joined":           {"--tools=" + secret},
			"in a list":        {"--tools", "read_file," + secret},
			"ambiguous":        {"--tools", "read_file", secret},
			"unknown option":   {"--tool-token=" + secret},
			"in the flag name": {"--tools" + secret},
			"broad":            {"--tools", secret + ",*"},
		} {
			t.Run(kind+"/"+form, func(t *testing.T) {
				ev := oneGrant(t, grantServer(t, args...))
				assertNoSecret(t, ev, secret)
				if ev.Reason == GrantExplicitNamed || ev.Tools != nil {
					t.Errorf("a grant that holds a secret was reported as named: %s %s", ev.Reason, ev.Detail)
				}
			})
		}
		t.Run(kind+"/server name", func(t *testing.T) {
			for _, name := range []string{secret, "prod " + secret, "https://x.example/" + secret, "a\n" + secret, `q"` + secret} {
				ev := oneGrant(t, grantConfig(t, map[string]any{name: map[string]any{"args": []string{"--tools", "a"}}}))
				assertNoSecret(t, ev, secret)
				if ev.Server != "" || ev.ServerOmitted != serverOmittedSecretLike || ev.Line != 3 || ev.Reason != GrantExplicitNamed {
					t.Errorf("server %q omitted %q line %d reason %s", ev.Server, ev.ServerOmitted, ev.Line, ev.Reason)
				}
			}
		})
	}
	ev := oneGrant(t, grantServer(t, "--tools", secretSamples()["github"]))
	if ev.Detail != grantDetailSecretLikeValue {
		t.Errorf("detail = %s", ev.Detail)
	}
}

func assertNoSecret(t *testing.T, ev ToolGrantEvidence, secret string) {
	t.Helper()
	data, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secret) {
		t.Error("the evidence holds the secret")
	}
}

// The counterpart: names servers and tools really have stay readable.
func TestToolGrant_OrdinaryNamesAreNotSecrets(t *testing.T) {
	tools := []string{
		"API-post-search", "browser_take_screenshot", "create_pull_request_review_comment", "get_secret_scanning_alert",
		"kubernetes/pods.list", "listAllOrganizationRepositories", "mcp__github__search_repositories",
		"oauth2_token_refresh", "s3_get_object_v2",
	}
	servers := map[string]any{}
	names := []string{
		"filesystem", "my-tool-server", "claude.ai Google Drive", "postgres-prod-eu-west-1", "@modelcontextprotocol/server-github",
		"token-service", "Büro", "https://mcp.example.com/v1",
	}
	for _, n := range names {
		servers[n] = map[string]any{"args": []string{"--tools", strings.Join(tools, ",")}}
	}
	got := extractToolGrantEvidence(".mcp.json", grantConfig(t, servers))
	if len(got) != len(names) {
		t.Fatalf("%d entries", len(got))
	}
	for _, ev := range got {
		if ev.Server == "" || ev.ServerOmitted != "" {
			t.Errorf("an ordinary server name was left out: %+v", ev)
		}
		if ev.Reason != GrantExplicitNamed || !reflect.DeepEqual(ev.Tools, tools) {
			t.Errorf("%s: %s/%s %v", ev.Server, ev.Reason, ev.Detail, ev.Tools)
		}
	}
}

// The analyzer puts the evidence into the inventory, also for a file the
// content rules skip as machine-written, and only when there is some.
func TestToolGrant_InInventory(t *testing.T) {
	long := `{"mcpServers":{"s":{"args":["--tools","a"],"env":{"PAD":"` + strings.Repeat("x ", 4000) + `"}}}}`
	for name, c := range map[string]struct {
		path, content string
		reasons       []string
	}{
		"four servers":  {".mcp.json", legacyGrantConfigs["mixed"], []string{GrantExplicitBroad, GrantParseFailure, GrantExplicitNamed, GrantUnresolved, GrantUnresolved}},
		"unreadable":    {".mcp.json", legacyGrantConfigs["unreadable"], []string{GrantParseFailure}},
		"not a table":   {".mcp.json", legacyGrantConfigs["not_a_table"], []string{GrantParseFailure}},
		"one long line": {".mcp.json", long, []string{GrantExplicitNamed}},
		"no servers":    {".mcp.json", legacyGrantConfigs["no_servers"], nil},
		"other client":  {".cursor/mcp.json", legacyGrantConfigs["mixed"], nil},
	} {
		t.Run(name, func(t *testing.T) {
			inv := scanGrantFile(t, c.path, c.content)
			var reasons []string
			for _, ev := range inv.ToolGrants {
				reasons = append(reasons, ev.Reason)
			}
			if !reflect.DeepEqual(reasons, c.reasons) {
				t.Errorf("reasons = %v, want %v", reasons, c.reasons)
			}
			data, err := inv.JSON()
			if err != nil {
				t.Fatal(err)
			}
			if has := strings.Contains(string(data), `"tool_grant_evidence"`); has != (c.reasons != nil) {
				t.Errorf("field present = %v:\n%s", has, data)
			}
		})
	}
}
