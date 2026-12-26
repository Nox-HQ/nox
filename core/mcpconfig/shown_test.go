package mcpconfig

import (
	"strings"
	"testing"
)

// What a launch shows in a report. "S3CR" marks what may never be shown.
func TestShownLaunch(t *testing.T) {
	const H = Hidden
	for _, tc := range []struct{ command, args, want string }{
		// What launches, and what the reports read from it.
		{"npx", "-y|@modelcontextprotocol/server-filesystem@1.2.3|/", "npx -y @modelcontextprotocol/server-filesystem@1.2.3 /"},
		{"npx", "-y|mcp-server-shell", "npx -y mcp-server-shell"},
		{"npx", "-y|@modelcontextprotocol/server-filesystem|/Users/alice", "npx -y @modelcontextprotocol/server-filesystem /Users/alice"},
		{"uvx", "--from|git-server==2025.1.14|git-server|~/code", "uvx --from git-server==2025.1.14 " + H + " ~/code"},
		{"uvx", "--from=pkg@1.2.3|x|sse", "uvx --from=pkg@1.2.3 x sse"},
		{"docker", "run|-i|--rm|-e|GITHUB_TOKEN|ghcr.io/github/server:1.2", "docker run -i --rm -e " + H + " ghcr.io/github/server:1.2"},
		{"docker", "run|--rm|-e|KEY=S3CR|-v|/a:/b|img@sha256:" + strings.Repeat("ab", 32), "docker run --rm -e KEY=" + H + " -v " + H + " img@sha256:" + strings.Repeat("ab", 32)},
		{"python", "-m|my_server|--port|8080", "python -m my_server --port " + H},
		{"node", "./dist/index.js|--transport|stdio", "node ./dist/index.js --transport stdio"},
		{`C:\Program Files\nodejs\npx.cmd`, "-y|x-mcp", `C:\Program Files\nodejs\npx.cmd -y x-mcp`},
		{"mcp-fs", "--tools|read_file,list_dir", "mcp-fs --tools read_file,list_dir"},
		{"mcp-fs", "--tools=*", "mcp-fs --tools=*"},
		{"x", "--key|${API_KEY}|--other=$TOKEN|KEY=${input:key}|{{ key }}|%APPDATA%", "x --key ${API_KEY} --other=$TOKEN KEY=${input:key} {{ key }} %APPDATA%"},
		// Keys in every place a command line has for them.
		{"server", "--api-key|S3CR", "server --api-key " + H},
		{"server", "--token=S3CR", "server --token=" + H},
		{"server", "--password|server", "server --password " + H},
		{"server", "S3CR", "server " + H},
		{"server", "-pS3CR", "server -p" + H},
		{"server", "--S3CR/x", "server " + H},
		{"server", "--key|/S3CR/abc", "server --key " + H},
		{"server", "$s3CR", "server " + H},
		{"server", "UzNDUg==", "server " + H},
		{"server", "S3CRGGZDF====", "server " + H},
		{"server", "/data -k/S3CR", "server " + H},
		{"npx", "-y|srv|S3CR", "npx -y srv " + H},
		{"npx", "-y|srv|postgres://app:S3CR@db.example.test:5432/app?x=S3CR#S3CR", "npx -y srv postgres://db.example.test:5432/app"},
		{"npx", "mcp-remote|https://mcp.example.test/api/s/S3CR/mcp", "npx mcp-remote https://mcp.example.test/api/s/" + H + "/mcp"},
		{"npx", "mcp-remote|--header|Authorization: Bearer S3CR", "npx mcp-remote --header " + H},
		{"npx", "mcp-remote|--header|Authorization: Bearer ${S3CR}", "npx mcp-remote --header " + H},
		{"docker", "run|--new-option|postgres|admin:S3CR", "docker run --new-option " + H + " " + H},
		{"npx", "--token|S3CR|srv", "npx --token " + H + " " + H},
		{"sh", "-c|KEY=S3CR exec server", "sh -c KEY=" + H},
		{"server", `{"key":"S3CR"}`, "server " + H},
		{"server", "app:S3CR@db.example.test/x", "server " + H},
		{"server", "/data/a1b2c3d4e5f6S3CR", "server " + H},
		{"server", "/data S3CR", "server " + H},
		{"mcp", "--tools|ab12cd34ef56S3CR", "mcp --tools " + H},
		// A command line as command.
		{"npx -y srv@1.0.0 --key S3CR", "", "npx -y srv@1.0.0 --key " + H},
		{"KEY=S3CR npx srv", "", H + " " + H + " " + H},
		{"/bin/server S3CR", "", "/bin/server " + H},
		{"KEY=S3CR", "", H},
	} {
		l := Launch{Command: tc.command}
		if tc.args != "" {
			l.Args = strings.Split(tc.args, "|")
		}
		shown := l.Shown()
		if len(shown.Args) != len(l.Args) {
			t.Fatalf("%s %s: %d arguments, want %d", tc.command, tc.args, len(shown.Args), len(l.Args))
		}
		if got := strings.TrimSpace(shown.Command + " " + strings.Join(shown.Args, " ")); got != tc.want {
			t.Errorf("%s %s\n got %s\nwant %s", tc.command, tc.args, got, tc.want)
		}
	}
}

func TestShownURL(t *testing.T) {
	for raw, want := range map[string]string{
		"": "", "https://u:S3CR@x.example.test/sse?k=S3CR#S3CR": "https://x.example.test/sse", "http://localhost:3000/mcp/": "http://localhost:3000/mcp/",
		"https://api.example.test/v1beta/openai": "https://api.example.test/v1beta/openai", "https://x.example.test/s/Ab12-S3CR": "https://x.example.test/s/" + Hidden,
		"https://a1b2c3d4e5f6g7.example.test/mcp": "https://" + Hidden + "/mcp", "${URL}": Hidden, "https://${S3CR}/x": Hidden, "::S3CR": Hidden, "S3CR": Hidden,
	} {
		if got := ShownURL(raw); got != want {
			t.Errorf("%q = %q, want %q", raw, got, want)
		}
	}
}
