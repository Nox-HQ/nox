package ai

import (
	"strings"
	"testing"
)

// #1530: a word at the end of another one runs nothing, and a list of strings
// is a tool list where something in the file uses tools.
func TestShellToolList(t *testing.T) {
	for _, c := range []struct {
		name, file, src string
		want            bool
	}{
		{"names that only end in run", "mod_test.go", `var siblingTools = []string{"alpha", "beta", "netrun", "gamma"}`, false},
		{"that also beside an agent", "a.py", "from langchain import agents\ntools = [\"netrun\", \"prune\", \"trunk\"]\n", false},
		{"a list of commands without an agent", "build.py", "tools = [\"shell\", \"run_command\"]\nfor t in tools: check(t)\n", false},
		{"User-Agent is no agent", "a.py", "h = {'User-Agent': 'x'}\ntools = [\"shell\"]\n", false},

		{"handed to an agent", "a.py", "tools = [\"shell\", \"run_command\"]\nagent = Agent(tools=tools)\n", true},
		{"runShell", "a.ts", "import { Agent } from 'x'\nconst tools = ['read', 'runShell']\n", true},
		{"a model nox does not know by its maker", "a.py", "tools = [\"shell\"]\nclient.create(model=\"x-4o\", tools=tools)\n", true},
		{"a definition without a schema", "config.py", "tools = [{\"type\": \"bash_20250124\", \"name\": \"bash\"}]\n", true},
		{"a class that begins with an abbreviation", "a.py", "tools = [SSHShell()]\n", true},
		{"Go, a comment before the type", "a.go", "package a\n\nvar tools = [] /* handlers */ func(){run_shell}\n", true},
		{"FastMCP", "server.py", "from fastmcp import FastMCP\ntools = [\"shell\"]\n", true},
		{"an agent called UserAgent", "a.py", "tools = [\"shell\"]\nworker = UserAgent(tools=tools)\n", true},
		{"litellm", "a.py", "import litellm\ntools = [\"shell\"]\n", true},
		{"a schema in single quotes", "a.py", "tools = [{'type': 'function', 'function': {'name': 'run_command', 'parameters': {}}}]\n", true},
		{"run_command behind netrun", "a.py", "from crewai import Crew\ntools = [\"netrun\", \"run_command\"]\n", true},
		{"on a later line", "a.py", "from crewai import Crew\ntools = [\"netrun\",\n  \"run_command\"]\n", true},
		{"powershell", "a.py", "import openai\ntools = [\"powershell\"]\n", true},
		{"execute_code", "a.py", "import anthropic\ntools = [\"execute_code\"]\n", true},
		{"a tool's class", "a.py", "tools = [ShellTool()]\n", true},
		{"strings and a comment", "build.py", "tools = [\"shell\",  # required utility\n    \"make\"]\n", false},
		{"Go, a blank before the type", "a.go", "package a\n\nvar tools = [] func(){run_shell}\n", true},
		{"Go, functions", "a.go", "package a\n\nvar tools = []func(){run_shell}\n", true},
		{"Go, of a type with fields", "a.go", "package a\n\nvar tools = []struct{ n string }{{ShellTool}}\n", true},
		{"Go, of any type", "a.go", "package a\n\nvar tools = []interface{}{ShellTool{}}\n", true},
		{"a function", "a.py", "tools = [read_file, run_shell]\n", true},
		{"an agent by its path", ".claude/agents/fixer.yaml", "tools: [Read, \"Bash\"]\n", true},
		{"Go, handed to a model", "a.go", "package a\n\nimport \"example.test/openai\"\n\nvar tools = []string{\"shell\"}\n", true},
	} {
		if got := reports(t, "AI-031", c.file, c.src); got != c.want {
			t.Errorf("%s: AI-031 = %v, want %v", c.name, got, c.want)
		}
	}
}

// #1553: a variable in a document is no call to a model.
func TestTokenLimitInADocument(t *testing.T) {
	const fence = "```"
	for _, c := range []struct {
		name, file, src string
		want            bool
	}{
		{"export", "docs/setup.md", "# Setup\n\n" + fence + "bash\nexport TOOL_MAX_TOKENS=500000\n" + fence + "\n", false},
		{"in a sentence", "CHANGELOG.md", "- The budget is off with `TOOL_MAX_TOKENS=500000`.\n", false},
		{"in a bracket of a sentence", "CHANGELOG.md", "- The budget (`TOOL_MAX_TOKENS=500000`) is new.\n", false},
		{"after an example that calls something", "docs/setup.md", fence + "py\nrun(\n" + fence + "\n\n" + fence + "sh\nTOOL_MAX_TOKENS=500000\n" + fence + "\n", false},

		{"a call in a document", "docs/api.md", fence + "py\nclient.create(\n\n    max_tokens=1000000,\n)\n" + fence + "\n", true},
		{"a call with a blank before its bracket", "docs/api.md", fence + "py\nclient.create (max_tokens=1000000)\n" + fence + "\n", true},
		{"a call that began long before", "docs/api.md", fence + "py\nclient.create(prompt=\"\"\"" + strings.Repeat("some words\n", 500) + "\"\"\", max_tokens=1000000)\n" + fence + "\n", true},
		{"a bracket in a text over lines", "docs/api.md", fence + "py\nclient.create(prompt=\"\"\"Explain\n)\n\"\"\", max_tokens=1000000)\n" + fence + "\n", true},
		{"three quotes that are escaped", "docs/api.md", fence + "py\nclient.create(prompt=\"\"\"Show \\\"\"\" )\"\"\", max_tokens=1000000)\n" + fence + "\n", true},
		{"a bracket in a comment", "docs/api.md", fence + "py\nclient.create(  # see docs)\n    max_tokens=1000000,\n)\n" + fence + "\n", true},
		{"a bracket in a text", "docs/api.md", fence + "py\nclient.create(prompt=\"Explain )\", max_tokens=1000000)\n" + fence + "\n", true},
		{"a bracket in a text of a call in a sentence", "docs/api.md", "Use `client.create(prompt=\"Explain )\", max_tokens=1000000)` for that.\n", true},
		{"the same between two backquotes", "docs/api.md", "Use ``client.create(prompt=\"Explain )\", max_tokens=1000000)`` for that.\n", true},
		{"a call after a # between backquotes", "docs/api.md", "Not `a # b` but client.create(max_tokens=1000000).\n", true},
		{"in an indented example", "docs/api.md", "Example:\n\n    client.create(prompt=\"Explain )\", max_tokens=1000000)\n", true},
		{"after a comment with a bracket", "docs/api.md", fence + "py\nclient.create(prompt=x, other=y#note)\n    , max_tokens=1000000)\n" + fence + "\n", true},
		{"after a call in the same example", "docs/setup.md", fence + "sh\nx=$(date)\nexport TOOL_MAX_TOKENS=500000\n" + fence + "\n", false},
		{"an object in a document", "docs/api.md", fence + "js\nconst body = {\n  max_tokens: 1000000,\n}\n" + fence + "\n", true},
		{"a call in code", "a.py", "client.create(max_tokens=1000000)\n", true},
		{"a variable in code", "a.py", "MAX_TOKENS = 1000000\n", true},
	} {
		if got := reports(t, "AI-017", c.file, c.src); got != c.want {
			t.Errorf("%s: AI-017 = %v, want %v", c.name, got, c.want)
		}
	}
}
