package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
	"github.com/nox-hq/nox/internal/testenv"
)

// What a program gets as its environment is no command (#1626), if it is the operator's own.
func TestTheEnvironmentOfAProgramInJavaScript(t *testing.T) {
	const head = "const { spawn, spawnSync, execFile, execFileSync, exec, execSync } = require('child_process')\nconst execa = require('execa')\n"
	route := func(body string) string {
		return "app.post('/x', (req) => {\n  " + body + "\n})\n"
	}
	for _, c := range []struct {
		name, src string
		reported  bool
	}{
		{"all of it", "spawnSync('git', ['status'], { env: process.env })\n", false},
		{"with more", "spawnSync('git', ['status'], { env: { ...process.env, A: '1' } })\n", false},
		{"over lines", "execFileSync('git', ['status'], {\n  cwd: root,\n  env: {\n    ...process.env,\n    A: '1',\n  },\n  stdio: 'inherit',\n})\n", false},
		{"without arguments", "spawnSync('git', { env: process.env })\n", false},
		{"with a callback", "execFile('git', ['status'], { env: process.env }, (err) => log(err))\n", false},
		{"of a shell command", "exec('git status', { env: process.env })\n", false},
		{"a part", "execSync('git status', { env: { HOME: process.env.HOME } })\n", false},
		{"by its name beside others", "exec('git status', { cwd: root, env: { ...base, A: process.env.A }, shell })\n", false},
		{"by a name", "const own = { ...process.env, A: '1' }\nspawnSync('git', ['status'], { env: own })\n", false},
		{"by its name", "const env = { ...process.env, A: '1' }\nspawnSync('git', ['status'], { env, cwd: root })\n", false},
		{"by a name with more", "const own = { ...process.env }\nspawnSync('git', ['status'], { env: { ...own, A: '1' } })\n", false},

		{"in two parts", "exec('git status', { env: pick(base) || process.env })\n", false},
		{"of another file of Node", "const { fork } = require('child_process')\nfork('a.js', { env: process.env })\n", false},

		{"where programs are, from the command line", "spawnSync('git', ['status'], { env: { PATH: process.argv[2] } })\n", true},
		{"with a value of the command line", "exec('git status', { env: { ...process.env, PATH: process.argv[2] } })\n", true},
		{"with one of the command line by a name", "const own = { ...process.env, PATH: process.argv[2] }\nexec('git status', { env: own })\n", true},
		{"read back as the command", "exec({ env: process.env.TOOL }.env)\n", true},
		{"read back as the arguments", "spawnSync('sh', { env: ['-c', process.env.TOOL] }.env)\n", true},
		{"in the place of the command", "exec({ env: process.env })\n", true},
		{"an argument called env", "const env = process.env.TOOL\nspawnSync('sh', ['-c', env])\n", true},
		{"with a value of a file", "const a = require('fs').readFileSync('a', 'utf8')\nexec('git status', { env: { A: a } })\n", true},
		{"of another call", "execa('git', { env: process.env })\n", true},
		{"the program", "spawnSync(process.env.TOOL, ['a'], { env: process.env })\n", true},
		{"the command", "exec('git show ' + process.argv[2], { env: process.env })\n", true},
		{"a command by the same name", "const tool = process.env.TOOL\nexecSync(tool, { env: { TOOL: tool } })\n", true},
		{"the arguments of a shell", "spawnSync('sh', ['-c', process.argv[2]], { env: process.env })\n", true},
		{"another option", "execSync('git status', { shell: process.env.SHELL, env: process.env })\n", true},
		{"another option by the same name", "const own = process.env.X\nexecSync('git status', { env: { A: own }, shell: own })\n", true},
		{"an option in another", "execSync('git status', { more: { env: process.env } })\n", true},
		{"the options as a whole", "const opts = { env: process.env }\nspawnSync('git', ['status'], opts)\n", true},
		{"of a request", route("exec('git status', { env: req.body.env })"), true},
		{"with a value of a request", route("exec('git status', { env: { ...process.env, A: req.body.a } })"), true},
		{"with one of a request by a name", route("const own = { ...process.env, A: req.body.a }\n  exec('git status', { env: own })"), true},
		{"with one of a request in parts", route("const { a } = req.body\n  exec('git status', { env: { ...process.env, a } })"), true},
		{"with one of an import by another name", "import { get as load } from 'node:https'\nload(address, (r) => r.on('data', (a) => exec('git status', { env: { ...process.env, A: a } })))\n", true},
		{"with one of a package for it", "const load = require(\"node-fetch\")\nload(address).then((a) => exec('git status', { env: { ...process.env, A: a } }))\n", true},
		{"beside an address in a text", "log('see https://a.example/net')\nexec('git status', { env: process.env })\n", false},
		{"with one of the command line by its key", "exec('git status', { env: { ...process.env, A: process['argv'][2] } })\n", true},
		{"and in the other quotes", "const { [\"argv\"]: all } = process\nexec('git status', { env: { ...process.env, A: all[2] } })\n", true},
		{"with one of a file, a known limit", "const { readFileSync } = require('fs')\nexec('git status', { env: { ...process.env, A: readFileSync('a', 'utf8') } })\n", false},
		{"with one that Node reads from the command line", "const { values } = require('util').parseArgs({ strict: false })\nexec('git status', { env: { ...process.env, A: values.a } })\n", true},
		{"with one that a package reads from there", "const { program } = require('commander')\nprogram.parse()\nexec('git status', { env: { ...process.env, A: program.opts().a } })\n", true},
		{"and one by another name", "import cli from 'yargs-parser'\nconst a = cli(process.title).a\nexec('git status', { env: { ...process.env, A: a } })\n", true},
		{"with one that is asked for", "const ask = require('@inquirer/prompts')\nask.input({ message: 'a' }).then((a) => exec('git status', { env: { ...process.env, A: a } }))\n", true},
		{"with one that a browser asks for", "const a = prompt('a')\nexec('git status', { env: { ...process.env, A: a } })\n", true},
		{"with one of a server", "require('net').createServer((c) => c.on('data', (a) => exec('git status', { env: { ...process.env, A: a } })))\n", true},
		{"with one of a connection", "const c = net.connect(1)\nc.on('data', (a) => exec('git status', { env: { ...process.env, A: a } }))\n", true},
		{"with one of a pipe", "process.stdin.on('data', (a) => exec('git status', { env: { ...process.env, A: a } }))\n", true},
		{"with one of the network", "const a = await fetch(address)\nexec('git status', { env: { ...process.env, a } })\n", true},
	} {
		src := head + c.src
		got := slices.ContainsFunc(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.js", lexctx.LangJavaScript, []byte(src))), func(f taint.Flow) bool {
			return f.Sink.RuleID == "TAINT-002"
		})
		if got != c.reported {
			t.Errorf("%s: reported %v, want %v\n%s", c.name, got, c.reported, c.src)
		}
	}
}

// Many values in one call cost no more than each by itself.
func TestTheEnvironmentOfAProgramIsLinear(t *testing.T) {
	testenv.Linear(t, 100, func(n int) func() {
		names := strings.Repeat("a, ", 20*n)
		info := taint.SinkArgInfo{PositionalArgs: []string{"", "{ env: { " + names + "} }"}, PositionalVars: [][]string{nil, {"a"}}}
		e, unit := NewStructuralEngine(nil), &taint.Unit{Language: "javascript"}
		return func() {
			for range n {
				e.ownEnvironment(unit, &taint.Sink{Call: "child_process.exec"}, info, "a", taint.Source{Kind: taint.SourceEnv})
			}
		}
	})
}
