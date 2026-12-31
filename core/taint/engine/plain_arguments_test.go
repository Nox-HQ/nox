package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// A program the code names, started without a shell, gets each argument as plain
// text (#1653).
func TestArgumentListNoShellReads(t *testing.T) {
	const tool = "const bin = require.resolve(\"some-package/bin/tool\");\n"
	const argv = "process.argv.slice(2)"
	for name, c := range map[string]struct {
		code string
		want bool
	}{
		"resolved program":        {tool + "spawnSync(bin, " + argv + ", { stdio: \"inherit\" });", false},
		"named program":           {"spawnSync(\"tool\", " + argv + ");", false},
		"name of a text":          {"const bin = '/usr/bin/tool';\nexecFileSync(bin, " + argv + ");", false},
		"list in the call":        {"execFileSync(\"tool\", [\"--id\", process.argv[2]]);", false},
		"with a callback":         {"execFile(\"tool\", [process.argv[2]], (err) => {});", false},
		"shell off":               {"spawnSync(\"tool\", " + argv + ", { shell: false });", false},
		"a folder of the code":    {"const dir = '/srv';\nspawnSync(\"tool\", " + argv + ", { cwd: dir });", false},
		"its own environment":     {"spawnSync(\"tool\", " + argv + ", { env: process.env, stdio: [\"ignore\", \"pipe\"] });", false},
		"gh, a fixed command":     {"spawnSync(\"gh\", [\"pr\", \"list\", \"--head\", process.argv[2]]);", false},
		"gh, any command":         {"spawnSync(\"gh\", " + argv + ");", true},
		"gh, command from out":    {"spawnSync(\"gh\", [process.argv[2], \"list\"]);", true},
		"gh, command spread":      {"spawnSync(\"gh\", [...process.argv.slice(2)]);", true},
		"gh, behind an option":    {"spawnSync(\"gh\", [\"--debug\", process.argv[2]]);", true},
		"gh by a name":            {"const gh = \"/usr/bin/gh\";\nspawnSync(gh, " + argv + ");", true},
		"helm, resolved":          {"const h = require.resolve(\"pkg/bin/helm\");\nspawnSync(h, " + argv + ");", true},
		"terraform, any command":  {"execFileSync(\"terraform\", " + argv + ");", true},
		"aws, any command":        {"execFile(\"aws.exe\", " + argv + ");", true},
		"with a shell":            {"spawnSync(\"tool\", " + argv + ", { shell: true });", true},
		"shell by name":           {"spawnSync(\"tool\", " + argv + ", { shell: process.env.S });", true},
		"options by name":         {"spawnSync(\"tool\", " + argv + ", opts);", true},
		"options spread":          {"spawnSync(\"tool\", " + argv + ", { ...opts });", true},
		"a text for a shell":      {"spawnSync(\"tool \" + process.argv[2], { shell: true });", true},
		"program from outside":    {"spawnSync(process.argv[2], []);", true},
		"name from outside":       {"const bin = process.argv[2];\nspawnSync(bin, []);", true},
		"name set twice":          {"let bin = 'tool';\nbin = process.argv[2];\nspawnSync(bin, []);", true},
		"name of a parameter":     {"const bin = 'tool';\nfunction f(bin) {\n  spawnSync(bin, " + argv + ");\n}", true},
		"name of an arrow":        {"const bin = 'tool';\nconst f = bin => spawnSync(bin, " + argv + ");", true},
		"program built":           {"spawnSync(`/opt/${process.argv[2]}`, []);", true},
		"may be options":          {"spawnSync(\"tool\", JSON.parse(process.argv[2]));", true},
		"environment from out":    {"spawnSync(\"tool\", [], { env: { X: process.argv[2] } });", true},
		"folder from outside":     {"const d = process.argv[2];\nspawnSync(\"tool\", [], { cwd: d });", true},
		"shell as program":        {"spawnSync(\"sh\", [\"-c\", process.argv[2]]);", true},
		"shell by path":           {"spawnSync(\"/bin/bash\", " + argv + ");", true},
		"node runs code":          {"spawnSync(\"node\", [\"-e\", process.argv[2]]);", true},
		"python runs code":        {"execFileSync(\"python3\", [\"-c\", process.argv[2]]);", true},
		"osascript":               {"execFileSync(\"osascript\", [\"-e\", process.argv[2]]);", true},
		"ssh":                     {"spawnSync(\"ssh\", [\"host\", process.argv[2]]);", true},
		"find":                    {"spawnSync(\"find\", " + argv + ");", true},
		"env":                     {"spawnSync(\"env\", " + argv + ");", true},
		"a batch file":            {"spawnSync(\"build.cmd\", " + argv + ");", true},
		"resolved, runs commands": {"const bin = require.resolve(\"npm/bin/npx\");\nspawnSync(bin, " + argv + ");", true},
	} {
		src := "\"use strict\";\nconst { spawnSync, execFile, execFileSync } = require(\"node:child_process\");\n" + c.code + "\n"
		if got := slices.Contains(analyzeRuleIDs(t, "a.js", lexctx.LangJavaScript, src), "TAINT-002"); got != c.want {
			t.Errorf("%s: reported = %v, want %v", name, got, c.want)
		}
	}
}

func TestListBuiltInPlace(t *testing.T) {
	const start = "command = [\"tool\", \"exec\"]\n    "
	const run = "\n    subprocess.run(command, check=False)"
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"in a method":          {"class A:\n        def m(self):\n            command = [\"tool\"]\n            if v:\n                command.append(v)\n            subprocess.run(command)", false},
		"after a nested def":   {"command = \"x\" + v\n    def g():\n        command = [\"tool\"]\n    if v:\n        subprocess.run(command, shell=False)", true},
		"signature over lines": {"def g(\n        a,\n    ):\n        command = [\"tool\"]\n        command.append(a)\n        subprocess.run(command)\n    g(v)", false},
		"added to":             {start + "if v:\n        command += [\"--model\", v]" + run, false},
		"append and extend":    {start + "command.append(v)\n    command.extend([v])" + run, false},
		"written over lines":   {"command = [\n        \"tool\",\n        v,\n    ]" + run, false},
		"printed":              {start + "command.append(v)\n    print(\" \".join(command))" + run, false},
		"other options":        {start + "command.append(v)\n    subprocess.check_output(command, text=True, stderr=subprocess.PIPE, shell=False)", false},
		"gh, a fixed command":  {"command = [\"gh\", \"pr\", \"list\", \"--head\"]\n    command.append(v)" + run, false},
		"gh, any command":      {"command = [\"gh\"]\n    command += [v]" + run, true},
		"gh, command from out": {"command = [\"gh\", v]\n    command.append(\"list\")" + run, true},
		"glab, behind a flag":  {"command = [\"glab\", \"--debug\"]\n    command.append(v)" + run, true},
		"with a shell":         {start + "command.append(v)\n    subprocess.run(command, shell=True)", true},
		"maybe with a shell":   {start + "command.append(v)\n    subprocess.run(command, shell=w)", true},
		"options spread":       {start + "command.append(v)\n    subprocess.run(command, **w)", true},
		"another program":      {start + "command.append(v)\n    subprocess.run(command, executable=\"/bin/sh\")", true},
		"folder from outside":  {start + "command.append(v)\n    subprocess.run(command, cwd=v)", true},
		"input from outside":   {start + "command.append(v)\n    subprocess.run(command, input=request.args['i'])", true},
		"a text":               {"command = \"tool \" + v\n    subprocess.run(command, shell=True)", true},
		"text or list":         {start + "if v:\n        command = \"tool \" + v" + run, true},
		"first place set":      {start + "command[0] = v" + run, true},
		"put in front":         {start + "command.insert(0, v)" + run, true},
		"handed on":            {start + "command.append(v)\n    change(command)" + run, true},
		"under another name":   {start + "other = command\n    other.insert(0, v)\n    command.append(v)" + run, true},
		"empty at first":       {"command = []\n    command.append(v)" + run, true},
		"program from outside": {"command = [v, \"a\"]" + run, true},
		"program built":        {"command = [\"/opt/\" + v]" + run, true},
		"program in two parts": {"command = [\"to\" \"ol\", v]\n    command.append(v)" + run, true},
		"shell in the list":    {"command = [\"sh\", \"-c\"]\n    command.append(v)" + run, true},
		"python runs code":     {"command = [\"python\", \"-c\"]\n    command += [v]" + run, true},
		"node runs code":       {"command = [\"node\", \"-e\"]\n    command += [v]" + run, true},
		"ssh":                  {"command = [\"ssh\", \"host\"]\n    command += [v]" + run, true},
		"find":                 {"command = [\"find\", \".\"]\n    command += v.split()" + run, true},
		"made a text":          {start + "command.append(v)\n    subprocess.run(\" \".join(command), shell=True)", true},
		"one of two":           {"if v:\n        command = [\"sh\", \"-c\", v]\n    else:\n        command = [\"tool\"]" + run, true},
	} {
		src := "import subprocess\nfrom flask import request\n\ndef h(w):\n    v = request.args['v']\n    " + c.body + "\n"
		if got := slices.Contains(analyzeRuleIDs(t, "a.py", lexctx.LangPython, src), "TAINT-002"); got != c.want {
			t.Errorf("%s: reported = %v, want %v", name, got, c.want)
		}
	}
}

// Where the proof can't tell what a name holds, or what runs, the call stays
// reported.
func TestWhatTheProofCannotRead(t *testing.T) {
	const py = "import subprocess, sys\n"
	const js = "const { spawnSync } = require(\"node:child_process\");\n"
	const run = "command.append(sys.argv[1])\nsubprocess.run(command)\n"
	const argv = "process.argv.slice(2)"
	type source struct {
		code string
		want bool
	}
	cases := map[string]source{
		"py: set at the margin, call under if": {"command = sys.argv[1:]\nif w:\n    if x:\n        command = [\"tool\"]\n    subprocess.run(command)\n", true},
		"py: under with":                       {"command = sys.argv[1:]\nwith w:\n    if x:\n        command = [\"tool\"]\n    subprocess.run(command)\n", true},
		"py: parameters over the margin":       {"def h(command,\nw):\n    if w:\n        command = [\"tool\"]\n    command.append(sys.argv[1])\n    subprocess.run(command)\n", true},
		"py: a class attribute is no local":    {"command = sys.argv[1:]\nclass A:\n    command = [\"tool\"]\n    def m(self):\n        command.append(sys.argv[1])\n        subprocess.run(command)\n", true},
		"py: global":                           {"command = [\"tool\"]\ndef s():\n    global command\n    command = sys.argv[1:]\n" + run, true},
		"py: nonlocal":                         {"def h():\n    command = [\"tool\"]\n    def s():\n        nonlocal command\n        command = sys.argv[1:]\n    s()\n    command.append(sys.argv[1])\n    subprocess.run(command)\n", true},
		"py: tuple":                            {"command = [\"tool\"]\ncommand, x = sys.argv[1:], 1\n" + run, true},
		"py: walrus":                           {"command = [\"tool\"]\nif (command := sys.argv[1:]):\n    pass\n" + run, true},
		"py: loop variable":                    {"command = [\"tool\"]\nfor command in [sys.argv[1:]]:\n    pass\n" + run, true},
		"py: insert":                           {"command = [\"tool\"]\ncommand.insert(0, sys.argv[1])\n" + run, true},
		"py: index":                            {"command = [\"tool\"]\ncommand[0] = sys.argv[1]\n" + run, true},
		"py: del":                              {"command = [\"tool\", \"a\"]\ndel command[0]\n" + run, true},
		"py: cleared":                          {"command = [\"tool\"]\ncommand.clear()\n" + run, true},
		"py: in an f-string":                   {"command = [\"tool\"]\nx = f\"{command.insert(0, sys.argv[1])}\"\n" + run, true},
		"py: a method called print":            {"command = [\"tool\"]\nw.print(command)\n" + run, true},
		"py: a keyword on a line of its own":   {"def h():\n    show(\n        command=[\"tool\"]\n    )\n    command.append(sys.argv[1])\n    subprocess.run(command)\n", true},
		"py: through globals":                  {"command = [\"tool\"]\nglobals()[\"command\"] = sys.argv[1:]\n" + run, true},
		"py: through the module":               {"command = [\"tool\"]\nsys.modules[__name__].__dict__.update(w)\n" + run, true},
		"py: star import":                      {"from settings import *\ndef h():\n    command.append(sys.argv[1])\n    subprocess.run(command)\ndef g():\n    command = [\"tool\"]\n", true},
		"py: environment by name":              {"env = {}\nenv[\"PATH\"] = sys.argv[1]\ncommand = [\"tool\"]\ncommand.append(sys.argv[1])\nsubprocess.run(command, env=env)\n", true},
		"py: own environment":                  {"command = [\"tool\"]\ncommand.append(sys.argv[1])\nsubprocess.run(command, env=os.environ)\n", false},
		"js: environment by name":              {"const env = {};\nenv.PATH = process.argv[2];\nspawnSync(\"tool\", " + argv + ", { env });", true},
		"js: goes on with plus":                {"const bin = \"tool\"\n  + process.argv[2]\nspawnSync(bin, []);", true},
		"js: goes on with a method":            {"const bin = 'tool' // x\n  .concat(process.argv[2])\nspawnSync(bin, []);", true},
		"js: goes on with a choice":            {"const bin = 'tool'\n  && process.argv[2]\nspawnSync(bin, []);", true},
		"js: goes on behind resolve":           {"const bin = require.resolve('pkg/tool')\n  + process.argv[2]\nspawnSync(bin, []);", true},
		"js: ends at the line":                 {"const bin = 'tool' // the program\n\nspawnSync(bin, " + argv + ")", false},
		"js: a definition with a type":         {"const bin = 'tool';\nfunction spawn(bin): void {}\nspawnSync(bin, " + argv + ");", true},
		"js: gh, a harmless command":           {"spawnSync(\"gh\", [\"issue\", \"view\", process.argv[2]]);", false},
		"js: gh alias":                         {"spawnSync(\"gh\", [\"alias\", \"set\", \"x\", process.argv[2]]);", true},
		"js: gh extension":                     {"spawnSync(\"gh\", [\"extension\", \"install\", process.argv[2]]);", true},
		"js: gh repo":                          {"spawnSync(\"gh\", [\"repo\", \"clone\", ...process.argv.slice(2)]);", true},
		"js: gh codespace":                     {"spawnSync(\"gh\", [\"codespace\", \"ssh\", process.argv[2]]);", true},
		"js: glab alias":                       {"spawnSync(\"glab\", [\"alias\", \"set\", process.argv[2]]);", true},
	}
	for _, c := range []string{"rails runner", "heroku run", "vagrant ssh", "conda run", "mix eval", "consul exec",
		"minikube ssh", "rustup run", "helm list", "terraform plan", "aws s3"} {
		program, command, _ := strings.Cut(c, " ")
		cases["js: "+c] = source{"spawnSync(\"" + program + "\", [\"" + command + "\", process.argv[2]]);", true}
		cases["py: "+c] = source{"command = [\"" + program + "\", \"" + command + "\"]\n" + run, true}
	}
	for name, c := range cases {
		file, lang, head := "a.py", lexctx.LangPython, py
		if strings.HasPrefix(name, "js") {
			file, lang, head = "a.js", lexctx.LangJavaScript, js
		}
		if got := slices.Contains(analyzeRuleIDs(t, file, lang, head+c.code), "TAINT-002"); got != c.want {
			t.Errorf("%s: reported = %v, want %v", name, got, c.want)
		}
	}
}

// The file is read once for the names in it, however many calls there are.
func TestProofCostGrowsWithTheFile(t *testing.T) {
	for name, c := range map[string]struct {
		lang lexctx.Lang
		part string
	}{
		"python":     {lexctx.LangPython, "def f%[1]d():\n    c%[1]d = [\"tool\"]\n    subprocess.run(c%[1]d)\n"},
		"javascript": {lexctx.LangJavaScript, "const b%[1]d = \"tool\";\nspawnSync(b%[1]d, []);\n"},
	} {
		cost := func(n int) int64 {
			var src strings.Builder
			for i := range n {
				fmt.Fprintf(&src, c.part, i)
			}
			stop := workcount.Start()
			ExtractUnits("a", c.lang, []byte(src.String()))
			return stop()[workcount.Rescan]
		}
		small, large := cost(100), cost(400)
		if small == 0 || large > 6*small {
			t.Errorf("%s: %d bytes read for 100 calls, %d for 400", name, small, large)
		}
	}
}
