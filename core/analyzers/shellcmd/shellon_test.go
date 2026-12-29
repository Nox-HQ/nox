package shellcmd

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

func TestPythonInlineOptionSpreads(t *testing.T) {
	const call = "subprocess.run(cmd, **"
	for _, c := range []struct {
		expr, base string
		want       bool
	}{
		{"dict(base, **{'shell': False})", "True", false},
		{"dict(base, **{'shell': True})", "False", true},
		{"{**base, **{'shell': False}}", "True", false},
		{"{**base, **{'shell': True}}", "False", true},
		{"{**base, **({'cwd': workdir})}", "True", true},
		{"{**base, **{shell: False}}", "True", true},
		{"{**base, **({**{'shell': False}})}", "True", false},
		{"{**base, **{'shell': False}, 'shell': True}", "True", true},
		{"{**base, **{'shell': False}, **runtime_opts()}", "True", true},
		{"{**base, **{'shell': False, 'sh' + 'ell': True}}", "True", true},
		{"{**base, **{'shell': False, 'cwd': workdir}}", "True", false},
		{"{**{'shell': False}, **base}", "True", true},
		{"dict(base, **{'env': {'shell': False}})", "True", true},
		{"dict({'shell': True} | {'shell': False})", "True", false},
	} {
		for _, named := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/assigned=%t", c.expr, named), func(t *testing.T) {
				src := "base = {'shell': " + c.base + "}\n"
				expr := c.expr
				if named {
					src += "opts = " + expr + "\n"
					expr = "opts"
				}
				src += call + expr + ")\n"
				if got := len(ScanFile("a.py", lexctx.LangPython, []byte(src))) > 0; got != c.want {
					t.Errorf("CMDI-001 reported = %v, want %v", got, c.want)
				}
			})
		}
	}
}

func nestedDict(n int) string {
	return strings.Repeat("dict(", n) + "{'shell': True}" + strings.Repeat(")", n)
}

func TestNestedShellOptionsGrowth(t *testing.T) {
	t.Run("parentheses", func(t *testing.T) {
		testenv.Linear(t, 480, func(n int) func() {
			expr := strings.Repeat("(", n) + "opts" + strings.Repeat(")", n)
			return func() { unwrapOptionParens(lexctx.LangJavaScript, expr) }
		})
	})
	t.Run("dict copies", func(t *testing.T) {
		testenv.Linear(t, 155, func(n int) func() {
			expr := nestedDict(n)
			o := options{lexctx.LangPython, func(string) bool { return false }}
			return func() { o.pyDict(expr) }
		})
	})
}

// dict(...) may be a function of the file's own. It never switches a finding off that
// something in front of it holds.
func TestPythonDictCallKeepsFindings(t *testing.T) {
	for _, expr := range []string{"{**base, **dict(shell=False)}", "{**base, **dict({'shell': False}, cwd=d)}"} {
		for _, src := range []string{"opts = " + expr + "\nsubprocess.run(cmd, **opts)\n", "subprocess.run(cmd, **" + expr + ")\n"} {
			if got := len(ScanFile("a.py", lexctx.LangPython, []byte("base = {'shell': True}\n"+src))); got == 0 {
				t.Errorf("%s: CMDI-001 is not reported", src)
			}
		}
	}
}

func TestBrokenShellOptions(t *testing.T) {
	o := options{lang: lexctx.LangPython, held: func(string) bool { return false }}
	for _, expr := range []string{"{,,}", "dict(,,)", "{'a': 1,, **}", "{**,,}", "dict(dict(,", "**", "{", "dict(", ")(,", ""} {
		o.pyDict(expr) // does not panic
		o.pyArgs([]string{expr, "**" + expr})
	}
}

func TestDeepShellOptions(t *testing.T) {
	const depth = 20_000
	expr := strings.Repeat("(", depth) + "opts" + strings.Repeat(")", depth)
	if got := unwrapOptionParens(lexctx.LangJavaScript, expr); got != "opts" {
		t.Errorf("parentheses left %d bytes, want %q", len(got), "opts")
	}
	o := options{lexctx.LangPython, func(string) bool { return false }}
	if on, set := o.pyDict(nestedDict(depth)); !on || !set {
		t.Errorf("deep copy returned (%t, %t), want (true, true)", on, set)
	}
	spread := strings.Repeat("{**", depth) + "{'shell': True}" + strings.Repeat("}", depth)
	if on, set := o.pyDict(spread); !on || !set {
		t.Errorf("deep spread returned (%t, %t), want (true, true)", on, set)
	}
}

func TestWrappedShellOptions(t *testing.T) {
	const (
		jsCall = "spawn(cmd, [], "
		pyCall = "    subprocess.run(cmd, **"
		pyFunc = "import subprocess\n\ndef run(cmd, workdir, unknown):\n"
		pyBase = "    base = {'shell': True}\n"
	)
	for name, c := range map[string]struct {
		lang lexctx.Lang
		src  string
		want bool
	}{
		"JS name in parentheses":            {lexctx.LangJavaScript, "const opts = {shell: true};\nfunction run(cmd) {\n  " + jsCall + "(opts));\n}\n", true},
		"JS double quotes and comments":     {lexctx.LangJavaScript, "const opts = {\"shell\": true};\n" + jsCall + "((/* options */ opts)));", true},
		"JS spread in the call":             {lexctx.LangJavaScript, "const opts = {'shell': true};\n" + jsCall + "{ ...(opts) });", true},
		"JS spread in a variable":           {lexctx.LangJavaScript, "const base = {shell: true};\nconst opts = {...(base)};\n" + jsCall + "opts);", true},
		"JS wrapped object off":             {lexctx.LangJavaScript, jsCall + "({shell: false}));", false},
		"JS wrapped false value":            {lexctx.LangJavaScript, jsCall + "({shell: (false)}));", false},
		"JS wrapped computed override":      {lexctx.LangJavaScript, jsCall + `({shell: false, ["shell"]: true}));`, true},
		"JS wrapped literal spread":         {lexctx.LangJavaScript, jsCall + "({...{shell: true}}));", true},
		"JS wrapped name off":               {lexctx.LangJavaScript, "const opts = {shell: false};\n" + jsCall + "(opts));", false},
		"JS wrapped name unset":             {lexctx.LangJavaScript, "const opts = {cwd: dir};\n" + jsCall + "(opts));", false},
		"JS wrapped name unknown":           {lexctx.LangJavaScript, "function run(cmd, opts) { " + jsCall + "(opts)); }", false},
		"JS wrapped spread explicitly off":  {lexctx.LangJavaScript, "const opts = {shell: true};\n" + jsCall + "({...(opts), 'shell': false}));", false},
		"Python name in parentheses":        {lexctx.LangPython, pyFunc + "    opts = {\"shell\": True}\n" + pyCall + "(opts))\n", true},
		"Python dict copy in a variable":    {lexctx.LangPython, pyFunc + pyBase + "    opts = dict(base, cwd=workdir)\n" + pyCall + "opts)\n", true},
		"Python dict copy in the call":      {lexctx.LangPython, pyFunc + pyBase + pyCall + "dict((base), cwd=workdir))\n", true},
		"Python wrapped dict spread":        {lexctx.LangPython, pyFunc + pyBase + pyCall + "({**((base)), 'cwd': workdir}))\n", true},
		"Python nested dict copy":           {lexctx.LangPython, pyFunc + "    opts = dict(dict({\"shell\": True}), cwd=workdir)\n" + pyCall + "opts)\n", true},
		"Python wrapped name off":           {lexctx.LangPython, pyFunc + "    opts = {'shell': False}\n" + pyCall + "(opts))\n", false},
		"Python copied name off":            {lexctx.LangPython, pyFunc + "    base = {'shell': False}\n    opts = dict(base, cwd=workdir)\n" + pyCall + "opts)\n", false},
		"Python copied name unset":          {lexctx.LangPython, pyFunc + "    base = {'cwd': workdir}\n" + pyCall + "dict(base))\n", false},
		"Python copied name unknown":        {lexctx.LangPython, pyFunc + "    opts = dict(unknown, cwd=workdir)\n" + pyCall + "(opts))\n", false},
		"Python wrapped factory unknown":    {lexctx.LangPython, pyFunc + pyCall + "(make_options(shell=True)))\n", false},
		"Python copy explicitly off":        {lexctx.LangPython, pyFunc + pyBase + "    opts = dict(base, shell=False)\n" + pyCall + "opts)\n", false},
		"Python inline copy explicitly off": {lexctx.LangPython, pyFunc + pyBase + pyCall + "dict(base, shell=False))\n", false},
		"Python nested unrelated dict":      {lexctx.LangPython, pyFunc + pyCall + "dict(env={'shell': True}))\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			file := "a.js"
			if c.lang == lexctx.LangPython {
				file = "a.py"
			}
			if got := len(ScanFile(file, c.lang, []byte(c.src))) > 0; got != c.want {
				t.Errorf("CMDI-001 reported = %v, want %v", got, c.want)
			}
		})
	}
}

// The ways to switch the shell on (#1423).
func TestShellSwitchedOn(t *testing.T) {
	for name, c := range map[string]struct {
		file, src string
		want      bool
	}{
		"py number":            {"a.py", "subprocess.run('ls ' + x, shell=1)", true},
		"py variable":          {"a.py", "subprocess.run('ls ' + x, shell=flag)", true},
		"py condition":         {"a.py", "subprocess.run('ls ' + x, shell=os.name == 'nt')", true},
		"py after a comment":   {"a.py", "subprocess.run(\n    'ls ' + x,\n    # by hand\n    shell=True,\n)", true},
		"py list":              {"a.py", "subprocess.run(['bash', '-c', 'ls ' + x])", true},
		"py list, path":        {"a.py", "subprocess.check_output([\"/bin/sh\", \"-c\", f\"ls {x}\"], text=True)", true},
		"py list, login":       {"a.py", "subprocess.Popen(['bash', '-lc', cmd])", true},
		"py list, lines":       {"a.py", "subprocess.run([\n    'sh',\n    '-c',\n    'ls ' + x,\n], check=True)", true},
		"py options, in place": {"a.py", "subprocess.run('ls ' + x, **{'shell': True})", true},
		"js execFile":          {"a.js", "execFile('ls ' + x, [], { shell: true })", true},
		"js execFileSync":      {"a.js", "child_process.execFileSync('ls ' + x, { shell: '/bin/bash' })", true},
		"js execFile sh":       {"a.js", "execFile('sh', ['-c', 'ls ' + x])", true},
		"js spawn login":       {"a.js", "spawn('bash', ['-lc', 'ls ' + x])", true},
		"go login":             {"a.go", "exec.Command(\"bash\", \"-lc\", \"ls \"+x)", true},

		"py off":                {"a.py", "subprocess.run('ls ' + x, shell=False)", false},
		"py zero":               {"a.py", "subprocess.run('ls ' + x, shell=0)", false},
		"py none":               {"a.py", "subprocess.run('ls ' + x, shell=None)", false},
		"py none given":         {"a.py", "subprocess.run('ls ' + x)", false},
		"py other option":       {"a.py", "subprocess.run('ls ' + x, use_shell=True)", false},
		"py named in a text":    {"a.py", "subprocess.run('ls ' + x, input='shell=True')", false},
		"py named in a comment": {"a.py", "subprocess.run('ls ' + x, # not shell=True\n    check=True)", false},
		"py list, fixed":        {"a.py", "subprocess.run(['bash', '-c', 'ls -l'])", false},
		"py list, as argument":  {"a.py", "subprocess.run(['sh', '-c', 'ls \"$1\"', '_', x])", false},
		"py list, script":       {"a.py", "subprocess.run(['bash', script, 'ls ' + x])", false},
		"py list, program":      {"a.py", "subprocess.run(['grep', '-c', 'ls ' + x])", false},
		"py list, quoted":       {"a.py", "subprocess.run(['sh', '-c', 'ls ' + shlex.quote(x)])", false},
		"py options unknown":    {"a.py", "def f(x, **opts):\n    subprocess.run('ls ' + x, **opts)", false},
		"js execFile, no shell": {"a.js", "execFile('ls ' + x, [])", false},
		"js execFile, off":      {"a.js", "execFile('ls ' + x, [], { shell: false })", false},
		"js options unknown":    {"a.js", "function f(x, options) { spawn('ls ' + x, [], options) }", false},
		"js options, off after": {"a.js", "const options = { shell: true };\nspawn('ls ' + x, [], { ...options, shell: false })", false},
	} {
		got := ScanFile(c.file, lexctx.LangFromPath(c.file), []byte(c.src+"\n"))
		if (len(got) > 0) != c.want || len(got) > 1 {
			t.Errorf("%s: %d findings, want %v", name, len(got), c.want)
		}
		if strings.HasPrefix(name, "py list") && len(got) == 1 && strings.Contains(got[0].Message, "-c") {
			t.Errorf("%s: the message names the list, not the command: %s", name, got[0].Message)
		}
	}
}

// The options are looked for only in a file that says "shell" somewhere.
func TestShellOptionsAreFoundInLinearTime(t *testing.T) {
	for name, c := range map[string]struct{ first, unit string }{
		"a.py": {"opts = {'shell': True}\n", "subprocess.run('ls ' + x, **opts)\n"},
		"a.js": {"const options = { shell: true };\n", "spawn('ls ' + x, [], options)\n"},
		"b.py": {"opts = {'shell': True}\n", "opts = {\nsubprocess.run('ls ' + x, **opts)\n"},
		"b.js": {"const options = { shell: true };\n", "const options = {\nspawn('ls ' + x, [], options)\n"},
	} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 100, func(n int) func() {
				content := []byte(c.first + strings.Repeat(c.unit, n))
				return func() { ScanFile(name, lexctx.LangFromPath(name), content) }
			})
		})
	}
}
