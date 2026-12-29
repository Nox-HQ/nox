package shellcmd

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// Options in a variable count if anything the variable is set to in its scope switches the
// shell on (#1554).
func TestOptionsInAVariable(t *testing.T) {
	const (
		on    = "const options = { shell: true };\n"
		call  = "spawn('ls ' + x, [], options);\n"
		pyOn  = "opts = {'shell': True}\n"
		pyRun = "subprocess.run('ls ' + x, **opts)\n"
	)
	for name, c := range map[string]struct {
		file, src string
		want      bool
	}{
		"on":                        {"a.js", on + call, true},
		"off":                       {"a.js", "const options = { shell: false };\n" + call, false},
		"without a word":            {"a.js", "const options = { cwd: d }; // shell\n" + call, false},
		"text":                      {"a.js", "const options = { a: 'shell: true' };\n" + call, false},
		"of an inner object":        {"a.js", "const options = { env: { shell: true } };\n" + call, false},
		"short form":                {"a.js", "const options = { shell };\n" + call, true},
		"typed":                     {"a.ts", "const options: SpawnOptions = { shell: true } as const;\n" + call, true},
		"exported":                  {"a.js", "export " + on + call, true},
		"with a comment":            {"a.js", on + "spawn('ls ' + x, [], /* how */ options);\n", true},
		"from outside a function":   {"a.js", on + "function f(x) {\n  " + call + "}\n", true},
		"set below":                 {"a.js", "function f(x) {\n  " + call + "}\n" + on, true},
		"set later":                 {"a.js", "let options = {};\nif (w) options = { shell: true };\n" + call, true},
		"off again":                 {"a.js", on + "options.shell = false;\n" + call, true}, // may be another branch
		"entry":                     {"a.js", "const options = {};\noptions.shell = true;\n" + call, true},
		"entry by text":             {"a.js", "const options = {};\noptions['shell'] = w;\n" + call, true},
		"entry off":                 {"a.js", "const options = {};\noptions.shell = false;\n" + call, false},
		"another entry":             {"a.js", on + "options.env.PATH = p;\ndelete options.env;\n" + call, true},
		"in a callback":             {"a.js", "let options = {};\nf(() => options.shell = true);\n" + call, true},
		"parameter":                 {"a.js", on + "function f(x, options) {\n  " + call + "}\n", false},
		"parameter of an arrow":     {"a.js", on + "const f = options => " + call, false},
		"parameter taken apart":     {"a.js", on + "function f(x, { a: options }) {\n  " + call + "}\n", false},
		"parameter with a default":  {"a.js", "function f(x, options = { shell: true }) {\n  " + call + "}\n", true},
		"read in a default":         {"a.js", on + "function f(x, y = g(options)) {\n  " + call + "}\n", true},
		"own of a function":         {"a.js", on + "function f(x) {\n  var options = {};\n  " + call + "}\n", false},
		"own of another function":   {"a.js", "function g() {\n  " + on + "}\nfunction f(x, options) {\n  " + call + "}\n", false},
		"own of a block":            {"a.js", on + "if (y) { const { options } = z; }\n" + call, true},
		"right behind a block":      {"a.js", "const o={shell:true};if(y){const o={}}spawn('ls '+x,[],o)\n", true},
		"own of a loop":             {"a.js", on + "for (const options of runs) " + call, false},
		"own of a loop, in parts":   {"a.js", on + "for (const { a: options } of runs) " + call, false},
		"behind a loop":             {"a.js", on + "for (const options in runs) f(options);\n" + call, true},
		"set in a loop":             {"a.js", "for (let options of runs) { options = { shell: true }; " + call + "}\n", true},
		"set by a loop":             {"a.js", on + "for (options of runs) " + call, true},
		"var of a loop":             {"a.js", "for (var options of runs) f(options);\noptions.shell = true;\n" + call, true},
		"own of a catch":            {"a.js", on + "try { f(); } catch (options) { " + call + "}\n", false},
		"spread":                    {"a.js", on + "spawn('ls ' + x, [], { ...options, cwd: d });\n", true},
		"spread, then off":          {"a.js", on + "spawn('ls ' + x, [], { ...options, shell: false });\n", false},
		"spread into another":       {"a.js", "const all = { cwd: d, ...base };\nconst base = { shell: true };\nspawn('ls ' + x, [], all);\n", true},
		"spread, then off, another": {"a.js", "const base = { shell: true };\nconst all = { ...base, shell: false };\nspawn('ls ' + x, [], all);\n", false},
		"spread in a circle":        {"a.js", "let a = { ...b }; let b = { ...a }; // shell\nspawn('ls ' + x, [], a);\n", false},
		"not known":                 {"a.js", "const options = make({ shell: true });\n" + call, false},

		"python, on":               {"a.py", pyOn + pyRun, true},
		"python, off":              {"a.py", "opts = {'shell': False}\n" + pyRun, false},
		"python, dict()":           {"a.py", "opts = dict(shell=True)\n" + pyRun, true},
		"python, with a type":      {"a.py", "opts: dict = {'shell': True}\n" + pyRun, true},
		"python, entry":            {"a.py", "opts = {}\nopts['shell'] = True\n" + pyRun, true},
		"python, spread":           {"a.py", pyOn + "both = {**opts, 'cwd': d}\nsubprocess.run('ls ' + x, **{**both})\n", true},
		"python, parameter":        {"a.py", pyOn + "def f(x, **opts):\n    " + pyRun, false},
		"python, own":              {"a.py", pyOn + "def f(x):\n    opts = {}\n    " + pyRun, false},
		"python, outer":            {"a.py", pyOn + "def f(x, n=len(opts)):\n    " + pyRun, true},
		"python, no global":        {"a.py", "opts = {}\ndef f():\n    opts = {'shell': True}\n" + pyRun, false},
		"python, named argument":   {"a.py", "f(opts={'shell': True})\n" + pyRun, false},
		"python, comment (#1581)":  {"a.py", "subprocess.run('ls ' + x, **{'cwd': d,  # dir\n    'shell': True})\n", true},
		"python, off with comment": {"a.py", "subprocess.run('ls ' + x, **{'shell': False  # off\n    })\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			lang := lexctx.LangJavaScript
			if strings.HasSuffix(c.file, ".py") {
				lang = lexctx.LangPython
			}
			if got := len(ScanFile(c.file, lang, []byte(c.src))) > 0; got != c.want {
				t.Errorf("reported = %v, want %v\n%s", got, c.want, c.src)
			}
		})
	}
}

func TestComputedShellKey(t *testing.T) {
	const (
		call = "const opts = {}; opts[shell] = true; spawn(cmd, [], opts);"
		key  = `const shell = "windowsHide"; `
	)
	for name, c := range map[string]struct {
		src  string
		want bool
	}{
		"outer constant":        {key + "function run(cmd) { " + call + " }", false},
		"spaced index":          {key + strings.Replace(call, "[shell]", "[ shell ]", 1), false},
		"local constant":        {"function run(cmd) { const shell = 'windowsHide'; " + call + " }", false},
		"literal non-shell":     {`const opts = {}; opts["windowsHide"] = true; spawn(cmd, [], opts);`, false},
		"constant shell":        {`const shell = "shell"; ` + call, true},
		"literal shell":         {`const opts = {}; opts['shell'] = true; spawn(cmd, [], opts);`, true},
		"literal with constant": {key + `const opts = {}; opts["shell"] = true; spawn(cmd, [], opts);`, true},
		"dot shell":             {`const opts = {}; opts.shell = true; spawn(cmd, [], opts);`, true},
		"reassigned":            {`let shell = "windowsHide"; if (flag) shell = "shell"; ` + call, true},
		"parameter":             {key + "function run(cmd, shell) { " + call + " }", true},
		"unknown":               {`const shell = getOption(); ` + call, true},
		"outside block":         {"{ " + key + " } " + call, true},
		"shadowed in block":     {key + `{ const {shell} = config; ` + call + " }", true},
		"escaped shell":         {`const shell = "sh\x65ll"; ` + call, true},
		"escaped parameter":     {key + `function run(cmd, sh\u0065ll) { ` + call + " }", true},
		"dynamic scope":         {key + "with (config) { " + call + " }", true},
		"dynamic declaration":   {key + `function run(cmd) { eval(code); ` + call + " }", true},
		"independent setting":   {key + "const opts = {shell: true}; opts[shell] = true; spawn(cmd, [], opts);", true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := len(ScanFile("a.js", lexctx.LangJavaScript, []byte(c.src))) > 0; got != c.want {
				t.Errorf("CMDI-001 reported = %v, want %v", got, c.want)
			}
		})
	}
}

// Neither many settings, nor objects that spread one another, nor nesting take longer than
// the length of the file.
func TestOptionsInAVariableGrowth(t *testing.T) {
	for name, src := range map[string]func(n int) string{
		"settings": func(n int) string { return "let o = {};\n" + strings.Repeat("o.shell = true; f(c, o);\n", n) },
		"spreads":  func(n int) string { return "let o = { shell: true };\n" + strings.Repeat("o = { ...o };\n", n) },
		"nested": func(n int) string {
			return strings.Repeat("function f(o) { o = { a: ", n/4) + "1" + strings.Repeat("}; }", n/4)
		},
		"calls": func(n int) string { return strings.Repeat("{ let o = { shell: true }; spawn(c, [], o); }\n", n) },
	} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 1000, func(n int) func() {
				text := []byte(src(n) + "\nspawn(c, [], o); // shell\n")
				return func() { ScanFile("a.js", lexctx.LangJavaScript, text) }
			})
		})
	}
}
