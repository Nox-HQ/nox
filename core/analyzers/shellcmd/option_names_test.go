package shellcmd

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// Options that switch the shell on count also when a variable holds them (#1554).
func TestOptionsInAVariable(t *testing.T) {
	const (
		on    = "const options = { shell: true };\n"
		call  = "spawn('ls ' + x, [], options);\n"
		pyOn  = "opts = {'shell': True}\n"
		pyRun = "subprocess.run('ls ' + x, **opts)\n"
	)
	for name, c := range map[string]struct {
		path, src string
		want      bool
	}{
		"js":                          {"a.js", on + call, true},
		"spread":                      {"a.js", on + "spawn('ls ' + x, [], { ...options });\n", true},
		"behind a comment":            {"a.js", on + "spawn('ls ' + x, [], /* config */ options);\n", true},
		"spread, with a comment":      {"a.js", on + "spawn('ls ' + x, [], { ... /* ours */ options });\n", true},
		"spread, then off":            {"a.js", on + "spawn('ls ' + x, [], { ...options, shell: false });\n", false},
		"on, then a spread off":       {"a.js", "const options = { shell: false };\nspawn('ls ' + x, [], { shell: true, ...options });\n", true}, // as before: only a yes counts
		"off, then a spread of it":    {"a.js", "const options = { cwd: d };\nspawn('ls ' + x, [], { shell: false, ...options });\n", true},      // as before: only a yes counts
		"off":                         {"a.js", "const options = { shell: false };\n" + call, false},
		"no word about it":            {"a.js", "const options = { cwd: d };\n" + call, false},
		"another one":                 {"a.js", on + "spawn('ls ' + x, [], other);\n", false},
		"in a function":               {"a.js", on + "function f(x) {\n  " + call + "}\n", true},
		"a parameter":                 {"a.js", on + "function f(x, options) {\n  " + call + "}\n", false},
		"a parameter taken apart":     {"a.js", on + "function f({ options }) {\n  " + call + "}\n", false},
		"one with a default":          {"a.js", on + "function f(options = {}) {\n  " + call + "}\n", false},
		"a rest of parameters":        {"a.js", on + "function f(...options) {\n  " + call + "}\n", false},
		"an arrow's":                  {"a.js", on + "const f = options => " + call, false},
		"an arrow's list":             {"a.js", on + "const f = (x, options) => { " + call + "};\n", false},
		"a key of a parameter":        {"a.js", on + "function f({ options: y }) {\n  " + call + "}\n", true},
		"a value of a default":        {"a.js", on + "function f(y = options) {\n  " + call + "}\n", true},
		"another's parameter":         {"a.js", on + "function f(options) { return options; }\n" + call, true},
		"another's variable":          {"a.js", on + "function f() { let options = 1; options = 2; return options; }\n" + call, true},
		"another's arrow":             {"a.js", on + "all.map(options => options.a);\n" + call, true},
		"gone through":                {"a.js", on + "for (const k in options) log(k);\n" + call, true},
		"a loop's, elsewhere":         {"a.js", on + "function g(all) { for (const options of all) use(options); }\n" + call, true},
		"a loop's, before it":         {"a.js", on + "for (const options of all) use(options);\n" + call, true},
		"a default of another":        {"a.ts", on + "function f(x: string, y = options) {\n  " + call + "}\n", true},
		"set through a type":          {"a.ts", on + "(options as T).shell = false;\n" + call, false},
		"python, global":              {"a.py", pyOn + "def f(x):\n    global opts\n    " + pyRun, true},
		"taken apart elsewhere":       {"a.js", on + "function g(x) {\n  " + call + "}\nfunction h(b) {\n  const { options } = b;\n  use(options);\n}\n", true},
		"a var in a loop":             {"a.js", on + "function g(x, all) {\n  for(var options of all) use(options);\n  " + call + "}\n", false},
		"python, in a comprehension":  {"a.py", pyOn + "keys = [k for k in opts]\n" + pyRun, true},
		"python, asked for":           {"a.py", pyOn + "while opts:\n    break\n" + pyRun, true},
		"taken apart in a block":      {"a.js", on + "function g(x, b) {\n  if (b) {\n    const { options } = b;\n    use(options);\n  }\n  " + call + "}\n", true},
		"changed by one below":        {"a.js", "let options = { shell: true };\nfunction run(x) {\n  " + call + "}\nfunction reset() { options = {}; }\n", true},
		"set again below":             {"a.js", "let options = { shell: true };\nfunction run(x) {\n  " + call + "}\noptions = {};\n", false},
		"exported by name":            {"a.js", on + "export { options };\nexport default options;\n" + call, true},
		"an entry gone through":       {"a.js", on + "for (const a of options.list) log(a);\n" + call, true},
		"an entry set in a pattern":   {"a.js", on + "[options.shell] = [false];\n" + call, false},
		"set as one of a list":        {"a.js", "let options = { shell: true };\n[options] = all;\n" + call, false},
		"an entry deleted":            {"a.js", on + "delete options.shell;\n" + call, false},
		"python, an entry asked for":  {"a.py", pyOn + "while opts['retry']:\n    break\nassert opts\n" + pyRun, true},
		"python, a pattern":           {"a.py", pyOn + "a, opts = all\n" + pyRun, false},
		"python, with":                {"a.py", pyOn + "with f() as opts:\n    " + pyRun, false},
		"python, deleted":             {"a.py", pyOn + "del opts['shell']\n" + pyRun, false},
		"python, set on the way":      {"a.py", pyOn + "if (opts := f()):\n    " + pyRun, false},
		"python, own of a list":       {"a.py", pyOn + "def f(x):\n    " + pyRun + "    [opts for opts in all]\n", true},
		"in another option":           {"a.js", on + "options.env.PATH = p;\ndelete options.env;\n" + call, true},
		"in another option, typed":    {"a.ts", on + "(options as any).env.PATH = p;\n" + call, true},
		"deeper in the shell":         {"a.js", on + "options.shell.a = p;\n" + call, true},
		"a callback changes it":       {"a.js", on + "process.on('exit', () => options.shell = false);\n" + call, true},
		"changed where it runs":       {"a.js", on + "const f = () => { options.shell = false; " + call + " };\n", false},
		"behind a block":              {"a.js", "const o={shell:true};if(y){const o={}}spawn('ls '+x,[],o)\n", true},
		"read in a default":           {"a.js", on + "function f(x, y = g(options)) {\n  " + call + "}\n", true},
		"python, read in a default":   {"a.py", pyOn + "def f(x, n=len(opts)):\n    " + pyRun, true},
		"a parameter in a pattern":    {"a.js", on + "function f(x, { a: options }) {\n  " + call + "}\n", false},
		"a parameter with a default":  {"a.js", on + "function f(x, options = g()) {\n  " + call + "}\n", false},
		"a loop sets it":              {"a.js", "let options = { shell: true };\nfor (options of all) use(options);\n" + call, false},
		"given a type":                {"a.ts", on + "const y = options as T;\n" + call, true},
		"python, gone through":        {"a.py", pyOn + "for k in opts:\n    log(k)\n" + pyRun, true},
		"python, a loop sets it":      {"a.py", pyOn + "for opts in all:\n    log(opts)\n" + pyRun, false},
		"set by another":              {"a.js", "let options = { shell: true };\nfunction f() { options = {}; }\n" + call, true}, // it may never be called
		"a variable of its own":       {"a.js", on + "function f() {\n  const options = {};\n  " + call + "}\n", false},
		"set again":                   {"a.js", "let options = { shell: true };\noptions = { cwd: d };\n" + call, false},
		"set again, to on":            {"a.js", "let options = {};\noptions = { shell: true };\n" + call, true},
		"added to":                    {"a.js", "let options = { cwd: d };\noptions = { ...options, shell: true };\n" + call, true},
		"added to, still on":          {"a.js", "let options = { shell: true };\noptions = { ...options, cwd: d };\n" + call, true},
		"set in an if":                {"a.js", "let options = {};\nif (y) {\n  options = { shell: true };\n}\n" + call, false},
		"set in an if around it":      {"a.js", "let options = {};\nif (y) {\n  options = { shell: true };\n  " + call + "}\n", true},
		"one of another block":        {"a.js", on + "if (y) {\n  const options = {};\n  g(options);\n}\n" + call, true},
		"set further down":            {"a.js", call + "var options = { shell: true };\n", false},
		"dict, an option read":        {"a.py", "opts = {'shell': True, 'cwd': d}\ncwd = opts['cwd']\n" + pyRun, true},
		"dict, off with a comment":    {"a.py", "opts = {'shell': False  # not needed\n}\n" + pyRun, false},
		"dict, read by its method":    {"a.py", pyOn + "cwd = opts.get('cwd')\nfor k, v in opts.items():\n    g(k)\n" + pyRun, true},
		"dict, taken out":             {"a.py", pyOn + "opts.pop('shell')\n" + pyRun, false},
		"of the file, off at times":   {"a.js", on + "function f(x, safe) {\n  if (safe) { options.shell = false; }\n  " + call + "}\n", true},
		"of the file, off in another": {"a.js", on + "function f(x) {\n  function g() { options.shell = false; }\n  " + call + "}\n", true},
		"dict, by its method":         {"a.py", pyOn + "opts.update(more)\n" + pyRun, false},
		"an option read":              {"a.js", on + "const e = options.env;\nif (options.cwd) g();\n" + call, true},
		"set in a pattern":            {"a.js", on + "[options.shell] = [false];\n" + call, false},
		"set in an object's pattern":  {"a.js", on + "({ a: options.shell } = none);\n" + call, false},
		"set by a loop":               {"a.js", on + "for (options.shell of [false]) g();\n" + call, false},
		"an option's own field read":  {"a.js", on + "const e = options.env.PATH;\ng(options.cwd, [options.env]);\n" + call, true},
		"dict, set in a tuple":        {"a.py", "opts = {'shell': True}\nopts['shell'], b = False, 1\n" + pyRun, false},
		"looked at":                   {"a.js", on + "const e = !!options, k = typeof options.env;\n" + call, true},
		"of the file, off afterwards": {"a.js", on + "function f(x) {\n" + call + "options.shell = false;\n}\n", true},
		"of the file, off before":     {"a.js", on + "function f(x) {\noptions.shell = false;\n" + call + "}\n", false},
		"of the file, its own later":  {"a.js", on + "function f(x) {\n" + call + "var options = {};\n}\n", false},
		"dict, and a comment":         {"a.py", "opts = {'shell': True}\nsubprocess.run('ls ' + x, **opts # as set above\n)\n", true},
		"another option set":          {"a.js", on + "options.cwd = d;\noptions['env'] = e;\n" + call, true},
		"a key nobody knows":          {"a.js", on + "options[k] = d;\n" + call, false},
		"switched on":                 {"a.js", "const options = {};\noptions.shell = true;\n" + call, true},
		"switched on by key":          {"a.js", "const options = {};\noptions['shell'] = true;\n" + call, true},
		"switched on in an if":        {"a.js", "const options = {};\nif (y) options.shell = true;\n" + call, false},
		"the other branch":            {"a.js", "let options = {};\nif (y) options = { shell: true };\nelse " + call, false},
		"dict, switched on":           {"a.py", "opts = {}\nopts['shell'] = True\n" + pyRun, true},
		"dict, switched off":          {"a.py", pyOn + "opts['shell'] = False\n" + pyRun, false},
		"dict, another option":        {"a.py", pyOn + "opts['cwd'] = d\n" + pyRun, true},
		"dict, made by a call":        {"a.py", pyOn + "subprocess.run('ls ' + x, **clean(**opts))\n", false},
		"changed":                     {"a.js", on + "options.shell = false;\n" + call, false},
		"set later, by the file":      {"a.js", "let options = { shell: true };\nfunction f(x) {\n  " + call + "}\noptions = { cwd: d };\n", false},
		"set later, in an if":         {"a.js", "let options = { shell: true };\n" + call + "if (y) {\n  options = {};\n}\n", true},
		"a function of the name":      {"a.js", on + "function f(x) {\n  function options() {}\n  " + call + "}\n", false},
		"an arrow that returns it":    {"a.js", on + "const g = () => options;\n" + call, true},
		"declared, then set":          {"a.js", "let options;\noptions = { shell: true };\n" + call, true},
		"changed, then set":           {"a.js", "let options = {};\noptions.shell = false;\noptions = { shell: true };\n" + call, true},
		"a parameter, then set":       {"a.js", "function f(options) {\n  options = { shell: true };\n  " + call + "}\n", true},
		"set in an if, then set":      {"a.js", "let options = {};\nif (y) {\n  options = {};\n}\noptions = { shell: true };\n" + call, true},
		"spreads an unknown one":      {"a.js", "const options = { ...extra };\nspawn('ls ' + x, [], { shell: false, ...options });\n", true},
		"changed by a function":       {"a.js", "const options = { shell: false };\nObject.assign(options, { shell: true });\nspawn('ls ' + x, [], { shell: true, ...options });\n", true},
		"changed for the next round":  {"a.js", "let options = { shell: false };\nfor (const y of z) {\n  spawn('ls ' + x, [], { shell: true, ...options });\n  options = { shell: true };\n}\n", true},
		"set by a function below":     {"a.js", "let options = { shell: false };\non();\nspawn('ls ' + x, [], { shell: true, ...options });\nfunction on() {\n  options = { shell: true };\n}\n", true},
		"set in an if before":         {"a.js", "let options = { shell: false };\nif (y) {\n  options = { shell: true };\n}\nspawn('ls ' + x, [], { shell: true, ...options });\n", true},
		"changed by another name":     {"a.js", "const options = { shell: false };\nconst alias = options;\nalias.shell = true;\nspawn('ls ' + x, [], { shell: true, ...options });\n", true},
		"of a class":                  {"a.py", "options = {'shell': False}\nclass A:\n    options = {'shell': True}\n    def f(self, x):\n        subprocess.run('ls ' + x, **options)\n", false},
		"of a class, there":           {"a.py", "class A:\n    options = {'shell': True}\n    subprocess.run('ls ' + x, **options)\n", true},
		"exported":                    {"a.js", "export const options = { shell: true };\n" + call, true},
		"used in a function of it":    {"a.js", "const options = { shell: true, run: () => spawn('ls ' + x, [], options) };\n", true},
		"used where it is set":        {"a.js", "let options = { shell: true };\noptions = { child: spawn('ls ' + x, [], options), shell: false };\n", true},
		"off under another name":      {"a.js", on + "const alias = options;\nalias.shell = false;\n" + call, true}, // a limit
		"of a class, below it":        {"a.py", "options = {'shell': True}\nclass A:\n    options = {}\nsubprocess.run('ls ' + x, **options)\n", true},
		"changed in another block":    {"a.js", on + "{ let options = {}; options.shell = false; }\n" + call, true},
		"used twice":                  {"a.js", on + "spawn('ls', [], options);\n" + call, true},
		"deleted":                     {"a.js", on + "delete options.shell;\n" + call, false},
		"read":                        {"a.js", on + "console.log(options.shell, options);\n" + call, true},
		"imported":                    {"a.js", "import { options } from './o';\n" + call, false},
		"taken out of another":        {"a.js", on + "function f(b) {\n  const { options: a = {} } = b;\n  " + call + "}\n", true},
		"taken out by the name":       {"a.js", on + "function f(b) {\n  const { options } = b;\n  " + call + "}\n", false},
		"a loop's":                    {"a.js", on + "function f(b) {\n  for (const options of b) {\n    " + call + "  }\n}\n", false},
		"from a call":                 {"a.js", "const options = build({ shell: true });\n" + call, false},
		"in the call's callback":      {"a.js", on + "spawn('ls ' + x, all.map(options => 1), options);\n", true},
		"ts":                          {"a.ts", "const options: SpawnOptions = { shell: true } as const;\n" + call, true},
		"ts, a type's parameter":      {"a.ts", on + "function f(g: (options: A) => void) {\n  " + call + "}\n", true},
		"ts, a parameter":             {"a.ts", on + "function f(options: A) {\n  " + call + "}\n", false},
		"python":                      {"a.py", pyOn + pyRun, true},
		"python, dict()":              {"a.py", "opts = dict(shell=True)\n" + pyRun, true},
		"python, in a dict":           {"a.py", pyOn + "subprocess.run('ls ' + x, **{**opts, 'cwd': d})\n", true},
		"python, off behind it":       {"a.py", pyOn + "subprocess.run('ls ' + x, **{**opts, 'shell': False})\n", false},
		"python, off":                 {"a.py", "opts = {'shell': False}\n" + pyRun, false},
		"python, a function":          {"a.py", pyOn + "async def f(x):\n    " + pyRun, true},
		"python, a parameter":         {"a.py", pyOn + "def f(x, opts):\n    " + pyRun, false},
		"python, keywords":            {"a.py", pyOn + "def f(x, **opts):\n    " + pyRun, false},
		"python, typed":               {"a.py", pyOn + "def f(x, opts: dict = None):\n    " + pyRun, false},
		"python, a lambda's":          {"a.py", pyOn + "f = lambda opts: " + pyRun, false},
		"python, another lambda's":    {"a.py", pyOn + "f = lambda opts: opts\n" + pyRun, true},
		"python, no assignment":       {"a.py", pyOn + "g(opts={'a': 1})\n" + pyRun, true},
		"python, set by another":      {"a.py", pyOn + "def f():\n    global opts\n    opts = {}\n" + pyRun, true}, // it may never be called
		"python, another's":           {"a.py", pyOn + "def f():\n    opts = {}\n    return opts\n" + pyRun, true},
		"python, by its key":          {"a.py", pyOn + "opts['shell'] = False\n" + pyRun, false},
		"python, updated":             {"a.py", pyOn + "opts |= more\n" + pyRun, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := len(ScanFile(c.path, lexctx.LangFromPath(c.path), []byte(c.src))) > 0; got != c.want {
				t.Errorf("reported = %v, want %v\n%s", got, c.want, c.src)
			}
		})
	}
}

// Each of many calls finds its options, in a time that grows with their number.
func TestManyOptions(t *testing.T) {
	for name, line := range map[string]string{
		"set again":  "options = { shell: true };\nspawn('ls ' + x, [], options);\n",
		"at times":   "if (y) { options.shell = false; }\nspawn('ls ' + x, [], options);\n",
		"in blocks":  "{ let options = {}; g(options); }\nspawn('ls ' + x, [], options);\n",
		"its own":    "function g%d(options) { options.shell = false; }\nspawn('ls ' + x, [], options);\n",
		"in another": "function f%d(x) { spawn('ls ' + x, [], options); }\n",
	} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 500, func(n int) func() {
				src := "let options = { shell: true };\n"
				for i := range n {
					src += strings.Replace(line, "%d", fmt.Sprint(i), 1)
				}
				o := newOptionNames("a.js", lexctx.LangJavaScript, src)
				return func() {
					o.left = maxLookups
					for at := strings.Index(src, "spawn"); at >= 0; {
						if _, _, ok := o.lookup("options", at); !ok {
							t.Fatal("no options")
						}
						next := strings.Index(src[at+1:], "spawn")
						if next < 0 {
							break
						}
						at += 1 + next
					}
				}
			})
		})
	}
	// Past the limit nothing more is looked at, whoever sets the options.
	src := "let options = { shell: true };\nfunction f(x) {\n" + strings.Repeat("spawn('ls ' + x, [], options);\n", 10) + strings.Repeat("options.shell = false;\n", 100) + "}\n"
	o := newOptionNames("a.js", lexctx.LangJavaScript, src)
	o.lookup("options", strings.Index(src, "spawn"))
	o.left = 10
	for range 5 {
		o.lookup("options", strings.Index(src, "spawn"))
	}
	if o.left < -20 {
		t.Errorf("%d steps past the limit", -o.left)
	}
	src = strings.Repeat("opts = {'shell': True}\nsubprocess.run('ls ' + x, **opts)\n", 1500)
	if got := len(ScanFile("a.py", lexctx.LangPython, []byte(src))); got != 1500 {
		t.Errorf("%d findings, want 1500", got)
	}
}

// What one call finds out too far away says nothing about a nearer one.
func TestNearerSpread(t *testing.T) {
	var b strings.Builder
	b.WriteString("const o0 = { shell: true };\n")
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&b, "const o%d = { ...o%d };\n", i, i-1)
	}
	src := b.String() + "spawn('ls ' + x, [], o40);\nspawn('ls ' + x, [], o20);\n"
	if got := ScanFile("a.js", lexctx.LangJavaScript, []byte(src)); len(got) != 1 {
		t.Errorf("%d findings, want the second call", len(got))
	}
}

// Objects that spread one another are followed so far and no further.
func TestManySpreads(t *testing.T) {
	for n, want := range map[int]bool{3: true, 20000: false} {
		src := "let o = { shell: true };\n" + strings.Repeat("o = { ...o };\n", n) + "spawn('ls ' + x, [], o);\n"
		if got := len(ScanFile("a.js", lexctx.LangJavaScript, []byte(src))) > 0; got != want {
			t.Errorf("%d: reported = %v, want %v", n, got, want)
		}
	}
}

// Functions within functions, with a call for each, take no longer than their length.
func TestOptionsInNestedFunctions(t *testing.T) {
	testenv.Linear(t, 100, func(n int) func() {
		src := []byte("// shell\n" + strings.Repeat("function f(){", n) + strings.Repeat("spawn(c, [], z);", 4*n) + strings.Repeat("}", n) + "\nuse(z);\n")
		return func() { ScanFile("a.js", lexctx.LangJavaScript, src) }
	})
}

// Many settings in blocks within blocks take no longer than their length.
func TestOptionsSetInNestedBlocks(t *testing.T) {
	testenv.Linear(t, 2500, func(n int) func() {
		src := []byte("// shell\nfunction f(options) {}\n" + strings.Repeat("{", n) + strings.Repeat("options = 1;", 8*n) + strings.Repeat("}", n) + "\nspawn(c, [], options);\n")
		return func() { ScanFile("a.js", lexctx.LangJavaScript, src) }
	})
}
