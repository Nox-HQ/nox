package shellcmd

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nox-hq/nox/core/lexctx"
)

// Which object a variable holds at a call.
func TestOptionsInAVariable(t *testing.T) {
	const spawn, run = "spawn('ls ' + x, [], options);", "subprocess.run('ls ' + x, **opts)"
	for name, c := range map[string]struct {
		file, src string
		want      bool
	}{
		"spreads itself, on":          {"a.js", "let options = { cwd: d };\noptions = { ...options, shell: true };\n" + spawn, true},
		"spreads itself, was on":      {"a.js", "let options = { shell: true };\noptions = { ...options, cwd: d };\n" + spawn, true},
		"spreads itself, first":       {"a.js", "let options = { ...options, shell: true };\n" + spawn, true},
		"spreads itself, off":         {"a.js", "let options = { shell: true };\noptions = { ...options, shell: false };\n" + spawn, false},
		"spreads what comes later":    {"a.js", "const options = { cwd: d, ...base };\nconst base = { shell: true };\n" + spawn, false},
		"python, itself":              {"a.py", "opts = {'shell': True}\nopts = dict(**opts, cwd=d)\n" + run, true},
		"in an if":                    {"a.js", "const options = { shell: true };\nif (options) {\n" + spawn + "\n}", true},
		"in an if with more":          {"a.js", "const options = { shell: true };\nif (a && options) {\n" + spawn + "\n}", true},
		"in an if with a call":        {"a.js", "const options = { shell: true };\nif (ok(a) && options) {\n" + spawn + "\n}", true},
		"a default beside it":         {"a.js", "const options = { shell: true };\nfunction f(a = cfg.options) {\n" + spawn + "\n}", true},
		"in a condition":              {"a.js", "const options = { shell: true };\nconst r = a ? f(options) : b;\n" + spawn, true},
		"type with a space":           {"a.ts", "const options : cp.SpawnOptions = { shell: true };\n" + spawn, true},
		"a function before":           {"a.js", "function f(options) { return options; }\nconst options = { shell: true };\n" + spawn, true},
		"compared after":              {"a.js", "const options = { shell: true };\nif (options == null) return;\n" + spawn, true},
		"far above":                   {"a.js", "const options = { shell: true };\n" + strings.Repeat("log(1);\n", 600) + spawn, false},
		"function in between":         {"a.js", "const options = { shell: true };\nfunction g(options) {\n  return options.cwd;\n}\n" + spawn, true},
		"function after it":           {"a.js", "const options = { shell: true };\n" + spawn + "\nfunction g(options) {}", true},
		"function on its line":        {"a.js", "const options = { shell: true };\nfunction g(options) { return 1; } " + spawn, true},
		"arrow on its line":           {"a.js", "const options = { shell: true };\nconst g = (options) => 1; " + spawn, true},
		"arrow in a call beside":      {"a.js", "const options = { shell: true };\nlist.some((options) => 1) || " + spawn, true},
		"one before, one around":      {"a.js", "const options = { shell: true };\nfunction g(options) {}\nfunction f(options) {\n" + spawn + "\n}", false},
		"arrow in between":            {"a.js", "const options = { shell: true };\nconst g = (options) => { return options.cwd; };\n" + spawn, true},
		"short arrow in between":      {"a.js", "const options = { shell: true };\nconst g = (options) => options.cwd\n" + spawn, true},
		"arrow as an argument":        {"a.js", "const options = { shell: true };\nlist.map((options) => options.cwd, " + spawn[:len(spawn)-1] + ");", true},
		"method in between":           {"a.ts", "const options = { shell: true };\nclass A {\n  cwd(options: O): string {\n    return options.cwd;\n  }\n  go() {\n    " + spawn + "\n  }\n}", true},
		"python function between":     {"a.py", "opts = {'shell': True}\ndef g(opts):\n    if opts:\n        return 1\n\n    return 2\n\n" + run, true},
		"python method between":       {"a.py", "opts = {'shell': True}\nclass A:\n    def g(self, opts):\n        return 1\n    def go(self, x):\n        " + run, true},
		"python in one line":          {"a.py", "opts = {'shell': True}\ndef g(opts): return 1\n" + run, true},
		"two parameters, one around":  {"a.js", "const options = { shell: true };\nfunction f(options) {\n  const g = (options) => { return 1; };\n" + spawn + "\n}", false},
		"parameter, block inside":     {"a.js", "const options = { shell: true };\nfunction f(options) {\n  if (a) { b(); }\n" + spawn + "\n}", false},
		"parameter, short arrow":      {"a.js", "const options = { shell: true };\nconst f = (options) => " + spawn, false},
		"short arrow, next line":      {"a.js", "const options = { shell: true };\nconst f = (options) =>\n  a\n    ? 1\n    : " + spawn, false},
		"python parameter, further":   {"a.py", "opts = {'shell': True}\ndef f(x, **opts):\n    if x:\n        log(x)\n\n    " + run, false},
		"python parameter, multi":     {"a.py", "opts = {'shell': True}\ndef f(\n    x,\n    **opts,\n):\n    " + run, false},
		"python async":                {"a.py", "opts = {'shell': True}\nasync def f(x, **opts):\n    " + run, false},
		"python async method":         {"a.py", "opts = {'shell': True}\nclass A:\n    async def f(self, x, **opts):\n        " + run, false},
		"python async, tabs":          {"a.py", "opts = {'shell': True}\nclass A:\n\tasync def f(self, x, **opts):\n\t\t" + run, false},
		"python tabs":                 {"a.py", "opts = {'shell': True}\nclass A:\n\tdef f(self, x, **opts):\n\t\t" + run, false},
		"python async between":        {"a.py", "opts = {'shell': True}\nasync def g(opts):\n    return 1\n\n" + run, true},
		"python async method between": {"a.py", "opts = {'shell': True}\nclass A:\n\tasync def g(self, opts):\n\t\treturn 1\n\tdef go(self, x):\n\t\t" + run, true},
		"python decorated":            {"a.py", "opts = {'shell': True}\n@app.task\nasync def f(x, **opts):\n    " + run, false},
		"js async":                    {"a.js", "const options = { shell: true };\nasync function f(x, options) {\n" + spawn + "\n}", false},
		"js async arrow":              {"a.js", "const options = { shell: true };\nconst f = async (options) => {\n" + spawn + "\n}", false},
		"python, one line":            {"a.py", "opts = {'shell': True}\ndef f(x, **opts): " + run, false},
		"python, function inside":     {"a.py", "opts = {'shell': True}\ndef f(x, **opts):\n    def g(opts):\n        return 1\n    " + run, false},
		"only parameter":              {"a.js", "const options = { shell: true };\nfunction f(options) {\n" + spawn + "\n}", false},
		"second parameter":            {"a.js", "const options = { shell: true };\nfunction f(x, options) {\n" + spawn + "\n}", false},
		"parameter, arrow":            {"a.js", "const options = { shell: true };\nconst f = (options) => {\n" + spawn + "\n}", false},
		"parameter, with result":      {"a.ts", "const options = { shell: true };\nfunction f(options: O): void {\n" + spawn + "\n}", false},
		"python parameter":            {"a.py", "opts = {'shell': True}\ndef f(x, **opts):\n    " + run, false},
		"member of another":           {"a.js", "const options = { cwd: d };\nother.options = { shell: true };\n" + spawn, false},
		"longer name":                 {"a.js", "const options = { cwd: d };\nconst myoptions = { shell: true };\n" + spawn, false},
		"set to something else":       {"a.js", "let options = { shell: true };\noptions = read();\n" + spawn, false},
		"in a comment":                {"a.js", "const options = { cwd: d };\n// options = { shell: true };\n" + spawn, false},
		"not closed before the call":  {"a.js", "const options = { shell: true,\n run() { " + spawn + " } };", false},
	} {
		if got := ScanFile(c.file, lexctx.LangFromPath(c.file), []byte(c.src+"\n")); (len(got) > 0) != c.want {
			t.Errorf("%s: %d findings, want %v", name, len(got), c.want)
		}
	}
}

// Every object is judged once, however often others spread it.
func TestSpreadOptionsAreJudgedOnce(t *testing.T) {
	var js, py strings.Builder
	js.WriteString("const a0 = { shell: true };\n")
	py.WriteString("a0 = {'shell': True}\n")
	const n = 3000
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&js, "const a%d = { ...a%d, ...a%d };\n", i, i-1, i-1)
		fmt.Fprintf(&py, "a%d = dict(**a%d, **a%d)\n", i, i-1, i-1)
	}
	fmt.Fprintf(&js, "spawn('ls ' + x, [], a%d);\n", n)
	fmt.Fprintf(&py, "subprocess.run('ls ' + x, **a%d)\n", n)
	for name, src := range map[string]string{"a.js": js.String(), "a.py": py.String()} {
		start := time.Now()
		if got := ScanFile(name, lexctx.LangFromPath(name), []byte(src)); len(got) != 1 {
			t.Errorf("%s: %d findings, want 1", name, len(got))
		}
		if took := time.Since(start); took > 8*time.Second {
			t.Errorf("%s: %v", name, took)
		}
	}
}
