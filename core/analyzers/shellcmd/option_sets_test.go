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
		"spreads itself, on":         {"a.js", "let options = { cwd: d };\noptions = { ...options, shell: true };\n" + spawn, true},
		"spreads itself, was on":     {"a.js", "let options = { shell: true };\noptions = { ...options, cwd: d };\n" + spawn, true},
		"spreads itself, first":      {"a.js", "let options = { ...options, shell: true };\n" + spawn, true},
		"spreads itself, off":        {"a.js", "let options = { shell: true };\noptions = { ...options, shell: false };\n" + spawn, false},
		"spreads what comes later":   {"a.js", "const options = { cwd: d, ...base };\nconst base = { shell: true };\n" + spawn, false},
		"python, itself":             {"a.py", "opts = {'shell': True}\nopts = dict(**opts, cwd=d)\n" + run, true},
		"in an if":                   {"a.js", "const options = { shell: true };\nif (options) {\n" + spawn + "\n}", true},
		"in an if with more":         {"a.js", "const options = { shell: true };\nif (a && options) {\n" + spawn + "\n}", true},
		"in an if with a call":       {"a.js", "const options = { shell: true };\nif (ok(a) && options) {\n" + spawn + "\n}", true},
		"a default beside it":        {"a.js", "const options = { shell: true };\nfunction f(a = cfg.options) {\n" + spawn + "\n}", true},
		"in a condition":             {"a.js", "const options = { shell: true };\nconst r = a ? f(options) : b;\n" + spawn, true},
		"type with a space":          {"a.ts", "const options : cp.SpawnOptions = { shell: true };\n" + spawn, true},
		"a function before":          {"a.js", "function f(options) { return options; }\nconst options = { shell: true };\n" + spawn, true},
		"compared after":             {"a.js", "const options = { shell: true };\nif (options == null) return;\n" + spawn, true},
		"far above":                  {"a.js", "const options = { shell: true };\n" + strings.Repeat("log(1);\n", 600) + spawn, false},
		"only parameter":             {"a.js", "const options = { shell: true };\nfunction f(options) {\n" + spawn + "\n}", false},
		"second parameter":           {"a.js", "const options = { shell: true };\nfunction f(x, options) {\n" + spawn + "\n}", false},
		"parameter, arrow":           {"a.js", "const options = { shell: true };\nconst f = (options) => {\n" + spawn + "\n}", false},
		"parameter, with result":     {"a.ts", "const options = { shell: true };\nfunction f(options: O): void {\n" + spawn + "\n}", false},
		"python parameter":           {"a.py", "opts = {'shell': True}\ndef f(x, **opts):\n    " + run, false},
		"member of another":          {"a.js", "const options = { cwd: d };\nother.options = { shell: true };\n" + spawn, false},
		"longer name":                {"a.js", "const options = { cwd: d };\nconst myoptions = { shell: true };\n" + spawn, false},
		"set to something else":      {"a.js", "let options = { shell: true };\noptions = read();\n" + spawn, false},
		"in a comment":               {"a.js", "const options = { cwd: d };\n// options = { shell: true };\n" + spawn, false},
		"not closed before the call": {"a.js", "const options = { shell: true,\n run() { " + spawn + " } };", false},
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
