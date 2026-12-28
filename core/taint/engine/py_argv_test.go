package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/treesitter"
	"github.com/nox-hq/nox/internal/testenv"
)

// A program started from a list that begins with its fixed name, held in a variable or
// returned by a function (#1567, #1521).
func TestArgvLists(t *testing.T) {
	for name, tc := range map[string]struct {
		defs, call string
		want       bool
	}{
		"returned":                        {"def cmd(v):\n    return ['tool', v]\n", "subprocess.run(cmd(v))", false},
		"returned in a local":             {"def cmd(v):\n    c = ['tool', '--x']\n    c.append(v)\n    return c\n", "subprocess.run(cmd(v))", false},
		"kept, then run":                  {"def cmd(v):\n    return ['tool', v]\n", "c = cmd(v)\n    subprocess.run(c)", false},
		"kept, then changed":              {"def cmd(v):\n    return ['tool', v]\n", "c = cmd(v)\n    c = v\n    subprocess.run(c)", true},
		"kept, a text":                    {"def cmd(v):\n    return v\n", "c = cmd(v)\n    subprocess.run(c)", true},
		"through find":                    {"", "c = ['find', '.', '-exec', v, '{}', ';']\n    subprocess.run(c)", true},
		"through an option":               {"", "c = ['tar', 'xf', 'a.tar', '--to-command', v]\n    subprocess.run(c)", true},
		"set with a star":                 {"", "c = ['tool', v]\n    *c, last = [v, 'x']\n    subprocess.run(c)", true},
		"an option like it":               {"", "c = ['tool', '--notify-command', v]\n    subprocess.run(c)", true},
		"without a pager":                 {"", "c = ['git', '--no-pager', 'log', '--', v]\n    subprocess.run(c)", false},
		"spread":                          {"", "c = ['tool', v]\n    print([*c, 1])\n    subprocess.run(c)", false},
		"in a local":                      {"", "c = ['tool', v]\n    c += ['-v']\n    print(c)\n    subprocess.check_output(c, text=True)", false},
		"more lists":                      {"", "c = ['tool'] + [v]\n    subprocess.run(c)", false},
		"behind another start":            {"def cmd(v):\n    return ['tool', v]\n", "print(subprocess.run(v, shell=True), subprocess.run(cmd(v)))", true},
		"behind one without a shell":      {"def cmd(v):\n    return ['tool', v]\n", "print(subprocess.run(v), subprocess.run(cmd(v)))", true},
		"before another start":            {"def cmd(v):\n    return ['tool', v]\n", "print(subprocess.run(cmd(v)), subprocess.run(v))", true},
		"kept, behind another start":      {"def cmd(v):\n    return ['tool', v]\n", "c = cmd(v)\n    print(subprocess.run(v), subprocess.run(c))", true},
		"behind another function's start": {"def cmd(v):\n    return ['tool', v]\n", "print(subprocess.call(v), subprocess.run(cmd(v)))", true},
		"behind one in a helper":          {"def cmd(v):\n    return ['tool', v]\n\ndef go(p):\n    print(subprocess.run(p), subprocess.run(cmd(p)))\n", "go(v)", true},
		"an option, unpacked":             {"", "o, n = '--to-command', 1\n    c = ['tar', o, v]\n    subprocess.run(c)", true},
		"an option, unpacked deeper":      {"", "(n, [o, *m]) = 1, ['--to-command', 2]\n    c = ['tar', o, v]\n    subprocess.run(c)", true},
		"an option in a loop":             {"", "for o in ['--to-command']:\n        c = ['tar', o, v]\n        subprocess.run(c)", true},
		"an option in a loop of two":      {"", "for i, o in enumerate(['--to-command']):\n        c = ['tar', o, v]\n        subprocess.run(c)", true},
		"a plain option in a loop":        {"", "for o in ['-a', '-b']:\n        c = ['tool', o, v]\n        subprocess.run(c)", false},
		"unpacked out of a call":          {"", "o, n = load()\n    c = ['tool', o, v]\n    subprocess.run(c)", false},
		"beside an empty call":            {"", "o = load()\n    c = ['tool', o, v]\n    subprocess.run(v)", true},
		"an option, the rest of a list":   {"", "n, *o = 1, '--to-command'\n    c = ['tar', *o, v]\n    subprocess.run(c)", true},
		"an option in a comprehension":    {"", "c = ['tar', *[x for o in ['--to-command'] for x in (o, v)]]\n    subprocess.run(c)", true},
		"asked for by a joined name":      {"", "o = request.args['x' + 'sh']\n    c = ['tool', o]\n    subprocess.run(c)", false},
		"unpacked too deep":               {"", "((((((((((o,),),),),),),),),),) = load()\n    c = ['tool', o, v]\n    subprocess.run(c)", true},
		"an option in a text":             {"", "c = ['tar', 'xf', 'a.tar', f'--to-command={v}']\n    subprocess.run(c)", true},
		"a shell in a text":               {"", "c = ['tool', f'sh -c {v}']\n    subprocess.run(c)", true},
		"a plain option in a text":        {"", "c = ['tool', f'--name={v}']\n    subprocess.run(c)", false},
		"a program with a digit":          {"", "c = ['m4', v]\n    subprocess.run(c)", true},
		"with a shell":                    {"def cmd(v):\n    return ['tool', v]\n", "subprocess.run(cmd(v), shell=True)", true},
		"a shell":                         {"def cmd(v):\n    return ['sh', '-c', v]\n", "subprocess.run(cmd(v))", true},
		"the program":                     {"def cmd(v):\n    return [v, 'x']\n", "subprocess.run(cmd(v))", true},
		"a text":                          {"def cmd(v):\n    return 'tool ' + v\n", "subprocess.run(cmd(v))", true},
		"a text at times":                 {"def cmd(v):\n    if v:\n        return v\n    return ['tool', v]\n", "subprocess.run(cmd(v))", true},
		"nothing at times":                {"def cmd(v):\n    if v:\n        return\n    return ['tool', v]\n", "subprocess.run(cmd(v))", true},
		"two of the name":                 {"class A:\n    def cmd(self, v):\n        return v\n\ndef cmd(v):\n    return ['tool', v]\n", "subprocess.run(cmd(v))", true},
		"another variable's":              {"def cmd(v):\n    return ['tool', v]\n", "subprocess.run(v + str(cmd(v)))", true},
		"set to it later":                 {"", "c = ['tool', v]\n    c = v\n    subprocess.run(c)", true},
		"set in a loop":                   {"", "c = ['tool', v]\n    for x in v:\n        subprocess.run(c)\n        c = x", true},
		"put in front":                    {"def cmd(v):\n    c = ['tool']\n    c.insert(0, v)\n    return c\n", "subprocess.run(cmd(v))", true},
		"first one replaced":              {"def cmd(v):\n    c = ['tool']\n    c[0] = v\n    return c\n", "subprocess.run(cmd(v))", true},
		"handed on":                       {"def cmd(v):\n    c = ['tool']\n    change(c, v)\n    return c\n", "subprocess.run(cmd(v))", true},
		"under another name":              {"def cmd(v):\n    c = ['tool']\n    d = c\n    d[0] = v\n    return c\n", "subprocess.run(cmd(v))", true},
		"unpacked":                        {"def cmd(v):\n    c = ['tool']\n    c, d = v, 1\n    return c\n", "subprocess.run(cmd(v))", true},
		"a parameter":                     {"def run(c):\n    if not c:\n        c = ['tool']\n    subprocess.run(c)\n", "run(v)", true},
		"another program":                 {"", "c = ['tool', v]\n    subprocess.run(c, executable='/bin/sh')", true},
		"another one, written":            {"", "subprocess.run(['tool', '-c', v], executable='/bin/sh')", true},
		"another one, by place":           {"", "c = ['tool', v]\n    subprocess.Popen(c, -1, '/bin/sh')", true},
		"a shell at times":                {"", "c = ['tool', v]\n    subprocess.run(c, shell=bool(v))", true},
		"no shell, said so":               {"", "c = ['tool', v]\n    subprocess.run(c, shell=False)", false},
		"a shell's script":                {"", "c = ['bash', v]\n    subprocess.run(c)", true},
		"a shell, spelled out":            {"", "c = ['\\x73h', v]\n    subprocess.run(c)", true},
		"a parameter's name":              {"def cmd(v):\n    return ['tool', v]\n\ndef go(cmd, v):\n    subprocess.run(cmd(v))\n", "go(other, v)", true},
		"a raw shell":                     {"", "c = [r'/bin/sh', '-c', v]\n    subprocess.run(c)", true},
		"a raw shell, written":            {"", "subprocess.run([r'/bin/sh', '-c', v])", true},
		"a shell behind":                  {"", "c = ['sudo', 'bash', '-c', v]\n    subprocess.run(c)", true},
		"a shell put behind":              {"", "c = ['sudo']\n    c += ['bash', '-c', v]\n    subprocess.run(c)", true},
		"a shell put behind 2":            {"", "c = ['sudo']\n    c.extend(['bash', '-c', v])\n    subprocess.run(c)", true},
		"a script for py.exe":             {"", "c = ['py.exe', v]\n    subprocess.run(c)", true},
		"an option in a variable":         {"", "o = '--to-command'\n    c = ['tar', 'xf', 'a.tar', o, v]\n    subprocess.run(c)", true},
		"an option of the file":           {"OPTION = '--to-command'\n", "c = ['tar', 'xf', 'a.tar', OPTION, v]\n    subprocess.run(c)", true},
		"a harmless option in a variable": {"", "o = '--verbose'\n    c = ['tar', 'xf', 'a.tar', o, v]\n    subprocess.run(c)", false},
		"a value cut before":              {"", "w = v.rstrip('\\n')\n    c = ['tool', w]\n    subprocess.run(c)", false},
		"a value looked up":               {"", "w = v['cmd']\n    c = ['tool', w]\n    subprocess.run(c)", false},
		"an option out of a call":         {"", "o = str('--to-command')\n    c = ['tar', 'xf', 'a.tar', o, v]\n    subprocess.run(c)", true},
		"a value asked for":               {"", "w = v.get('cmd')\n    c = ['tool', w]\n    subprocess.run(c)", false},
		"an option put together":          {"", "o = '{}'.format('--to-command')\n    c = ['tar', 'xf', 'a.tar', o, v]\n    subprocess.run(c)", true},
		"a shell by default":              {"", "o = v.get('x', '/bin/sh')\n    c = ['tool', o, v]\n    subprocess.run(c)", true},
		"a shell looked for":              {"", "o = shutil.which('bash')\n    c = ['tool', o, v]\n    subprocess.run(c)", true},
		"a shell split":                   {"import shlex\n", "o = shlex.split('bash')[0]\n    c = ['tool', o, v]\n    subprocess.run(c)", true},
		"a shell split, renamed":          {"import shlex as x\n", "o = x.split('/bin/sh -c')\n    c = ['tool', *o, v]\n    subprocess.run(c)", true},
		"a shell out of a path":           {"import os\n", "o = os.path.split('/bin/sh')[1]\n    c = ['tool', o, v]\n    subprocess.run(c)", true},
		"joined lines":                    {"", "w = ', '.join(v.split('\\r\\n'))\n    c = ['tool', w]\n    subprocess.run(c)", false},
		"a shell spelled out in a value":  {"", "o = '\\x73h'\n    c = ['tool', o, v]\n    subprocess.run(c)", true},
		"a shell a module gives back":     {"import helpers\n", "o = helpers.get('/bin/sh')\n    c = ['tool', o, v]\n    subprocess.run(c)", true},
		"an option of a type":             {"", "o = str.strip('--to-command')\n    c = ['tar', 'xf', 'a.tar', o, v]\n    subprocess.run(c)", true},
		"two sources of a list":           {"def cmd(v):\n    return ['tool', v]\n\ndef text(v):\n    return v\n", "c = cmd(v)\n    if v:\n        c = text(v)\n    subprocess.run(c)", true},
		"a second call on the line":       {"def cmd(v):\n    return ['tool', v]\n", "subprocess.run(cmd(v)); subprocess.run(v)", true},
		"a text to run":                   {"", "c = ['python3', '-c', v]\n    subprocess.run(c)", true},
		"another print":                   {"def print(c):\n    c[0] = X\n", "c = ['tool', v]\n    print(c)\n    subprocess.run(c)", true},
		"a shell added":                   {"", "c = ['tool'] + ['bash', '-c', v]\n    subprocess.run(c)", true},
		"a program behind":                {"", "c = ['sudo', v]\n    subprocess.run(c)", true},
		"a script behind":                 {"", "c = ['/usr/bin/python3', v]\n    subprocess.run(c)", true},
		"another of the name":             {"def cmd(v):\n    return ['tool', v]\n", "cmd = str\n    subprocess.run(cmd(v))", true},
		"returned, two names":             {"def cmd(v):\n    d = c = ['tool', v]\n    d[0] = v\n    return c\n", "subprocess.run(cmd(v))", true},
		"a python of a version":           {"", "c = ['/usr/bin/python3.11', v]\n    subprocess.run(c)", true},
		"a python on Windows":             {"", "c = ['C:/Python/python.exe', v]\n    subprocess.run(c)", true},
		"one of a version":                {"", "c = ['python3.11.exe', v]\n    subprocess.run(c)", true},
		"a shell on Windows":              {"", "c = ['tool', 'bash.exe', v]\n    subprocess.run(c)", true},
		"a batch file":                    {"", "c = ['tool.bat', v]\n    subprocess.run(c)", true},
		"a tool on Windows":               {"", "c = ['tool.exe', v]\n    subprocess.run(c)", false},
		"a script of R":                   {"", "c = ['Rscript', v]\n    subprocess.run(c)", true},
		"one library of it":               {"", "c = ['rundll32.exe', v]\n    subprocess.run(c)", true},
		"imported over it":                {"def cmd(v):\n    return ['tool', v]\n\nfrom builtins import str as cmd\n", "subprocess.run(cmd(v))", true},
		"a module of the name":            {"def cmd(v):\n    return ['tool', v]\n\nimport package.cmd\n", "subprocess.run(cmd(v))", false},
		"imported from one":               {"def cmd(v):\n    return ['tool', v]\n\nfrom cmd import other\n", "subprocess.run(cmd(v))", false},
		"imported as another":             {"def cmd(v):\n    return ['tool', v]\n\nfrom m import cmd as other\n", "subprocess.run(cmd(v))", false},
		"a module over it":                {"def cmd(v):\n    return ['tool', v]\n\nimport cmd.other\n", "subprocess.run(cmd(v))", true},
		"the same, imported":              {"def cmd(v):\n    return ['tool', v]\n\nfrom m import cmd\n", "subprocess.run(cmd(v))", true},
		"a module as it":                  {"def cmd(v):\n    return ['tool', v]\n\nimport m as cmd\n", "subprocess.run(cmd(v))", true},
		"all of a module over it":         {"def cmd(v):\n    return ['tool', v]\n\nfrom cmd import *\n", "subprocess.run(cmd(v))", true},
		"all of a module, not in it":      {"def g(v):\n    def cmd(v):\n        return ['tool', v]\n    return cmd(v)\n\nfrom cmd import *\n", "subprocess.run(g(v))", true},
		"all of a module over another":    {"def g(v):\n    def cmd(v):\n        return ['tool', v]\n    return g\n\nfrom helpers import *\n", "subprocess.run(cmd(v))", true},
		"all of a module above it":        {"from cmd import *\n\ndef cmd(v):\n    return ['tool', v]\n", "subprocess.run(cmd(v))", false},
		"another machine":                 {"", "c = ['/usr/bin/ssh', 'host', v]\n    subprocess.run(c)", true},
		"decorated":                       {"@first\ndef cmd(v):\n    return ['tool', v]\n", "subprocess.run(cmd(v))", true},
		"with a value in name":            {"def cmd(v):\n    return [f'{v}', 'x']\n", "subprocess.run(cmd(v))", true},
		"os.system":                       {"", "c = ['tool', v]\n    os.system(' '.join(c))", true},
	} {
		t.Run(name, func(t *testing.T) {
			src := strings.Replace(pyRequest, "def handler", tc.defs+"\ndef handler", 1) + "    " + tc.call + "\n"
			if got := reports(t, lexctx.LangPython, src, "TAINT-002"); got != tc.want {
				t.Errorf("reported = %v, want %v\n%s", got, tc.want, src)
			}
		})
	}
}

// The counter of enumerate is a number; what it counts is not (#1521).
func TestEnumerateCounter(t *testing.T) {
	for loop, want := range map[string]bool{
		"for n, x in enumerate(v):\n        os.system('ls %s' % n)":            false,
		"for n, x in enumerate(v.split(','), 1):\n        os.system(str(n))":   false,
		"for n, x in enumerate(v):\n        os.system(x)":                      true,
		"for n, (x, y) in enumerate(v):\n        os.system(y)":                 true,
		"for pair in enumerate(v):\n        os.system('ls %s' % pair)":         true,
		"for *n, in enumerate(v):\n        os.system(n[1])":                    true,
		"for n, x in v:\n        os.system(n)":                                 true,
		"for n, x in enumerate(v).items() or zip(v):\n        os.system(n)":    true,
		"n = v\n    for n, x in enumerate(v):\n        pass\n    os.system(n)": true,
	} {
		if got := reports(t, lexctx.LangPython, pyRequest+"    "+loop+"\n", "TAINT-002"); got != want {
			t.Errorf("reported = %v, want %v\n%s", got, want, loop)
		}
	}
	src := "enumerate = lambda v: [(v, 0)]\n" + pyRequest + "    for n, x in enumerate(v):\n        os.system(n)\n"
	if !reports(t, lexctx.LangPython, src, "TAINT-002") {
		t.Error("another enumerate: not reported")
	}
	src = strings.Replace(pyRequest, "def handler():", "def handler(enumerate):", 1) + "    for n, x in enumerate(v):\n        os.system(n)\n"
	if !reports(t, lexctx.LangPython, src, "TAINT-002") {
		t.Error("enumerate as a parameter: not reported")
	}
	src = "def enumerate(x):\n    return [(x, 0)]\n\n" + pyRequest + "    for n, x in enumerate(v):\n        os.system(n)\n"
	if !reports(t, lexctx.LangPython, src, "TAINT-002") {
		t.Error("a function enumerate: not reported")
	}
}

// In `d = c = cmd(v)` d is the same list, and can change what it begins with.
func TestArgvUnderTwoNames(t *testing.T) {
	for set, want := range map[string]bool{"c = cmd(v)": true, "d = c = cmd(v)": false} {
		_, got := ExtractUnits("a.py", lexctx.LangPython, []byte("import subprocess\n"+set+"\nsubprocess.run(c)\n"))[0].ArgvVars["c"]
		if got != want {
			t.Errorf("%s: counts as such a list: %v, want %v", set, got, want)
		}
	}
}

// One list used by many calls, and one joined of many parts, take no longer than their length.
func TestManyArgvUses(t *testing.T) {
	for name, src := range map[string]func(int) string{
		"uses": func(n int) string {
			return "import subprocess\nc = ['tool', 'x']\n" + strings.Repeat("subprocess.run(c)\n", n)
		},
		"parts": func(n int) string { return "c = ['tool']" + strings.Repeat(" + ['x']", n/4) + "\n" },
		"texts": func(n int) string {
			return "import subprocess\no = 'a'" + strings.Repeat(" + 'a'", n/2) + "\nc = ['tool', o]\nsubprocess.run(c)\n"
		},
	} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 1000, func(n int) func() {
				text := []byte(src(n))
				return func() { ExtractUnits("a.py", lexctx.LangPython, text) }
			})
		})
	}
}

// What a pass asks for about a variable, it looks up once.
func TestArgvPassCost(t *testing.T) {
	const head = "import subprocess\nfrom flask import request\n\ndef cmd(v):\n    return ['tool', v]\n\ndef f():\n    v = request.args['v']\n"
	for name, body := range map[string]func(i int) string{
		"one list, many starts":  func(i int) string { return "    c = cmd(v)\n    subprocess.run(c)\n" },
		"many lists":             func(i int) string { return fmt.Sprintf("    c%d = cmd(v)\n    subprocess.run(c%d)\n", i, i) },
		"one fixed value":        func(i int) string { return fmt.Sprintf("    k = 'a'\n    x%d = k + v\n", i) },
		"many fixed values":      func(i int) string { return fmt.Sprintf("    k%d = 'a'\n    x%d = k%d + v\n", i, i, i) },
		"one option, many lists": func(i int) string { return "    o = '-v'\n    c = ['tool', o, v]\n    subprocess.run(c)\n" },
	} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 100, func(n int) func() {
				var b strings.Builder
				b.WriteString(head)
				for i := range n {
					b.WriteString(body(i))
				}
				units := ExtractUnits("a.py", lexctx.LangPython, []byte(b.String()))
				eng := NewStructuralEngine(nil)
				return func() { eng.AnalyzeFile(units) }
			})
		})
	}
}

// What another file imports is the last thing that has the name.
func TestArgvOfAnotherFile(t *testing.T) {
	for after, want := range map[string]bool{"": true, "command = str\n": false, "from other import *\n": false, "print(command)\n": true} {
		src := "def command(v):\n    return ['tool', v]\n\n" + after
		for _, u := range ExtractUnits("m.py", lexctx.LangPython, []byte(src)) {
			if u.FuncName == "command" && u.ReturnsArgv != want {
				t.Errorf("followed by %q: counts as such a list: %v, want %v", after, u.ReturnsArgv, want)
			}
		}
	}
}

// A list from another file makes the start on its line harmless, unless another program
// starts there or not every function that gives the list is known.
func TestArgvStartsAcrossFiles(t *testing.T) {
	const lib = "def command(v):\n    return ['tool', v]\n\ndef text(v):\n    return v\n"
	for name, c := range map[string]struct {
		body string
		want int
	}{
		"one start":               {"subprocess.run(command(v))", 1},
		"kept, then run":          {"c = command(v)\n    subprocess.run(c)", 1},
		"two starts on a line":    {"subprocess.run(command(v)); subprocess.run(v, shell=True)", 0},
		"two in one statement":    {"print(subprocess.run(v), subprocess.run(command(v)))", 0},
		"by two names":            {"print(run(v), subprocess.run(command(v)))", 0},
		"twice by a short name":   {"print(run(v), run(command(v)))", 0},
		"two harmless on a line":  {"subprocess.run(command(v)); subprocess.run(command(v))", 0},
		"on two lines":            {"subprocess.run(command(v))\n    subprocess.run(v, shell=True)", 1},
		"a text":                  {"subprocess.run(text(v))", 0},
		"a list, or a text":       {"c = command(v)\n    if v:\n        c = text(v)\n    subprocess.run(c)", 0},
		"a list, or an unknown":   {"c = command(v)\n    if v:\n        c = other(v)\n    subprocess.run(c)", 0},
		"under another name":      {"c = listed(v)\n    subprocess.run(c)", 1},
		"a text by another name":  {"c = plain(v)\n    subprocess.run(c)", 0},
		"in one line, an unknown": {"c = command(v) if v else other(v)\n    subprocess.run(c)", 0},
	} {
		t.Run(name, func(t *testing.T) {
			src := "import subprocess\nfrom lib import command, text, other, command as listed, text as plain\n\ndef f(v):\n    " + c.body + "\n"
			if strings.Contains(c.body, "(run(") {
				src = "from subprocess import run\n" + src
			}
			callees := map[string]CalleeRef{}
			for call, fn := range map[string]string{"command": "command", "text": "text", "listed": "command", "plain": "text"} {
				callees[call] = CalleeRef{File: "lib.py", Func: fn}
				callees["lib."+fn] = callees[call]
			}
			_, argv := NewStructuralEngine(nil).AnalyzeCrossFile([]CrossFile{
				{Path: "a.py", Units: ExtractUnits("a.py", lexctx.LangPython, []byte(src)), Callees: callees},
				{Path: "lib.py", Units: ExtractUnits("lib.py", lexctx.LangPython, []byte(lib))},
			})
			if len(argv) != c.want {
				t.Errorf("harmless starts %+v, want %d\n%s", argv, c.want, src)
			}
		})
	}
}

// Which function a node stands in takes no longer for one that stands deep in others.
func TestFunctionOfDeepNodes(t *testing.T) {
	testenv.Linear(t, 1000, func(n int) func() {
		nodes := make([]treesitter.Node, n)
		for i := range nodes {
			nodes[i] = treesitter.Node{Kind: "assignment", Parent: int32(i) - 1}
		}
		nodes[1].Kind = "function_definition"
		return func() {
			s := pyShapes{nodes: nodes}
			for i := range nodes {
				if got := s.function(int32(i)); i > 1 && got != 1 || i <= 1 && got != 0 {
					t.Fatalf("node %d stands in %d", i, got)
				}
			}
		}
	})
}
