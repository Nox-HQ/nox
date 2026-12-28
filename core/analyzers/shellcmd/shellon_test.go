package shellcmd

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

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
