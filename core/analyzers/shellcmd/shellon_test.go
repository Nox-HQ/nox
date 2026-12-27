package shellcmd

import (
	"strings"
	"testing"
	"time"

	"github.com/nox-hq/nox/core/lexctx"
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
		"py options":           {"a.py", "opts = {'shell': True, 'cwd': d}\nsubprocess.run('ls ' + x, **opts)", true},
		"py options, dict()":   {"a.py", "opts = dict(cwd=d, shell=True)\nsubprocess.run('ls ' + x, **opts)", true},
		"py options, in place": {"a.py", "subprocess.run('ls ' + x, **{'shell': True})", true},
		"js execFile":          {"a.js", "execFile('ls ' + x, [], { shell: true })", true},
		"js execFileSync":      {"a.js", "child_process.execFileSync('ls ' + x, { shell: '/bin/bash' })", true},
		"js execFile sh":       {"a.js", "execFile('sh', ['-c', 'ls ' + x])", true},
		"js spawn login":       {"a.js", "spawn('bash', ['-lc', 'ls ' + x])", true},
		"js options":           {"a.js", "const options = { shell: true, cwd: d };\nspawn('ls ' + x, [], options)", true},
		"js options, spread":   {"a.js", "const options = { shell: true };\nspawn('ls ' + x, [], { ...options, cwd: d })", true},
		"js options, typed":    {"a.ts", "const options: SpawnOptions = { shell: true };\nspawn('ls ' + x, [], options)", true},
		"go login":             {"a.go", "exec.Command(\"bash\", \"-lc\", \"ls \"+x)", true},

		"py off":                 {"a.py", "subprocess.run('ls ' + x, shell=False)", false},
		"py zero":                {"a.py", "subprocess.run('ls ' + x, shell=0)", false},
		"py none":                {"a.py", "subprocess.run('ls ' + x, shell=None)", false},
		"py none given":          {"a.py", "subprocess.run('ls ' + x)", false},
		"py other option":        {"a.py", "subprocess.run('ls ' + x, use_shell=True)", false},
		"py named in a text":     {"a.py", "subprocess.run('ls ' + x, input='shell=True')", false},
		"py named in a comment":  {"a.py", "subprocess.run('ls ' + x, # not shell=True\n    check=True)", false},
		"py list, fixed":         {"a.py", "subprocess.run(['bash', '-c', 'ls -l'])", false},
		"py list, as argument":   {"a.py", "subprocess.run(['sh', '-c', 'ls \"$1\"', '_', x])", false},
		"py list, script":        {"a.py", "subprocess.run(['bash', script, 'ls ' + x])", false},
		"py list, program":       {"a.py", "subprocess.run(['grep', '-c', 'ls ' + x])", false},
		"py list, quoted":        {"a.py", "subprocess.run(['sh', '-c', 'ls ' + shlex.quote(x)])", false},
		"py options unknown":     {"a.py", "def f(x, **opts):\n    subprocess.run('ls ' + x, **opts)", false},
		"py options, off":        {"a.py", "opts = {'shell': False}\nsubprocess.run('ls ' + x, **opts)", false},
		"py options, set again":  {"a.py", "opts = {'shell': True}\nrun(opts)\nopts = {'cwd': d}\nsubprocess.run('ls ' + x, **opts)", false},
		"py options, without":    {"a.py", "opts = {'cwd': d}\nsubprocess.run('ls ' + x, **opts)", false},
		"js execFile, no shell":  {"a.js", "execFile('ls ' + x, [])", false},
		"js execFile, off":       {"a.js", "execFile('ls ' + x, [], { shell: false })", false},
		"js options unknown":     {"a.js", "function f(x, options) { spawn('ls ' + x, [], options) }", false},
		"js options, off":        {"a.js", "const options = { shell: false };\nspawn('ls ' + x, [], options)", false},
		"js options, off after":  {"a.js", "const options = { shell: true };\nspawn('ls ' + x, [], { ...options, shell: false })", false},
		"js options, of another": {"a.js", "const options = { cwd: d };\nconst others = { shell: true };\nspawn('ls ' + x, [], options)", false},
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

func TestShellOptionsAreFoundInLinearTime(t *testing.T) {
	for name, unit := range map[string]string{
		"a.py": "subprocess.run('ls ' + x, **opts)\n",
		"a.js": "spawn('ls ' + x, [], options)\n",
		"b.py": "opts = {\nsubprocess.run('ls ' + x, **opts)\n",
		"b.js": "const options = {\nspawn('ls ' + x, [], options)\n",
	} {
		start := time.Now()
		ScanFile(name, lexctx.LangFromPath(name), []byte(strings.Repeat(unit, 4000)))
		if took := time.Since(start); took > 8*time.Second {
			t.Errorf("%s: %v", name, took)
		}
	}
}
