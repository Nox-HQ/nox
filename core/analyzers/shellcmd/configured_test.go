package shellcmd

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// A task runner runs the command its user configured through sh -c: the whole
// string is the command, and an argument vector would break the pipes and
// globs a configuration uses. That is still reported, as a value passed in
// whole may come from a request a file away, but rated medium. A command
// assembled by putting a value into a constant program, at the call or where
// the variable is bound above, stays high (#1310).
func TestConfiguredCommandIsRatedBelowHigh(t *testing.T) {
	cases := []struct {
		name, path, src string
		want            findings.Severity
	}{
		// ---- passed through whole: medium ----
		{"go parameter", "internal/steps/shell.go", "func (s *Shell) Run(ctx context.Context, command string) error {\n\tc := exec.CommandContext(ctx, \"sh\", \"-c\", command)\n", findings.SeverityMedium},
		{"go struct field", "internal/steps/agent.go", "c := exec.CommandContext(ctx, \"sh\", \"-c\", step.Agent.Command)\n", findings.SeverityMedium},
		{"go map lookup", "internal/cli/watch.go", "c := exec.Command(\"sh\", \"-c\", cfg.Commands[name])\n", findings.SeverityMedium},
		{"go bound from a field", "internal/steps/shell.go", "command := step.Commands[i]\nc := exec.Command(\"sh\", \"-c\", command)\n", findings.SeverityMedium},
		{"py config lookup", "runner/task.py", "cmd = config.get(\"command\")\nsubprocess.run(cmd, shell=True)\n", findings.SeverityMedium},
		{"js field", "lib/runner.js", "exec(task.command, cb);\n", findings.SeverityMedium},
		// ---- assembled: high ----
		{"go concatenation inline", "internal/a.go", "c := exec.Command(\"sh\", \"-c\", \"tar czf \"+out)\n", findings.SeverityHigh},
		{"go concatenation above", "internal/a.go", "cmd := \"tar czf \" + out\nc := exec.Command(\"sh\", \"-c\", cmd)\n", findings.SeverityHigh},
		{"go joined above", "internal/a.go", "cmd := strings.Join([]string{\"soffice\", name}, \" \")\nc := exec.Command(\"sh\", \"-c\", cmd)\n", findings.SeverityHigh},
		{"go a getter with a value appended", "internal/a.go", "c := exec.Command(\"sh\", \"-c\", cfg.Get(\"cmd\")+arg)\n", findings.SeverityHigh},
		{"py bound twice, last assembled", "app/a.py", "cmd = config.get(\"command\")\ncmd = cmd + ' ' + arg\nos.system(cmd)\n", findings.SeverityHigh},
		{"php variable from a config array", "a.php", "<?php\n$cmd = $config['build'];\nshell_exec($cmd);\n", findings.SeverityMedium},
		{"go appended above", "internal/a.go", "cmd := base\ncmd += \" \" + arg\nc := exec.Command(\"sh\", \"-c\", cmd)\n", findings.SeverityHigh},
		{"go a field assembled above", "internal/a.go", "cmd := cfg.Command + \" \" + arg\nc := exec.Command(\"sh\", \"-c\", cmd)\n", findings.SeverityHigh},
		{"py appended a name above", "app/a.py", "cmd = base\ncmd += extra\nos.system(cmd)\n", findings.SeverityHigh},
		{"py concatenation above", "app/a.py", "cmd = 'ping ' + host\nos.system(cmd)\n", findings.SeverityHigh},
		{"py f-string above", "app/a.py", "cmd = f\"convert {src} {dst}\"\nos.system(cmd)\n", findings.SeverityHigh},
		{"py percent above", "app/a.py", "cmd = 'ping %s' % host\nos.system(cmd)\n", findings.SeverityHigh},
		{"py format above", "app/a.py", "cmd = 'ping {}'.format(host)\nos.system(cmd)\n", findings.SeverityHigh},
		{"js template above", "lib/a.js", "const cmd = `gzip ${p}`;\nexec(cmd);\n", findings.SeverityHigh},
		{"js field assembled above", "lib/a.js", "task.command = 'make ' + target;\nexec(task.command);\n", findings.SeverityHigh},
		// ---- a request value passed whole: high ----
		{"py the request path", "dsvpwa/handlers.py", "content = subprocess.check_output(\n    self.path[1:],\n    shell=True,\n)\n", findings.SeverityHigh},
		{"js a query parameter", "lib/a.js", "exec(req.query.cmd, cb);\n", findings.SeverityHigh},
		{"py bound from request args", "app/a.py", "cmd = request.args.get('cmd')\nos.system(cmd)\n", findings.SeverityHigh},
		{"go a form value", "internal/a.go", "c := exec.Command(\"sh\", \"-c\", r.FormValue(\"cmd\"))\n", findings.SeverityHigh},
		{"go gin query bound above", "internal/a.go", "cmd := c.Query(\"cmd\")\nout := exec.Command(\"sh\", \"-c\", cmd)\n", findings.SeverityHigh},
		{"php a GET parameter", "a.php", "<?php\n$out = shell_exec($_GET['cmd']);\n", findings.SeverityHigh},
		{"js template inline", "lib/a.js", "execSync(`pandoc ${src} -o ${out}`);\n", findings.SeverityHigh},
		{"php concatenation inline", "a.php", "<?php\n$out = shell_exec('ping ' . $host);\n", findings.SeverityHigh},
		{"ruby interpolation inline", "a.rb", "system(\"convert #{params[:file]} out.png\")\n", findings.SeverityHigh},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := ScanFile(c.path, lexctx.LangFromPath(c.path), []byte(c.src))
			if len(fs) != 1 {
				t.Fatalf("reported %d findings, want one", len(fs))
			}
			if fs[0].Severity != c.want {
				t.Errorf("severity = %s, want %s (%s)", fs[0].Severity, c.want, fs[0].Message)
			}
		})
	}
}

// Go's CommandContext takes the context first: the command is the fourth
// argument, which the message quotes and the neutralizer reads, not "-c".
func TestCommandContextNamesTheCommand(t *testing.T) {
	fs := ScanFile("a.go", lexctx.LangGo, []byte("c := exec.CommandContext(ctx, \"sh\", \"-c\", \"tar czf \"+out)\n"))
	if len(fs) != 1 {
		t.Fatalf("reported %d findings, want one", len(fs))
	}
	if !strings.Contains(fs[0].Message, `"tar czf "+out`) {
		t.Errorf("message quotes the wrong argument: %s", fs[0].Message)
	}
	n := "n := strconv.Atoi(raw)\nc := exec.CommandContext(ctx, \"sh\", \"-c\", \"sleep \"+n)\n"
	if fs := ScanFile("a.go", lexctx.LangGo, []byte(n)); len(fs) != 0 {
		t.Errorf("a coerced value is neutralized: %v", fs[0].Message)
	}
}
