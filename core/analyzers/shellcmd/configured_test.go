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
		// ---- #1369 review: assembled over several lines, or bound by the framework ----
		{"java assembled on the next lines", "src/main/java/a/WebResource.java", "    String command =\n        \"convert -resize \" + size\n        + \" \" + input + \" \" + output;\n    Process p = Runtime.getRuntime().exec(command);\n", findings.SeverityHigh},
		{"js assembled on the next line", "lib/a.js", "const cmd =\n  `gzip ${p}`;\nexec(cmd);\n", findings.SeverityHigh},
		{"java declared, bound later in pieces", "src/main/java/a/A.java", "String command;\nif (fast) { command = base + \" -q\"; } else { command = base; }\nRuntime.getRuntime().exec(command);\n", findings.SeverityHigh},
		{"kotlin @RequestHeader parameter", "src/main/kotlin/a/Controllers.kt", "@GetMapping(\"/render\")\nfun render(@RequestHeader(\"X-Render-Tool\") tool: String): String {\n    val p = Runtime.getRuntime().exec(tool)\n    return \"ok\"\n}\n", findings.SeverityHigh},
		{"spring @RequestParam parameter", "src/main/java/a/A.java", "@PostMapping(\"/run\")\npublic String run(@RequestParam(\"cmd\") String cmd) {\n    new ProcessBuilder(\"sh\", \"-c\", cmd).start();\n    return \"ok\";\n}\n", findings.SeverityHigh},
		{"jax-rs @QueryParam parameter", "src/main/java/a/A.java", "@GET\npublic String run(@QueryParam(\"cmd\") String cmd) {\n    Runtime.getRuntime().exec(cmd);\n    return \"ok\";\n}\n", findings.SeverityHigh},
		{"fastapi route parameter", "app/main.py", "@app.get(\"/run\")\ndef run(cmd: str):\n    os.system(cmd)\n", findings.SeverityHigh},
		{"fastapi Query parameter", "app/main.py", "@router.post(\"/run\")\nasync def run(cmd: str = Query(...)):\n    subprocess.run(cmd, shell=True)\n", findings.SeverityHigh},
		{"flask route variable", "app/views.py", "@app.route(\"/run/<cmd>\")\ndef run(cmd):\n    return os.popen(cmd).read()\n", findings.SeverityHigh},
		{"express destructured query", "lib/routes.js", "app.get('/run', (req, res) => {\n  const { cmd } = req.query;\n  exec(cmd, cb);\n});\n", findings.SeverityHigh},
		{"tornado get_argument", "app/handlers.py", "cmd = self.get_argument('cmd')\nos.system(cmd)\n", findings.SeverityHigh},
		{"tornado get_query_argument inline", "app/handlers.py", "subprocess.call(self.get_query_argument('cmd'), shell=True)\n", findings.SeverityHigh},
		{"a parameters map", "src/main/java/a/A.java", "Runtime.getRuntime().exec(parameters[\"cmd\"]);\n", findings.SeverityHigh},
		{"py operator at the end of the line", "app/a.py", "cmd = base + \\\n    ' -x ' + arg\nos.system(cmd)\n", findings.SeverityHigh},
		{"go operator at the start of the next line", "internal/a.go", "cmd := base\n\t+ \" -x \" + arg\nc := exec.Command(\"sh\", \"-c\", cmd)\n", findings.SeverityHigh},
		{"go declared, filled by Sscan", "internal/a.go", "var command string\nfmt.Sscan(line, &command)\nc := exec.Command(\"sh\", \"-c\", command)\n", findings.SeverityHigh},
		// ---- #1371: a field of a request-bound value, a re-bound route parameter ----
		{"spring @RequestBody field", "src/main/java/a/A.java", "@PostMapping(\"/jobs\")\npublic String run(@RequestBody Job job) {\n    Runtime.getRuntime().exec(job.command);\n    return \"ok\";\n}\n", findings.SeverityHigh},
		{"spring @RequestBody getter", "src/main/java/a/A.java", "@PostMapping(\"/jobs\")\npublic String run(@RequestBody Job job) {\n    new ProcessBuilder(\"sh\", \"-c\", job.getCommand()).start();\n    return \"ok\";\n}\n", findings.SeverityHigh},
		// a FastAPI dependency is server-side configuration, not the request
		{"fastapi Depends parameter field", "app/main.py", "@app.post(\"/build\")\ndef build(settings: Settings = Depends(get_settings)):\n    subprocess.run(settings.build_cmd, shell=True)\n", findings.SeverityMedium},
		{"fastapi Depends parameter, annotated", "app/main.py", "@app.post(\"/build\")\ndef build(settings: Annotated[Settings, Depends(get_settings)]):\n    subprocess.run(settings.build_cmd, shell=True)\n", findings.SeverityMedium},
		{"fastapi Security parameter", "app/main.py", "@app.post(\"/build\")\nasync def build(user: User = Security(current_user, scopes=[\"admin\"])):\n    subprocess.run(user.shell, shell=True)\n", findings.SeverityMedium},
		{"fastapi Depends beside a request parameter", "app/main.py", "@app.post(\"/run\")\ndef run(cmd: str, settings: Settings = Depends(get_settings)):\n    subprocess.run(cmd, shell=True)\n", findings.SeverityHigh},
		{"fastapi multi-line signature, Depends", "app/main.py", "@app.post(\"/build\")\ndef build(\n    job: Job,\n    settings: Settings = Depends(get_settings),\n):\n    subprocess.run(settings.build_cmd, shell=True)\n", findings.SeverityMedium},
		{"fastapi multi-line signature, the body field", "app/main.py", "@app.post(\"/build\")\ndef build(\n    job: Job,\n    settings: Settings = Depends(get_settings),\n):\n    subprocess.run(job.command, shell=True)\n", findings.SeverityHigh},
		{"route star parameter", "app/views.py", "@app.route(\"/run\")\ndef run(*cmds):\n    os.system(cmds)\n", findings.SeverityHigh},
		{"fastapi body-model field", "app/main.py", "@app.post(\"/jobs\")\ndef run(job: Job):\n    subprocess.run(job.command, shell=True)\n", findings.SeverityHigh},
		{"flask route parameter re-bound", "app/views.py", "@app.route(\"/run/<cmd>\")\ndef run(cmd):\n    c = cmd\n    os.system(c)\n", findings.SeverityHigh},
		{"java bound on the next line", "src/main/java/a/A.java", "String command =\n    base;\nRuntime.getRuntime().exec(command);\n", findings.SeverityHigh},
		// ---- still medium: a helper's parameter, a method with no request binding ----
		{"a field of a helper's parameter", "src/main/java/a/Runner.java", "public void run(Job job) throws IOException {\n    Runtime.getRuntime().exec(job.command);\n}\n", findings.SeverityMedium},
		{"flask handler running a configured command", "app/views.py", "@app.route(\"/deploy\")\ndef deploy():\n    cmd = settings.deploy_command\n    os.system(cmd)\n", findings.SeverityMedium},
		{"python helper after a route", "app/views.py", "@app.route(\"/x\")\ndef x():\n    return \"ok\"\ndef command_out(command):\n    os.system(command)\n", findings.SeverityMedium},
		{"python helper parameter", "introduction/mitre.py", "def command_out(command):\n    process = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE)\n", findings.SeverityMedium},
		{"java helper parameter", "src/main/java/a/Runner.java", "public void run(String command) throws IOException {\n    Runtime.getRuntime().exec(command);\n}\n", findings.SeverityMedium},
		{"js helper destructures its options", "lib/runner.js", "function run(opts) {\n  const { command } = opts;\n  exec(command, cb);\n}\n", findings.SeverityMedium},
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
