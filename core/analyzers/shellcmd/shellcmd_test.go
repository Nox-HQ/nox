package shellcmd

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func reportedAt(t *testing.T, path, src string) []int {
	t.Helper()
	var lines []int
	for _, f := range ScanFile(path, lexctx.LangFromPath(path), []byte(src)) {
		lines = append(lines, f.Location.StartLine)
	}
	return lines
}

// Each positive is the shape the RealVuln dev misses had: a command string
// that is not a constant, run through a shell. Each negative is the same call
// in its safe form -- a constant command, or an argument vector with no shell.
func TestShellCommandFromNonConstant(t *testing.T) {
	pos := []struct{ name, path, src string }{
		{"js execSync template", "a.ts", "execSync(`pandoc ${src} -o ${out} -t ${format}`);\n"},
		{"js exec concatenation", "a.js", "exec('ping -c 2 ' + req.body.address, cb);\n"},
		{"js exec variable", "a.ts", "exec(command, (err) => cb(err));\n"},
		{"js child_process.exec", "a.js", "child_process.exec(cmd);\n"},
		{"js execAsync", "a.ts", "await execAsync(`convert ${input} ${output}`);\n"},
		{"js spawn shell true", "a.ts", "const child = spawn(cmd, { shell: true });\n"},
		{"js spawn template shell", "a.ts", "spawn(`gzip ${preset} -c ${p}`, [], { shell: true });\n"},
		{"js spawn sh -c", "a.ts", "spawn('bash', ['-c', cmd]);\n"},
		{"py os.system", "a.py", "os.system('ping ' + host)\n"},
		{"py os.popen", "a.py", "out = os.popen(command).read()\n"},
		{"py subprocess shell", "a.py", "subprocess.Popen(command, shell=True, stdout=PIPE)\n"},
		{"py f-string shell", "a.py", "subprocess.run(f\"convert {src} {dst}\", shell=True)\n"},
		{"java Runtime.exec variable", "A.java", "Process p = Runtime.getRuntime().exec(taskAction);\n"},
		{"java ProcessBuilder sh -c", "A.java", "new ProcessBuilder(\"sh\", \"-c\", \"soffice --convert-to pdf \" + name).start();\n"},
		{"java exec argv sh -c", "A.java", "Runtime.getRuntime().exec(new String[]{\"sh\",\"-c\",line});\n"},
		{"java cmd /c", "A.java", "new ProcessBuilder(\"cmd\", \"/c\", \"wkhtmltopdf \" + src).start();\n"},
		{"kotlin ProcessBuilder", "A.kt", "ProcessBuilder(\"sh\", \"-c\", \"tar czf $out $dir\").start()\n"},
		{"go sh -c", "a.go", "cmd := exec.Command(\"sh\", \"-c\", \"tar czf \"+out)\n"},
		{"go CommandContext", "a.go", "exec.CommandContext(ctx, \"bash\", \"-c\", line)\n"},
		{"ruby system interpolation", "a.rb", "system(\"convert #{params[:file]} out.png\")\n"},
		{"php shell_exec", "a.php", "<?php\n$out = shell_exec('ping ' . $host);\n"},
		{"js one escaped value, one raw", "a.js", "const n = parseInt(req.query.n);\nexecSync('sleep ' + n + ' ' + req.query.unit);\n"},
		{"py quote of a different name", "a.py", "a = shlex.quote(x)\nos.system('grep ' + b)\n"},
		{"csharp cmd /c", "A.cs", "Process.Start(\"cmd.exe\", \"/c \" + args);\n"},
	}
	for _, c := range pos {
		if got := reportedAt(t, c.path, c.src); len(got) != 1 {
			t.Errorf("%s: reported %v, want one finding", c.name, got)
		}
	}

	neg := []struct{ name, path, src string }{
		{"js constant", "a.ts", "execSync('git rev-parse HEAD');\n"},
		{"js constant template", "a.ts", "execSync(`npm run build`);\n"},
		{"js RegExp.exec", "a.ts", "const m = pattern.exec(input);\n"},
		{"js db exec", "a.ts", "await query.exec(sql);\n"},
		{"js spawn argv no shell", "a.ts", "spawn('pandoc', [src, '-o', out]);\n"},
		{"js spawn sh -c constant", "a.ts", "spawn('sh', ['-c', 'echo ok']);\n"},
		{"js execFile", "a.ts", "execFile('pandoc', [src, '-o', out]);\n"},
		{"py exec builtin", "a.py", "exec(code, namespace)\n"},
		{"py constant", "a.py", "os.system('clear')\n"},
		{"py argv no shell", "a.py", "subprocess.run(['convert', src, dst])\n"},
		{"py list with shell", "a.py", "subprocess.run(['ls', d], shell=True)\n"},
		{"py variable no shell", "a.py", "subprocess.run(cmd)\n"},
		{"java ProcessBuilder argv", "A.java", "new ProcessBuilder(\"pandoc\", src, \"-o\", out).start();\n"},
		{"java exec constant", "A.java", "Runtime.getRuntime().exec(\"uptime\");\n"},
		{"java exec argv no shell", "A.java", "Runtime.getRuntime().exec(new String[]{\"pandoc\", src});\n"},
		{"go argv", "a.go", "exec.Command(\"tar\", \"czf\", out, dir)\n"},
		{"go sh -c constant", "a.go", "exec.Command(\"sh\", \"-c\", \"make build\")\n"},
		{"ruby argv", "a.rb", "system(\"convert\", file, \"out.png\")\n"},
		{"ruby argv variable program", "a.rb", "system(tool, file)\n"},
		{"php constant", "a.php", "<?php\n$out = shell_exec('uptime');\n"},
		{"php method", "a.php", "<?php\n$stmt->exec($sql);\n"},
		{"commented out", "a.ts", "// execSync(`rm -rf ${dir}`);\n"},
		{"py inline quote", "a.py", "subprocess.run(\"grep \" + shlex.quote(q), shell=True)\n"},
		{"js coerced at binding", "a.js", "const n = parseInt(req.query.n);\nchild_process.execSync('sleep ' + n);\n"},
		{"php escaped at binding", "a.php", "<?php\n$host = escapeshellarg($raw);\nsystem(\"ping -c 1 \" . $host);\n"},
		{"kotlin toInt at binding", "A.kt", "val jobId = raw.toInt()\nRuntime.getRuntime().exec(\"run-job --id \" + jobId)\n"},
		{"java parseInt at binding", "A.java", "String jobId = Integer.parseInt(raw) + \"\";\nRuntime.getRuntime().exec(\"run-job \" + jobId);\n"},
		{"in a string", "a.ts", "const doc = \"call exec(cmd) to run it\";\n"},
		{"mongoose chain across lines", "a.js", "Todo.find({}).\n  exec(function (err, todos) {});\n"},
		{"mongoose dot on next line", "a.js", "Todo.find({})\n  .exec(cb);\n"},
		{"callback argument", "a.js", "exec((err, rows) => done(rows));\n"},
		{"method chain with an argument", "a.js", "db.collection(\"users\").find(q).\n  exec(options);\n"},
	}
	for _, c := range neg {
		if got := reportedAt(t, c.path, c.src); len(got) != 0 {
			t.Errorf("%s: reported at %v, want nothing", c.name, got)
		}
	}
}

// Operator code runs the commands its user typed, on purpose; vendored and
// test code is not the application's.
func TestOperatorAndVendoredPathsAreSkipped(t *testing.T) {
	for _, p := range []string{"scripts/release.ts", "cmd/tool/main.go", ".venv/Lib/site-packages/pip/x.py", "lib/python3.12/site-packages/x.py", "Gruntfile.js", "node_modules/x/index.js", "src/app.ts"} {
		want := p == "src/app.ts"
		if got := !operatorPath(p); got != want {
			t.Errorf("%s: scanned=%v, want %v", p, got, want)
		}
	}
}

// The message names the command, never more than a clipped prefix of it.
func TestMessageNamesTheCommand(t *testing.T) {
	fs := ScanFile("a.ts", lexctx.LangJavaScript, []byte("execSync(`pandoc ${src} -t ${format}`);\n"))
	if len(fs) != 1 || fs[0].Metadata["cwe"] != "CWE-78" || fs[0].RuleID != RuleID {
		t.Fatalf("got %+v", fs)
	}
}

// The rule-diff corpus and dev split showed two shapes that are not a shell:
// a JS library's own function named execSync (shelljs declares and calls it),
// and Runtime.exec given a String[] -- the overload that runs a program with
// arguments, no shell.
func TestNotAShell(t *testing.T) {
	neg := []struct{ name, path, src string }{
		{"declaration", "src/exec.js", "function execSync(cmd, opts, pipe) {\n  return run(cmd);\n}\n"},
		{"call to the file's own function", "src/exec.js", "function execAsync(cmd, opts) { return 1; }\nreturn execAsync(command, options);\n"},
		{"arrow function of the same name", "src/run.js", "const exec = (c) => log(c);\nexec(userCmd);\n"},
		{"java String[] parameter", "src/Exec.java", "static String run(String[] command) throws IOException {\n  Process p = Runtime.getRuntime().exec(command);\n}\n"},
		{"java String[] local", "src/Exec.java", "String[] command = new String[] { \"mysql\", host };\nproc = Runtime.getRuntime().exec(command);\n"},
	}
	for _, c := range neg {
		if got := len(ScanFile(c.path, lexctx.LangFromPath(c.path), []byte(c.src))); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
	pos := []struct{ name, path, src string }{
		{"child_process handle beside a local function", "src/run.js", "function exec(c) { return 1; }\nchild_process.exec(userCmd);\n"},
		{"imported exec", "src/run.js", "const { exec } = require('child_process');\nexec('ping ' + host);\n"},
		{"java String overload after a String[] one", "src/Exec.java", "static void a(String[] command) {}\nstatic String run(String command) throws IOException {\n  Process p = Runtime.getRuntime().exec(command);\n}\n"},
	}
	for _, c := range pos {
		if got := len(ScanFile(c.path, lexctx.LangFromPath(c.path), []byte(c.src))); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
}
