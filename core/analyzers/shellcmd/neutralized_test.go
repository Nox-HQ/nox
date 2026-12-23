package shellcmd

import (
	"strings"
	"testing"
	"time"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testtiming"
)

// A value counts as safe only if its nearest binding above, in the same
// function and at the same depth or further out, consists of conversions and
// constants. Everything else is reported (#1363).
func TestNeutralizedValues(t *testing.T) {
	goFn := func(body string) string {
		return "package a\n\nfunc f(name, x string) error {\n" + body + "\treturn c.Run()\n}\n"
	}
	for _, tc := range []struct {
		name, path, src string
		reported        bool
	}{
		// A conversion is a call of that name, not letters inside another one.
		{"go Sprintf", "a.go", goFn("\tcmd := fmt.Sprintf(\"soffice %s\", name)\n\tc := exec.Command(\"sh\", \"-c\", cmd)\n"), true},
		{"go Sprint", "a.go", goFn("\tcmd := fmt.Sprint(\"soffice \", name)\n\tc := exec.Command(\"sh\", \"-c\", cmd)\n"), true},
		{"go Sprintln", "a.go", goFn("\tcmd := fmt.Sprintln(\"soffice \", name)\n\tc := exec.Command(\"sh\", \"-c\", cmd)\n"), true},
		{"py comment", "a.py", "def a(host):\n    cmd = 'ping ' + host  # print it, int(host)\n    os.system(cmd)\n", true},
		{"py string", "a.py", "def a(host):\n    cmd = 'echo int(5) ' + host\n    os.system(cmd)\n", true},
		{"py longer name", "a.py", "def a(hostname_or_point):\n    cmd = 'ping ' + hostname_or_point\n    os.system(cmd)\n", true},
		{"py function named like one", "a.py", "def a(host):\n    cmd = blueprint(host)\n    os.system(cmd)\n", true},
		// Another function's conversion.
		{"py function above", "a.py", "def a(x):\n    n = int(x)\n    os.system('kill ' + str(n))\n\ndef b(n):\n    os.system('kill ' + n)\n", true},
		{"go function above", "a.go", "package a\n\nfunc a(x string) {\n\tn := strconv.Itoa(int(x))\n\tuse(n)\n}\n\nfunc b(n string) {\n\tc := exec.Command(\"sh\", \"-c\", \"kill \"+n)\n\tc.Run()\n}\n", true},
		{"js one-line function above", "a.js", "function a(x) { n = parseInt(x) }\nexecSync('kill ' + n)\n", true},
		{"js callback parameter", "a.js", "const n = parseInt(x)\nids.forEach((n) => {\n  execSync('kill ' + n)\n})\n", true},
		{"java method above", "A.java", "class A {\n  void a(String x) {\n    String n = Integer.parseInt(x) + \"\";\n  }\n  void b(String n) {\n    Runtime.getRuntime().exec(\"kill \" + n);\n  }\n}\n", true},
		{"csharp method above, brace below", "A.cs", "class A {\n  void A1(string x)\n  {\n    var n = int.Parse(x);\n  }\n  void B(string n)\n  {\n    Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n);\n  }\n}\n", true},
		// The nearest binding decides.
		{"py bound again", "a.py", "def a(x):\n    n = int(x)\n    n = x\n    os.system('kill ' + n)\n", true},
		{"py appended to", "a.py", "def a(x, host):\n    cmd = 'ping -c ' + str(int(x))\n    cmd += host\n    os.system(cmd)\n", true},
		{"py converted value appended to a raw one", "a.py", "def a(x, host):\n    cmd = 'ping ' + host + ' -c '\n    cmd += str(int(x))\n    os.system(cmd)\n", true},
		{"py constant", "a.py", "def a():\n    sig = 'TERM'\n    os.system('kill -' + sig)\n", true},
		{"php appended to", "a.php", "<?php\nfunction a($x, $host) {\n  $cmd = 'ping -c ' . intval($x);\n  $cmd .= $host;\n  system($cmd);\n}\n", true},
		{"py bound again on the same line", "a.py", "def a(x):\n    n = int(x); n = x\n    os.system('kill ' + n)\n", true},
		{"py bound before the call on its line", "a.py", "def a(x):\n    n = int(x)\n    n = x; os.system('kill ' + n)\n", true},
		{"py bound again later in the loop", "a.py", "def a(x, rest):\n    n = int(x)\n    while n:\n        os.system('kill ' + n)\n        n = rest.pop()\n", true},
		{"py converted, then the other way", "a.py", "def a(x):\n    n = x\n    n = int(x)\n    os.system('kill ' + str(n))\n", false},
		{"js one-line callback parameter", "a.js", "const n = parseInt(x)\nids.forEach((n) => execSync('kill ' + n))\n", true},
		{"java field above the method", "A.java", "class A {\n  int n = Integer.parseInt(LIMIT);\n  void b(String n) {\n    Runtime.getRuntime().exec(\"kill \" + n);\n  }\n}\n", true},
		{"py function between, at the same depth", "a.py", "n = int(x)\ndef h():\n    pass\nos.system('kill ' + str(n))\n", false},
		{"py compared above", "a.py", "def a(x):\n    n = int(x)\n    if n == 0:\n        return\n    if n >= 9: return\n    os.system('kill ' + str(n))\n", false},
		{"py bound again after the loop", "a.py", "def a(x, y):\n    n = int(x)\n    for i in y:\n        os.system('kill ' + str(n))\n    n = y\n", false},
		{"py in a loop too long to read", "a.py", "def a(x, y):\n    n = int(x)\n    for i in y:\n        os.system('kill ' + str(n))\n" + strings.Repeat("        log(i)\n", 45), true},
		{"py bound too far above", "a.py", "def a(x):\n    n = int(x)\n" + strings.Repeat("    log(1)\n", 45) + "    os.system('kill ' + str(n))\n", true},
		{"py below a line too long to read", "a.py", "n = int(x)\nlog(" + strings.Repeat("1, ", 2000) + "1)\nos.system('kill ' + str(n))\n", true},
		{"js on a line too long to read", "a.js", "const n = parseInt(x); log(" + strings.Repeat("1, ", 2000) + "1); execSync('kill ' + n)\n", true},
		// Every value has to be converted.
		{"py one of two", "a.py", "def a(x, host):\n    cmd = 'ping -c ' + str(int(x)) + ' ' + host\n    os.system(cmd)\n", true},
		{"py one of two in an f-string", "a.py", "def a(x, host):\n    cmd = f'ping -c {int(x)} {host}'\n    os.system(cmd)\n", true},
		{"php one of two in a string", "a.php", "<?php\nfunction a($x, $host) {\n  $cmd = \"ping $host -c \" . intval($x);\n  system($cmd);\n}\n", true},
		{"py unknown call", "a.py", "def a(x):\n    cmd = 'ping -c ' + str(int(x)) + target()\n    os.system(cmd)\n", true},
		{"py converted, then handed on", "a.py", "def a(x):\n    os.system(build(int(x)))\n", true},
		{"py goes on below", "a.py", "def a(x, host):\n    cmd = 'ping -c ' + str(int(x)) + \\\n        host\n    os.system(cmd)\n", true},
		{"js goes on below", "a.js", "function a(x, host) {\n  const cmd = 'ping -c ' + parseInt(x)\n    + ' ' + host\n  execSync(cmd)\n}\n", true},
		{"js or, on the next line", "a.js", "function a(req) {\n  const n = parseInt(req.query.n)\n    || req.query.n\n  execSync('kill ' + n)\n}\n", true},
		{"js nullish, on the next line", "a.js", "function a(req) {\n  const n = parseInt(req.query.n)\n\n    ?? req.query.n\n  execSync('kill ' + n)\n}\n", true},
		{"js and, on the next line", "a.js", "function a(req) {\n  const n = parseInt(req.query.n)\n    && req.query.n\n  execSync('kill ' + n)\n}\n", true},
		{"js after a comment", "a.js", "function a(req) {\n  const n = parseInt(req.query.n) // or as it came\n    || req.query.n\n  execSync('kill ' + n)\n}\n", true},
		{"ruby or, on the next line", "a.rb", "def a(x)\n  n = Integer(x)\n    or x\n  system('kill ' + n)\nend\n", true},
		{"py choice in an open bracket", "a.py", "def a(x, host, ok):\n    cmd = (str(int(x))\n           if ok else host)\n    os.system(cmd)\n", true},
		{"py or in an open bracket", "a.py", "def a(x):\n    cmd = (str(int(x))\n           or x)\n    os.system(cmd)\n", true},
		{"py whole in brackets", "a.py", "def a(x):\n    cmd = (str(int(x)))\n    if x:\n        log(1)\n    os.system(cmd)\n", false},
		// A conversion that may not run.
		{"py in a branch", "a.py", "def a(n, ok):\n    if ok:\n        n = int(n)\n    os.system('kill ' + n)\n", true},
		{"py in a branch on one line", "a.py", "def a(n, ok):\n    if ok: n = int(n)\n    os.system('kill ' + n)\n", true},
		{"js in a branch on one line", "a.js", "function a(n, ok) {\n  if (ok) n = parseInt(n)\n  execSync('kill ' + n)\n}\n", true},
		{"js in an else on one line", "a.js", "function a(n, ok) {\n  if (ok) log(n)\n  else n = parseInt(n)\n  execSync('kill ' + n)\n}\n", true},
		{"js inside an expression", "a.js", "function a(n, ok) {\n  ok && (n = parseInt(n))\n  execSync('kill ' + n)\n}\n", true},
		{"py the other branch", "a.py", "def a(n, ok):\n    if ok:\n        n = int(n)\n    else:\n        os.system('kill ' + n)\n", true},
		{"ruby with a trailing condition", "a.rb", "def a(n, ok)\n  n = Integer(n) if ok\n  system('kill ' + n)\nend\n", true},
		{"py call in the same branch", "a.py", "def a(n, ok):\n    if ok:\n        n = int(n)\n        os.system('kill ' + str(n))\n", false},
		{"py call deeper than the conversion", "a.py", "def a(n, ok):\n    n = int(n)\n    if ok:\n        for i in range(3):\n            os.system('kill ' + str(n))\n", false},
		// A block header binds the name again, without a "=".
		{"py loop over raw values", "a.py", "def a(x, hosts):\n    n = int(x)\n    for n in hosts:\n        os.system('kill ' + n)\n", true},
		{"py after a loop over raw values", "a.py", "def a(x, hosts):\n    n = int(x)\n    for n in hosts:\n        log(1)\n    os.system('kill ' + n)\n", true},
		{"py loop on the call's line", "a.py", "def a(x, hosts):\n    n = int(x)\n    for n in hosts: os.system('kill ' + n)\n", true},
		{"py with", "a.py", "def a(x):\n    n = int(x)\n    with open(x) as n:\n        os.system('kill ' + n)\n", true},
		{"py except", "a.py", "def a(x):\n    n = int(x)\n    try:\n        b()\n    except E as n:\n        os.system('kill ' + n)\n", true},
		{"php foreach", "a.php", "<?php\nfunction a($x, $hosts) {\n  $n = intval($x);\n  foreach ($hosts as $n) {\n    system('kill ' . $n);\n  }\n}\n", true},
		{"ruby each", "a.rb", "def a(x, hosts)\n  n = x.to_i\n  hosts.each do |i, n|\n    system('kill ' + n)\n  end\nend\n", true},
		{"js for of", "a.js", "function a(x, hosts) {\n  let n = parseInt(x)\n  for (n of hosts) {\n    execSync('kill ' + n)\n  }\n}\n", true},
		{"py loop over something else", "a.py", "def a(x, names):\n    n = int(x)\n    for name in names:\n        os.system('kill ' + str(n))\n", false},
		// What reads as a conversion or a value depends on the language.
		{"php dot joins strings", "a.php", "<?php\nfunction a($n) {\n  system('kill ' . (int)$n.get_host());\n}\n", true},
		{"php cast of a field", "a.php", "<?php\nfunction a($n) {\n  system('kill ' . (int)$n->id);\n}\n", false},
		{"php dot and a Ruby conversion", "a.php", "<?php\nfunction a($n) {\n  system('kill ' . $n.to_i);\n}\n", true},
		{"js Ruby conversion", "a.js", "function a(n) {\n  execSync('kill ' + n.to_i)\n}\n", true},
		{"js names with a dollar", "a.js", "function a($host, x) {\n  const host = parseInt(x)\n  execSync('kill ' + $host)\n}\n", true},
		{"js converted name with a dollar", "a.js", "function a(x) {\n  const $n = parseInt(x)\n  execSync(`kill ${$n}`)\n}\n", false},
		{"js name inside one with a dollar", "a.js", "function a(host, x) {\n  const $host = parseInt(x)\n  execSync('kill ' + host)\n}\n", true},
		{"ruby field and local", "a.rb", "def a(x)\n  n = x.to_i\n  system('kill ' + @n)\nend\n", true},
		{"py shell variable in the text", "a.py", "def a(x):\n    n = int(x)\n    os.system('echo $HOME ${USER} ' + str(n))\n", false},
		{"js shell variable in the text", "a.js", "function a(x) {\n  const n = parseInt(x)\n  execSync('echo $HOME ' + n)\n}\n", false},
		{"csharp verbatim interpolated", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", @$\"kill {n}\");\n  }\n}\n", false},
		{"csharp verbatim interpolated, one raw", "a.cs", "class A {\n  void B(string x, string s) {\n    var n = int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", @$\"kill {n} {s}\");\n  }\n}\n", true},
		{"java cast", "A.java", "class A {\n  void a(double x) {\n    int n = (int) x;\n    Runtime.getRuntime().exec(\"kill \" + n);\n  }\n}\n", false},
		{"csharp cast", "a.cs", "class A {\n  void B(double x) {\n    var n = (int) x;\n    Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n);\n  }\n}\n", false},
		{"csharp braces as text", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", \"awk {print} \" + n);\n  }\n}\n", false},
		{"csharp interpolated verbatim, one raw", "a.cs", "class A {\n  void B(string x, string s) {\n    var n = int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", $@\"kill {n} {s}\");\n  }\n}\n", true},
		{"kotlin dollar as text", "A.kt", "fun a(raw: String) {\n    val id = raw.toInt()\n    Runtime.getRuntime().exec(\"cost 5$ \" + id)\n}\n", false},
		{"js passed on before the call", "a.js", "function a(x) {\n  const n = parseInt(x)\n  log(n); execSync('kill ' + n)\n}\n", false},
		// Real conversions stay quiet.
		{"py int", "a.py", "def a(x):\n    n = int(x)\n    os.system('kill ' + str(n))\n", false},
		{"py f-string", "a.py", "def a(x):\n    n = int(x)\n    os.system(f'kill {n}')\n", false},
		{"py whole command", "a.py", "def a(x):\n    cmd = 'kill ' + str(int(x))\n    os.system(cmd)\n", false},
		{"py whole command quoted", "a.py", "def a(x, y):\n    cmd = f'grep {shlex.quote(x)} {shlex.quote(y.path)}'\n    os.system(cmd)\n", false},
		{"py with a type", "a.py", "def a(x):\n    n: int = int(x)\n    os.system('kill ' + str(n))\n", false},
		{"go Atoi", "a.go", goFn("\tn, err := strconv.Atoi(x)\n\tif err != nil {\n\t\treturn err\n\t}\n\tc := exec.Command(\"sh\", \"-c\", \"sleep \"+strconv.Itoa(n))\n"), false},
		{"java parseInt", "A.java", "class A {\n  void a(String x) {\n    int n = Integer.parseInt(x.trim());\n    Runtime.getRuntime().exec(\"kill \" + n);\n  }\n}\n", false},
		{"kotlin toInt", "A.kt", "fun a(raw: String) {\n    val id = raw.trim().toInt()\n    Runtime.getRuntime().exec(\"job $id\")\n}\n", false},
		{"csharp int.Parse", "A.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n);\n  }\n}\n", false},
		{"php intval", "a.php", "<?php\nfunction a($x) {\n  $n = intval($x);\n  system(\"kill $n\");\n}\n", false},
		{"php cast", "a.php", "<?php\nfunction a($x) {\n  $n = (int) $_GET['n'];\n  system(\"kill {$n}\");\n}\n", false},
		{"ruby to_i", "a.rb", "def a(x)\n  n = params[:n].to_i\n  system(\"kill #{n}\")\nend\n", false},
		{"csharp interpolated", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", $\"kill {n}\");\n  }\n}\n", false},
		{"csharp interpolated, one raw", "a.cs", "class A {\n  void B(string x, string s) {\n    var n = int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", $\"kill {n} {s}\");\n  }\n}\n", true},
		{"kotlin interpolated, one raw", "A.kt", "fun a(raw: String, s: String) {\n    val id = raw.toInt()\n    Runtime.getRuntime().exec(\"job ${id} ${s}\")\n}\n", true},
		{"kotlin raw in the string, converted beside it", "A.kt", "fun a(raw: String, s: String) {\n    val cmd = \"job $s \" + raw.toInt()\n    Runtime.getRuntime().exec(cmd)\n}\n", true},
		{"kotlin field in the string", "A.kt", "fun a(raw: String, s: Job) {\n    val cmd = \"job ${s.name} \" + raw.toInt()\n    Runtime.getRuntime().exec(cmd)\n}\n", true},
		{"csharp raw in the string, converted beside it", "a.cs", "class A {\n  void B(string x, string s) {\n    var cmd = $\"kill {s} \" + int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", cmd);\n  }\n}\n", true},
		{"csharp with a format", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", $\"kill {n:D4}\");\n  }\n}\n", false},
		{"python braces and dollars as text", "a.py", "def a(x):\n    n = int(x)\n    os.system('awk {print} $5 ' + str(n))\n", false},
		{"ruby interpolated, one raw", "a.rb", "def a(x, s)\n  n = x.to_i\n  system(\"kill #{n} #{s}\")\nend\n", true},
		{"php interpolated, one raw", "a.php", "<?php\nfunction a($x, $s) {\n  $n = intval($x);\n  system(\"kill $n $s\");\n}\n", true},
		{"js template", "a.js", "function a(req) {\n  const n = Number(req.query.n)\n  execSync(`kill ${n}`)\n}\n", false},
		{"js inline", "a.js", "function a(req) {\n  execSync(`kill ${parseInt(req.query.n, 10)}`)\n}\n", false},
		{"js inline, one raw", "a.js", "function a(req) {\n  execSync(`kill ${parseInt(req.query.n, 10)} ${req.query.sig}`)\n}\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src))
			if (len(got) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v\n%s", len(got) > 0, tc.reported, tc.src)
			}
		})
	}
}

// Every call looks back for its values, over lines and over one long line.
func TestNeutralizedTiming(t *testing.T) {
	for name, tc := range map[string]struct{ head, unit string }{
		"lines":          {"def a(x):\n", "    n = int(x)\n    os.system('kill ' + str(n))\n"},
		"calls in a row": {"def a(x):\n    n = int(x)\n", "    os.system('kill ' + str(n))\n"},
		"loops":          {"def a(x):\n    n = int(x)\n", "    for i in x:\n        os.system('kill ' + n)\n"},
		"one long line":  {"n = int(x)\n", "os.system('kill ' + n); "},
		"long value":     {"n = ", "int(x) + "},
		"loops in a row": {"n = int(x)\n", "while n: os.system('kill ' + n); "},
		"brackets":       {"def a(x):\n    n = int(x)\n", "    f([n, (n, [n, (n\n    while n: os.system('kill ' + n)\n"},
	} {
		t.Run(name, func(t *testing.T) {
			testtiming.Growth{Small: 30_000, Large: 120_000, MaxRatio: 8, Floor: time.Second}.Check(t, func(size int) time.Duration {
				src := []byte(tc.head + strings.Repeat(tc.unit, size/len(tc.unit)))
				start := time.Now()
				ScanFile("a.py", lexctx.LangPython, src)
				return time.Since(start)
			})
		})
	}
}

// A conversion outside a function says nothing about a parameter of the same
// name, so the search for a binding stops at the function's header, however it
// is written. It goes on only past a block that plainly is no function.
func TestNeutralizedStopsAtAFunction(t *testing.T) {
	js := func(header string) string {
		return "const n = parseInt(x);\nclass A {\n  " + header + "\n    execSync('kill ' + n);\n  }\n}\n"
	}
	object := func(header string) string {
		return "const n = parseInt(x);\nmodule.exports = {\n  " + header + "\n    execSync('kill ' + n);\n  },\n};\n"
	}
	inside := func(header string) string {
		return "function a(x) {\n  const n = parseInt(x);\n  " + header + "\n    execSync('kill ' + n);\n  }\n}\n"
	}
	cs := func(header string) string {
		return "class A\n{\n    static int n = int.Parse(X);\n    " + header + "\n    {\n        Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n);\n    }\n}\n"
	}
	for _, tc := range []struct {
		name, path, src string
		reported        bool
	}{
		{"method", "a.js", js("run(n) {"), true},
		{"method on one line", "a.js", "const n = parseInt(x);\nclass A {\n  run(n) { execSync('kill ' + n) }\n}\n", true},
		{"typed method", "a.ts", js("run(n: string): void {"), true},
		{"method returning an object type", "a.ts", js("run(n: string): { ok: boolean } {"), true},
		{"generic method", "a.ts", js("run<T>(n: T) {"), true},
		{"async method", "a.js", js("async run(n) {"), true},
		{"static method", "a.js", js("static run(n) {"), true},
		{"constructor", "a.js", js("constructor(n) {"), true},
		{"setter", "a.js", js("set pid(n) {"), true},
		{"private method", "a.js", js("#run(n) {"), true},
		{"generator", "a.js", js("*run(n) {"), true},
		{"computed name", "a.js", js("[key](n) {"), true},
		{"quoted name", "a.js", js("'run it'(n) {"), true},
		{"default value with a call", "a.js", js("run(n, o = opts()) {"), true},
		{"destructured", "a.js", js("run({ n }) {"), true},
		{"method of an object", "a.js", "const n = parseInt(x);\nmodule.exports = {\n  run(n) {\n    execSync('kill ' + n);\n  },\n};\n", true},
		{"parameters over lines", "a.js", js("run(\n    n,\n  ) {"), true},
		{"parameters over lines, brace behind the last", "a.js", js("run(o,\n      n) {"), true},
		{"not indented", "a.js", "const n = parseInt(x);\nfunction run(n) {\nexecSync('kill ' + n);\n}\n", true},
		{"brace on its own line", "a.js", js("run(n)\n  {"), true},
		{"csharp method", "a.cs", cs("void B(string n)"), true},
		{"csharp method, parameters over lines", "a.cs", cs("void B(string o,\n           string n)"), true},
		{"csharp constructor", "a.cs", cs("A(string n)"), true},
		{"java constructor", "A.java", "class A {\n  static int n = Integer.parseInt(X);\n  A(String n) {\n    Runtime.getRuntime().exec(\"kill \" + n);\n  }\n}\n", true},
		{"method on one line in an object", "a.js", "const n = parseInt(x);\nmodule.exports = {\n  run(n) { execSync('kill ' + n) },\n};\n", true},
		{"callback, not indented", "a.js", "function a(x) {\nconst n = parseInt(x);\nhosts.forEach(function (n) {\nexecSync('kill ' + n);\n});\n}\n", true},
		{"converted in a block that has ended", "a.js", "function a(x) {\nlet n = x;\nif (ok) {\nn = parseInt(x);\n}\nexecSync('kill ' + n);\n}\n", true},
		{"method named lock", "a.js", object("lock(n) {"), true},
		{"method named select", "a.js", object("select(n) {"), true},
		{"method named when", "a.js", object("when(n) {"), true},
		{"method named begin", "a.js", object("begin(n) {"), true},
		{"method named loop", "a.js", object("loop(n) {"), true},
		{"method named until", "a.js", object("until(n) {"), true},
		{"method named foreach", "a.js", object("foreach(n) {"), true},
		{"method named synchronized", "a.js", object("synchronized(n) {"), true},
		{"method named do", "a.js", object("do(n) {"), true},
		{"method named try", "a.js", object("try(n) {"), true},
		{"method named default", "a.js", object("default(n) {"), true},
		{"typed method named lock", "a.ts", object("lock(n: string): void {"), true},
		{"default value that maps", "a.js", js("run(n, o = xs.map(f)) {"), true},
		{"java default method", "A.java", "interface A {\n  int n = Integer.parseInt(X);\n  default void run(String n) {\n    Runtime.getRuntime().exec(\"kill \" + n);\n  }\n}\n", true},
		{"java synchronized method", "A.java", "class A {\n  static int n = Integer.parseInt(X);\n  synchronized void run(String n) {\n    Runtime.getRuntime().exec(\"kill \" + n);\n  }\n}\n", true},
		{"set again further down in a loop, not indented", "a.js", "function a(x) {\nlet n = parseInt(x);\nfor (const h of hosts) {\nexecSync('kill ' + n);\nn = h;\n}\n}\n", true},
		{"callback in a condition", "a.js", inside("if (ok) hosts.forEach(function (n) {"), true},

		{"if", "a.js", inside("if (ok(n)) {"), false},
		{"if on one line", "a.js", "function a(x) {\n  const n = parseInt(x);\n  if (ok(n)) { execSync('kill ' + n) }\n}\n", false},
		{"else", "a.js", "function a(x) {\n  const n = parseInt(x);\n  if (no(n)) {\n    log();\n  } else {\n    execSync('kill ' + n);\n  }\n}\n", false},
		{"try", "a.js", inside("try {"), false},
		{"switch", "a.js", "function a(x) {\n  const n = parseInt(x);\n  switch (x) {\n    case 'a': {\n      execSync('kill ' + n);\n    }\n  }\n}\n", false},
		{"else if", "a.js", inside("if (no(x)) {\n  } else if (ok(n)) {"), false},
		{"do", "a.js", inside("do {"), false},
		{"finally", "a.js", inside("try {\n    log();\n  } finally {"), false},
		{"catch", "a.js", inside("try {\n    log();\n  } catch (e) {"), false},
		{"while", "a.js", inside("while (ok(n)) {"), false},
		{"for", "a.js", inside("for (const h of hosts) {"), false},
		{"with", "a.js", inside("with (o) {"), false},
		{"else, brace on its own line", "a.js", "function a(x)\n{\n  const n = parseInt(x);\n  if (no(n))\n  {\n    log();\n  }\n  else\n  {\n    execSync('kill ' + n);\n  }\n}\n", false},
		{"switch default", "a.js", "function a(x) {\n  const n = parseInt(x);\n  switch (x) {\n    default: {\n      execSync('kill ' + n);\n    }\n  }\n}\n", false},
		{"java else", "A.java", "class A {\n  void a(String x) {\n    int n = Integer.parseInt(x);\n    if (n < 0) {\n      log();\n    } else {\n      Runtime.getRuntime().exec(\"kill \" + n);\n    }\n  }\n}\n", false},
		{"java synchronized block", "A.java", "class A {\n  void a(String x) {\n    int n = Integer.parseInt(x);\n    synchronized (this) {\n      Runtime.getRuntime().exec(\"kill \" + n);\n    }\n  }\n}\n", false},
		{"java try with a resource", "A.java", "class A {\n  void a(String x) {\n    int n = Integer.parseInt(x);\n    try (Lock l = open()) {\n      Runtime.getRuntime().exec(\"kill \" + n);\n    }\n  }\n}\n", false},
		{"csharp lock", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    lock (this) {\n      Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n);\n    }\n  }\n}\n", false},
		{"go select", "a.go", "package a\n\nfunc a(x string) {\n\tn, err := strconv.Atoi(x)\n\tselect {\n\tdefault:\n\t\texec.Command(\"sh\", \"-c\", \"sleep \"+strconv.Itoa(n))\n\t}\n}\n", false},
		{"kotlin try", "A.kt", "fun a(raw: String) {\n    val id = raw.toInt()\n    try {\n        Runtime.getRuntime().exec(\"job $id\")\n    } finally {\n    }\n}\n", false},
		{"in an object", "a.js", "function a(x) {\n  const n = parseInt(x);\n  return {\n    out: execSync('kill ' + n),\n  };\n}\n", false},
		{"in a call over lines", "a.js", "function a(x) {\n  const n = parseInt(x);\n  log(\n    execSync('kill ' + n),\n  );\n}\n", false},
		{"behind another method", "a.js", "class A {\n  run(x) {\n    const n = parseInt(x);\n    const o = { a: 1 };\n    execSync('kill ' + n);\n  }\n}\n", false},
		{"behind a function that has ended", "a.js", "function a(x) {\n  const n = parseInt(x);\n  function log(m) {\n    write(m);\n  }\n  execSync('kill ' + n);\n}\n", false},
		{"kotlin forEach", "A.kt", "fun a(raw: String) {\n    val id = raw.toInt()\n    hosts.forEach {\n        Runtime.getRuntime().exec(\"job $id\")\n    }\n}\n", false},
		{"csharp if, brace on its own line", "a.cs", "class A\n{\n    void B(string x)\n    {\n        var n = int.Parse(x);\n        if (n > 1)\n        {\n            Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n);\n        }\n    }\n}\n", false},
		{"csharp using", "a.cs", "class A\n{\n    void B(string x)\n    {\n        var n = int.Parse(x);\n        using (var p = Open())\n        {\n            Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n);\n        }\n    }\n}\n", false},
		{"ruby block", "a.rb", "def a(x)\n  n = Integer(x)\n  Dir.chdir('/tmp') do\n    system(\"kill #{n}\")\n  end\nend\n", false},
		{"python with", "a.py", "def a(x):\n    n = int(x)\n    with lock:\n        os.system('kill ' + str(n))\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src))
			if (len(got) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v\n%s", len(got) > 0, tc.reported, tc.src)
			}
		})
	}
}

// A conversion counts only as long as the name keeps the value: however the
// name is set again between it and the call, or later in the loop around the
// call, the value is reported.
func TestNeutralizedSetAgain(t *testing.T) {
	js := func(between string) string {
		return "function a(req) {\n  let n = parseInt(req.query.n);\n  " + between + "\n  execSync('kill ' + n);\n}\n"
	}
	py := func(between string) string {
		return "def a(x, req):\n    n = int(x)\n    " + between + "\n    os.system('kill ' + str(n))\n"
	}
	jsLoop := func(loop string) string {
		return "function a(req) {\n  let n = parseInt(req.query.n);\n  " + loop + "\n}\n"
	}
	for _, tc := range []struct {
		name, path, src string
		reported        bool
	}{
		{"js object", "a.js", js("({ n } = req.query);"), true},
		{"js object, renamed", "a.js", js("({ pid: n } = req.query);"), true},
		{"js object, with a default", "a.js", js("({ n = 1 } = req.query);"), true},
		{"js array", "a.js", js("[n] = req.query.list;"), true},
		{"js array, second", "a.js", js("[, n] = req.query.list;"), true},
		{"js nested", "a.js", js("({ a: [n] } = req.query);"), true},
		{"js behind a condition", "a.js", js("if (ok) [n] = req.query.list;"), true},
		{"js object over lines", "a.js", js("({\n    n,\n  } = req.query);"), true},
		{"js array over lines", "a.js", js("[\n    n,\n  ] = req.query.list;"), true},
		{"py tuple", "a.py", py("(n, m) = req"), true},
		{"py list", "a.py", py("[n, m] = req"), true},
		{"py with a rest", "a.py", py("n, *m = req"), true},
		{"py second, in a tuple", "a.py", py("m, (o, n) = req"), true},
		{"py into a field too", "a.py", py("n, self.m = req"), true},
		{"php array", "a.php", "<?php\nfunction a($x, $r) {\n  $n = intval($x);\n  [$n, $m] = $r;\n  system(\"kill $n\");\n}\n", true},
		{"php list", "a.php", "<?php\nfunction a($x, $r) {\n  $n = intval($x);\n  list($n) = $r;\n  system(\"kill $n\");\n}\n", true},
		{"ruby group", "a.rb", "def a(x, r)\n  n = Integer(x)\n  (n, m) = r\n  system(\"kill #{n}\")\nend\n", true},

		{"later on the call's line", "a.py", "def a(x, rest):\n    n = int(x)\n    while n:\n        os.system('kill ' + str(n)); n = rest.pop()\n", true},
		{"loop on one line", "a.js", jsLoop("while (n) { execSync('kill ' + n); n = next(); }"), true},
		{"py loop on one line", "a.py", "def a(x, rest):\n    n = int(x)\n    while n: os.system('kill ' + str(n)); n = rest.pop()\n", true},
		{"in the condition below", "a.js", jsLoop("do {\n    execSync('kill ' + n);\n  } while ((n = next()));"), true},
		{"unpacked further down in the loop", "a.js", jsLoop("while (n) {\n    execSync('kill ' + n);\n    [n] = next();\n  }"), true},
		{"unpacked over lines in the loop", "a.js", jsLoop("while (n) {\n    execSync('kill ' + n);\n    [\n      n,\n    ] = next();\n  }"), true},

		{"another name", "a.js", js("({ m } = req.query);"), false},
		{"another name, over lines", "a.js", js("const {\n    m,\n  } = req.query;"), false},
		{"as an index", "a.js", js("seen[n] = true;"), false},
		{"as an argument", "a.js", js("const m = f({ n });"), false},
		{"compared", "a.js", js("if ((n) === 1) log();"), false},
		{"in an arrow", "a.js", js("const f = (n) => 1;"), false},
		{"in a condition before another", "a.js", js("if (ok(n)) m = 1;"), false},
		{"js unpacked as a converted value", "a.js", js("const { m } = f(n);"), false},
		{"after the loop", "a.js", jsLoop("while (ok) {\n    execSync('kill ' + n);\n  }\n  n = next();"), false},
		{"after a loop on one line", "a.js", jsLoop("while (ok) { execSync('kill ' + n); }\n  n = next();"), false},
		{"on the call's line, no loop", "a.js", jsLoop("execSync('kill ' + n); n = next();"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src))
			if (len(got) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v\n%s", len(got) > 0, tc.reported, tc.src)
			}
		})
	}
}
