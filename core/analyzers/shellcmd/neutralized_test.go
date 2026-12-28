package shellcmd

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nox-hq/nox/core/internal/workcount"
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
		{"py call in the same branch", "a.py", "def a(n, ok):\n    if ok:\n        n = int(n)\n        os.system('kill ' + str(n))\n", false},
		{"py call deeper than the conversion", "a.py", "def a(n, ok):\n    n = int(n)\n    if ok:\n        for i in range(3):\n            os.system('kill ' + str(n))\n", false},
		// A block header binds the name again, without a "=".
		{"py loop over raw values", "a.py", "def a(x, hosts):\n    n = int(x)\n    for n in hosts:\n        os.system('kill ' + n)\n", true},
		{"py after a loop over raw values", "a.py", "def a(x, hosts):\n    n = int(x)\n    for n in hosts:\n        log(1)\n    os.system('kill ' + n)\n", true},
		{"py loop on the call's line", "a.py", "def a(x, hosts):\n    n = int(x)\n    for n in hosts: os.system('kill ' + n)\n", true},
		{"py with", "a.py", "def a(x):\n    n = int(x)\n    with open(x) as n:\n        os.system('kill ' + n)\n", true},
		{"py except", "a.py", "def a(x):\n    n = int(x)\n    try:\n        b()\n    except E as n:\n        os.system('kill ' + n)\n", true},
		{"php foreach", "a.php", "<?php\nfunction a($x, $hosts) {\n  $n = intval($x);\n  foreach ($hosts as $n) {\n    system('kill ' . $n);\n  }\n}\n", true},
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
		{"csharp interpolated", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", $\"kill {n}\");\n  }\n}\n", false},
		{"csharp interpolated, one raw", "a.cs", "class A {\n  void B(string x, string s) {\n    var n = int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", $\"kill {n} {s}\");\n  }\n}\n", true},
		{"kotlin interpolated, one raw", "A.kt", "fun a(raw: String, s: String) {\n    val id = raw.toInt()\n    Runtime.getRuntime().exec(\"job ${id} ${s}\")\n}\n", true},
		{"kotlin raw in the string, converted beside it", "A.kt", "fun a(raw: String, s: String) {\n    val cmd = \"job $s \" + raw.toInt()\n    Runtime.getRuntime().exec(cmd)\n}\n", true},
		{"kotlin field in the string", "A.kt", "fun a(raw: String, s: Job) {\n    val cmd = \"job ${s.name} \" + raw.toInt()\n    Runtime.getRuntime().exec(cmd)\n}\n", true},
		{"csharp raw in the string, converted beside it", "a.cs", "class A {\n  void B(string x, string s) {\n    var cmd = $\"kill {s} \" + int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", cmd);\n  }\n}\n", true},
		{"csharp with a format", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", $\"kill {n:D4}\");\n  }\n}\n", false},
		{"python braces and dollars as text", "a.py", "def a(x):\n    n = int(x)\n    os.system('awk {print} $5 ' + str(n))\n", false},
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

// Every call looks back for its values, over lines and over one long line. The
// work is counted, not timed: it must grow with the file, not with its square.
func TestNeutralizedWork(t *testing.T) {
	const size = 10_000
	for name, tc := range map[string]struct{ head, unit string }{
		"lines":          {"def a(x):\n", "    n = int(x)\n    os.system('kill ' + str(n))\n"},
		"calls in a row": {"def a(x):\n    n = int(x)\n", "    os.system('kill ' + str(n))\n"},
		"loops":          {"def a(x):\n    n = int(x)\n", "    for i in x:\n        os.system('kill ' + n)\n"},
		"one long line":  {"n = int(x)\n", "os.system('kill ' + n); "},
		"long value":     {"n = ", "int(x) + "},
		"loops in a row": {"n = int(x)\n", "while n: os.system('kill ' + n); "},
		"nesting":        {"def a(x):\n    n = int(x)\n", "    f(((((((((((((((((((((((((((((((((n,n,n\n    os.system('kill ' + n)\n"},
		"one use a word": {"def a(x):\n    n = int(x)\n    g(", "n, n, [n], "},
		"brackets":       {"def a(x):\n    n = int(x)\n", "    f([n, (n, [n, (n\n    while n: os.system('kill ' + n)\n"},
		"in one list":    {"def a(x):\n    n = int(x)\n    f([\n", "    os.system('kill ' + n),\n"},
		"quote":          {"from shlex import quote\n", "os.system('kill ' + quote(x)); f(quote, x)\n"},
	} {
		t.Run(name, func(t *testing.T) {
			work := func(size int) workcount.Counts {
				src := []byte(tc.head + strings.Repeat(tc.unit, size/len(tc.unit)))
				stop := workcount.Start()
				ScanFile("a.py", lexctx.LangPython, src)
				return stop()
			}
			small, large := work(size), work(4*size)
			for _, k := range workcount.Kinds() {
				// Four times the bytes: linear is 4 times the work, quadratic 16.
				if large[k] > 6*max(small[k], size) {
					t.Errorf("%v: %d for %d KB, %d for %d KB", k, small[k], size/1000, large[k], 4*size/1000)
				}
			}
		})
	}
}

// The clock sees what the counters do not count, once, over ordinary calls.
func TestNeutralizedTiming(t *testing.T) {
	const unit = "    n = int(x)\n    if n:\n        os.system('kill ' + str(n) + x)\n"
	testtiming.Growth{Small: 20_000, Large: 80_000, MaxRatio: 8, Floor: time.Second}.Check(t, func(size int) time.Duration {
		src := []byte("def a(x):\n" + strings.Repeat(unit, size/len(unit)))
		elapsed := testtiming.Stopwatch()
		ScanFile("a.py", lexctx.LangPython, src)
		return elapsed()
	})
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

		{"later on the call's line", "a.py", "def a(x, rest):\n    n = int(x)\n    while n:\n        os.system('kill ' + str(n)); n = rest.pop()\n", true},
		{"loop on one line", "a.js", jsLoop("while (n) { execSync('kill ' + n); n = next(); }"), true},
		{"py loop on one line", "a.py", "def a(x, rest):\n    n = int(x)\n    while n: os.system('kill ' + str(n)); n = rest.pop()\n", true},
		{"in the condition below", "a.js", jsLoop("do {\n    execSync('kill ' + n);\n  } while ((n = next()));"), true},
		{"unpacked further down in the loop", "a.js", jsLoop("while (n) {\n    execSync('kill ' + n);\n    [n] = next();\n  }"), true},
		{"unpacked over lines in the loop", "a.js", jsLoop("while (n) {\n    execSync('kill ' + n);\n    [\n      n,\n    ] = next();\n  }"), true},

		{"py comprehension around the call", "a.py", "def a(x, hosts):\n    n = int(x)\n    [os.system('kill ' + n) for n in hosts]\n", true},
		{"py comprehension over lines", "a.py", "def a(x, hosts):\n    n = int(x)\n    [\n        os.system('kill ' + n)\n        for n in hosts\n    ]\n", true},
		{"py generator in a call", "a.py", "def a(x, hosts):\n    n = int(x)\n    any(os.system('kill ' + n) for k, n in hosts)\n", true},
		{"walrus in a condition", "a.py", py("if (n := req):\n        pass"), true},
		{"py global", "a.py", py("global n"), true},
		{"py nested tuple in a loop", "a.py", py("for i, (k, n) in req: pass"), true},
		{"py lambda", "a.py", py("f(lambda a, n, b: n)"), true},
		{"py match", "a.py", py("match req:\n        case [n, m]: pass"), true},
		{"py with, a tuple", "a.py", py("with open(x) as (n, m): pass"), true},
		{"py def", "a.py", py("def n(): pass"), true},
		{"py def with a parameter", "a.py", py("def f(n): return n"), true},
		{"py star", "a.py", py("*n, m = req"), true},
		{"py chained", "a.py", py("m = n = req"), true},
		{"py chained tuple", "a.py", py("m = n, k = req"), true},
		{"js rest", "a.js", js("[a, ...n] = req.list;"), true},
		{"js rest of an object", "a.js", js("({ a, ...n } = req.query);"), true},
		{"js nullish", "a.js", js("n ??= req.query.n;"), true},
		{"js or", "a.js", js("n ||= req.query.n;"), true},
		{"js parenthesised", "a.js", js("(n) = req.query.n;"), true},
		{"js for in", "a.js", js("for (n in req.query) log();"), true},
		{"js for of a pattern", "a.js", js("for ({ n } of req.list) log();"), true},
		{"js second declaration", "a.js", js("var m, n;"), true},
		{"js callback", "a.js", js("xs.forEach((n) => log(n));"), true},
		{"js callback, second", "a.js", js("xs.forEach((a, n) => log(a));"), true},
		{"js callback without brackets", "a.js", js("xs.forEach(n => log(1));"), true},
		{"js function expression", "a.js", js("xs.forEach(function (n) { log(1); });"), true},
		{"js twice in a pattern", "a.js", js("[n,n] = req.list;"), true},
		{"js catch", "a.js", js("try { f(); } catch (n) {}"), true},
		{"php by reference", "a.php", "<?php\nfunction a($x, $r) {\n  $n = intval($x);\n  preg_match($p, $x, $n);\n  system(\"kill $n\");\n}\n", true},
		{"php foreach", "a.php", "<?php\nfunction a($x, $r) {\n  $n = intval($x);\n  foreach ($r as $k => $n) { f(); }\n  system(\"kill $n\");\n}\n", true},
		{"php keyed pattern", "a.php", "<?php\nfunction a($x, $r) {\n  $n = intval($x);\n  ['a' => $n] = $r;\n  system(\"kill $n\");\n}\n", true},
		{"php reference", "a.php", "<?php\nfunction a($x, $r) {\n  $n = intval($x);\n  $m = &$n;\n  system(\"kill $n\");\n}\n", true},
		{"php printed", "a.php", "<?php\nfunction a($x, $r) {\n  $n = intval($x);\n  echo \"pid $n {$n}\"; if (is_numeric($n) && $n > 1) { printf('%d', $n); }\n  system(\"kill $n\");\n}\n", false},
		{"go again, with the error", "a.go", "package a\n\nfunc f(x string) error {\n	n, err := strconv.Atoi(x)\n	n, err = parse(x)\n	return exec.Command(\"sh\", \"-c\", \"sleep \"+strconv.Itoa(n)).Run()\n}\n", true},
		{"go address", "a.go", "package a\n\nfunc f(x string) error {\n	n, err := strconv.Atoi(x)\n	fmt.Sscan(x, &n)\n	return exec.Command(\"sh\", \"-c\", \"sleep \"+strconv.Itoa(n)).Run()\n}\n", true},
		{"go range", "a.go", "package a\n\nfunc f(x string) error {\n	n, err := strconv.Atoi(x)\n	for _, n := range xs { log(n) }\n	return exec.Command(\"sh\", \"-c\", \"sleep \"+strconv.Itoa(n)).Run()\n}\n", true},
		{"go checked", "a.go", "package a\n\nfunc f(x string) error {\n	n, err := strconv.Atoi(x)\n	if err != nil || n < 1 { return err }\n	log.Println(\"n\", n)\n	return exec.Command(\"sh\", \"-c\", \"sleep \"+strconv.Itoa(n)).Run()\n}\n", false},
		{"csharp out", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    Read(x, out n);\n    Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n);\n  }\n}\n", true},
		{"csharp tuple", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    (n, m) = Read(x);\n    Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n);\n  }\n}\n", true},
		{"csharp foreach", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    foreach (var n in xs) { Log(1); }\n    Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n);\n  }\n}\n", true},
		{"csharp checked", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    if (n > 1) { Log(n); }\n    Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n);\n  }\n}\n", false},
		{"kotlin lambda", "A.kt", "fun a(raw: String, r: List<String>) {\n    val n = raw.toInt()\n    r.forEach { n -> log(1) }\n    Runtime.getRuntime().exec(\"job $n\")\n}\n", true},
		{"kotlin lambda, first of two", "A.kt", "fun a(raw: String, r: List<String>) {\n    val n = raw.toInt()\n    m.forEach { n, k -> log(k) }\n    Runtime.getRuntime().exec(\"job $n\")\n}\n", true},
		{"kotlin pair", "A.kt", "fun a(raw: String, r: List<String>) {\n    val n = raw.toInt()\n    for ((k, n) in m) log(k)\n    Runtime.getRuntime().exec(\"job $n\")\n}\n", true},
		{"kotlin checked", "A.kt", "fun a(raw: String, r: List<String>) {\n    val n = raw.toInt()\n    if (n in 1..5 && n != 3) log(n)\n    Runtime.getRuntime().exec(\"job $n\")\n}\n", false},
		{"java for each", "A.java", "class A {\n  void a(String x, String[] xs) {\n    int n = Integer.parseInt(x);\n    for (String n : xs) { log(1); }\n    Runtime.getRuntime().exec(\"kill \" + n);\n  }\n}\n", true},
		{"java checked", "A.java", "class A {\n  void a(String x, String[] xs) {\n    int n = Integer.parseInt(x);\n    if (n > 1) { log.info(\"n {}\", n); }\n    Runtime.getRuntime().exec(\"kill \" + n);\n  }\n}\n", false},
		{"compared, js", "a.js", js("if (n > 1 && n !== 3) log();"), false},
		{"counted up", "a.js", js("n++;"), false},
		{"logged", "a.js", js("console.log(`pid ${n}`, n);"), false},
		{"returned early", "a.js", js("if (!n) return n;"), false},
		{"in an object", "a.js", js("const o = { n, pid: n, m: [n, 1] };"), false},
		{"key of the same name", "a.js", js("const o = { n: 1 };"), false},
		{"a method on it", "a.js", js("const m = n.toString();"), false},
		{"a ternary", "a.js", js("const m = ok ? n : 0;"), false},
		{"field of another", "a.js", js("o.n = req.query.n;"), false},
		{"part of a name", "a.js", js("nn = req.query.n;"), false},
		{"sum over lines", "a.js", js("const m = 1 +\n    n;"), false},
		{"a call over lines", "a.js", js("f(\n    n,\n    1,\n  );"), false},
		{"spread", "a.js", js("f(...n);"), false},
		{"py checks", "a.py", py("if n in seen and not n: log(n)"), false},
		{"py argument of the same name", "a.py", py("f(n=n, m=1)"), false},
		{"py f-string", "a.py", py("log(f\"pid {n} {n:d}\")"), false},
		{"py old format", "a.py", py("log(\"%s %s\" % (n, m))"), false},
		{"py range", "a.py", py("for i in range(n): log(i)"), false},
		{"py dict", "a.py", py("m = {\"n\": n, \"k\": [n]}"), false},
		{"py if else", "a.py", py("m = n if ok else 0"), false},
		{"py assert", "a.py", py("assert n > 0"), false},
		{"js method in an object", "a.js", js("const o = {\n    run(n) { return 1; },\n  };"), true},
		{"js minified", "a.js", js("let[n]=req.list;"), true},
		{"js nested pattern in a call", "a.js", js("f(({ n }) => 1);"), true},
		{"ts method with a type", "a.ts", js("const o = {\n    run(n): number { return 1; },\n  };"), true},
		{"ts typed, in brackets", "a.ts", js("run(n: string);"), true},
		{"py star in brackets", "a.py", py("[m, *n] = req"), true},
		{"py chained with an index", "a.py", py("m = n, k[0] = req"), true},
		{"py match, a class", "a.py", py("match req:\n        case Foo(n): pass"), true},
		{"py match, a dict", "a.py", py("match req:\n        case {\"a\": n}: pass"), true},
		{"brackets too long to read", "a.js", js("f(n, " + strings.Repeat(strings.Repeat("1, ", 70)+"\n    ", 30) + "1);"), true},
		{"statement too long to read", "a.py", "def a(x):\n    n = int(x)\n    f([os.system('kill ' + n),\n" + strings.Repeat("1,\n", 4000) + "])\n", true},
		{"js arrow that returns it, read", "a.js", js("const f = (m) => n;"), false},
		{"js product, read", "a.js", js("const m = f(2 * n);"), false},
		{"js and, read", "a.js", js("if (ok && n) log();"), false},
		{"js or, read", "a.js", js("const m = ok || n;"), false},
		{"py call in a condition", "a.py", py("if ok(n): log(1)"), false},
		{"py index of the same name", "a.py", py("m = [k for k in req]"), false},
		{"go call in a condition", "a.go", "package a\n\nfunc f(x string) error {\n	n, err := strconv.Atoi(x)\n	if ok(n) {\n		log()\n	}\n	return exec.Command(\"sh\", \"-c\", \"sleep \"+strconv.Itoa(n)).Run()\n}\n", false},
		{"after a block on one line", "a.js", jsLoop("if (ok) { execSync('kill ' + n) }\n  n = next();"), false},
		{"a method on it alone", "a.js", js("n.toFixed(2);"), false},
		{"csharp name with an at sign", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    @n = x;\n    Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n);\n  }\n}\n", true},
		{"another name", "a.js", js("({ m } = req.query);"), false},
		{"another name, over lines", "a.js", js("const {\n    m,\n  } = req.query;"), false},
		{"as an index", "a.js", js("seen[n] = true;"), false},
		{"as an argument", "a.js", js("const m = f({ n });"), false},
		{"compared", "a.js", js("if ((n) === 1) log();"), false},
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

// A block that may run again takes a value set further down back to the call.
// In Python and Ruby that is every block that does not plainly run once.
func TestNeutralizedLoops(t *testing.T) {
	for _, tc := range []struct {
		name, path, src string
		reported        bool
	}{
		{"py if in a loop, set again after it", "a.py", "def a(x, hosts):\n    n = int(x)\n    for h in hosts:\n        if h:\n            os.system('kill ' + str(n))\n        n = h\n", true},
		{"py while with else", "a.py", "def a(x, h):\n    n = int(x)\n    while h:\n        os.system('kill ' + str(n))\n    else:\n        n = h\n", false},
		{"py function with a value from outside", "a.py", "n = int(x)\ndef f():\n    os.system('kill ' + str(n))\nf()\nn = y\nf()\n", true},
		{"py lambda with a value from outside", "a.py", "n = int(x)\nf = lambda: os.system('kill ' + str(n))\nn = y\nf()\n", true},
		{"js bound number as text", "a.js", "function a(x) {\n  const n = parseInt(x);\n  execSync('kill ' + n.toString());\n}\n", false},
		{"csharp bound number as text", "a.cs", "class A {\n  void B(string x) {\n    var n = int.Parse(x);\n    Process.Start(\"cmd.exe\", \"/c\", \"kill \" + n.ToString());\n  }\n}\n", false},
		{"js bound and set again in a loop on one line", "a.js", "function a(x, hs) {\n  let n = parseInt(x); for (const h of hs) { execSync(\"kill \" + n); n = h; }\n}\n", true},
		{"js loop behind a brace on the line", "a.js", "function a(x, hs) {\n  let n = parseInt(x); if (ok) { for (const h of hs) { execSync(\"kill \" + n); n = h; } }\n}\n", true},
		{"js bound and used in a loop on one line", "a.js", "function a(x, hs) {\n  let n = parseInt(x); for (const h of hs) { execSync(\"kill \" + n); log(h); }\n}\n", false},
		{"py unpacked behind a bare return", "a.py", "def a(x, hs):\n    n = int(x)\n    for h in hs:\n        os.system('kill ' + str(n))\n        if h:\n            return\n        n, h = h.split(' ', 1)\n", true},
		{"py unpacked behind a bare yield", "a.py", "def a(x, hs):\n    n = int(x)\n    for h in hs:\n        os.system('kill ' + str(n))\n        if h:\n            yield\n        n, h = h.split(' ', 1)\n", true},
		{"js long call over lines", "a.js", "function a(x) {\n  const n = parseInt(x);\n  log(\n    execSync('kill ' + n),\n" + strings.Repeat("    1,\n", 45) + "  );\n}\n", false},
		{"py async for", "a.py", "async def a(x, hosts):\n    n = int(x)\n    async for h in hosts:\n        os.system('kill ' + str(n))\n        n = h\n", true},
		{"py async for on one line", "a.py", "async def a(x, hosts):\n    n = int(x)\n    async for h in hosts: os.system('kill ' + str(n)); n = h\n", true},
		{"py async with", "a.py", "async def a(x, hosts):\n    n = int(x)\n    async with lock:\n        os.system('kill ' + str(n))\n        n = hosts\n", false},
		{"py try", "a.py", "def a(x, hosts):\n    n = int(x)\n    try:\n        os.system('kill ' + str(n))\n        n = hosts\n    except E:\n        pass\n", false},
		{"py match", "a.py", "def a(x, hosts):\n    n = int(x)\n    match x:\n        case 1:\n            os.system('kill ' + str(n))\n            n = hosts\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src))
			if (len(got) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v\n%s", len(got) > 0, tc.reported, tc.src)
			}
		})
	}
}

// Where a block ends with a word, as in PHP's if: ... endif, only a conversion in the
// command itself counts, and no value that was bound before. In Ruby, every binding of the
// name has to be one (TestRubyBound).
func TestNeutralizedWordBlocks(t *testing.T) {
	for _, tc := range []struct {
		path, src string
		reported  bool
	}{
		{"a.rb", "n = Integer(x)\nsystem(\"kill #{n}\")\n", false},
		{"a.rb", "n = x.to_i\nsystem(\"kill #{n}\")\n", false},
		{"a.rb", "n = Shellwords.escape(x)\nsystem(\"kill #{n}\")\n", false},
		{"a.rb", "n = Integer(x); system(\"kill #{n}\")\n", false},
		{"a.rb", "if ok\n  n = Integer(x)\nend\nsystem(\"kill #{n}\")\n", false},
		{"a.rb", "n = Integer(x)\nhs.each do |h|\n  system(\"kill #{n}\")\n  n = h\nend\n", true},
		{"a.rb", "system(\"kill #{Integer(x)}\")\n", false},
		{"a.rb", "system(\"kill #{x.to_i}\")\n", false},
		{"a.rb", "system(\"kill \" + Integer(x).to_s)\n", false},
		{"a.rb", "system(\"kill \" + Shellwords.escape(x))\n", false},
		{"a.rb", "system(\"kill #{Integer(x)} #{y}\")\n", true},
		{"a.rb", "hs.each do |h|\n  system(\"kill #{Integer(h)}\")\nend\n", false},
		{"a.php", "<?php\n$n = intval($x);\nif ($ok):\n  log(1);\nendif;\nsystem(\"kill $n\");\n", true},
		{"a.php", "<?php\nIF ($ok):\n$n = intval($x);\nENDIF;\nsystem(\"kill $n\");\n", true},
		{"a.php", "<?php\nif ($ok):\n$n = intval($x);\nendif;\nsystem(\"kill $n\");\n", true},
		{"a.php", "<?php\nforeach ($hs as $h):\n  $n = intval($x);\nendforeach;\nsystem(\"kill $n\");\n", true},
		{"a.php", "<?php\nwhile ($ok):\n  log(1);\nENDWHILE;\nsystem(\"kill \" . intval($x));\n", false},
		{"a.php", "<?php\n$n = intval($x);\nif ($ok) {\n  log(1);\n} elseif ($no) {\n  system(\"kill $n\");\n}\n", false},
	} {
		if got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src)); (len(got) > 0) != tc.reported {
			t.Errorf("reported = %v, want %v\n%s", len(got) > 0, tc.reported, tc.src)
		}
	}
}

// Outside brackets a line break ends the statement, unless the line plainly goes
// on. What stands on the next line or the one above says nothing about a name.
func TestNeutralizedOwnLine(t *testing.T) {
	for _, tc := range []struct {
		name, path, src string
		reported        bool
	}{
		{"py starred name", "a.py", "def a(x, hs):\n    n = int(x)\n    m = 1\n    *n, h = x\n    os.system('kill ' + str(n))\n", true},
		{"py starred name in a loop", "a.py", "def a(x, hs):\n    n = int(x)\n    for h in hs:\n        os.system('kill ' + str(n))\n        *n, h = h\n", true},
		{"py starred name in a for", "a.py", "def a(x, hs):\n    n = int(x)\n    for *n, h in x: pass\n    os.system('kill ' + str(n))\n", true},
		{"py quote rebound with a star", "a.py", "from shlex import quote\nb = 1\n*quote, b = str, 1\ndef a(x):\n    os.system('echo ' + quote(x))\n", true},
		{"py quote imported again above a parenthesis", "a.py", "from shlex import quote\nimport m.quote as quote\n(1)\ndef a(x):\n    os.system('echo ' + quote(x))\n", true},
		{"py bound over a backslash", "a.py", "def a(x, hs):\n    n = int(x)\n    m = n \\\n        = x\n    os.system('kill ' + str(n))\n", true},
		{"py bound in brackets over a backslash", "a.py", "def a(x, hs):\n    n = int(x)\n    m = (n, h) \\\n        = x\n    os.system('kill ' + str(n))\n", true},
		{"py bound after an open line", "a.py", "def a(x, hs):\n    n = int(x)\n    m = 1 + \\\n        2\n    n, h = x\n    os.system('kill ' + str(n))\n", true},
		{"js bound after an increment", "a.js", "function a(x, hs) {\n  let n = parseInt(x);\n  for (const h of hs) {\n    execSync('kill ' + n);\n    i++\n    n ||= x\n    read(i)\n  }\n}\n", true},
		{"js bound in a chain over lines, outside a function", "a.js", "let n = parseInt(x);\nm = n\n  = x;\nexecSync('kill ' + n);\n", true},
		{"js bound in a chain over lines", "a.js", "function a(x) {\n  let n = parseInt(x);\n  m = n\n    = x;\n  execSync('kill ' + n);\n}\n", true},
		{"go bound after an increment", "a.go", "package a\n\nfunc a(x string, hs []string) {\n\tn, _ := strconv.Atoi(x)\n\tfor i := range hs {\n\t\texec.Command(\"sh\", \"-c\", \"kill \"+n).Run()\n\t\ti++\n\t\tn, m = x, x\n\t}\n}\n", true},
		{"go bound after a decrement", "a.go", "package a\n\nfunc a(x string, hs []string) {\n\tn, _ := strconv.Atoi(x)\n\tfor i := range hs {\n\t\texec.Command(\"sh\", \"-c\", \"kill \"+n).Run()\n\t\ti--\n\t\tn, m = x, x\n\t}\n}\n", true},

		{"py argument on its own line", "a.py", "def a(x, hs):\n    n = int(x)\n    log(\n        n,\n        1,\n    )\n    os.system('kill ' + str(n))\n", false},
		{"py last argument on its own line", "a.py", "def a(x, hs):\n    n = int(x)\n    log(\n        1,\n        n\n    )\n    os.system('kill ' + str(n))\n", false},
		{"py product in brackets over lines", "a.py", "def a(x, hs):\n    n = int(x)\n    m = (2\n         * n)\n    os.system('kill ' + str(n))\n", false},
		{"py sum over a backslash", "a.py", "def a(x, hs):\n    n = int(x)\n    m = 1 + \\\n        n\n    os.system('kill ' + str(n))\n", false},
		{"py product over a backslash", "a.py", "def a(x, hs):\n    n = int(x)\n    m = 2 \\\n        * n\n    os.system('kill ' + str(n))\n", false},
		{"py returned over a backslash", "a.py", "def a(x, hs):\n    n = int(x)\n    if hs:\n        return \\\n            n\n    os.system('kill ' + str(n))\n", false},
		{"py list over lines", "a.py", "def a(x, hs):\n    n = int(x)\n    m = [\n        n,\n    ]\n    os.system('kill ' + str(n))\n", false},
		{"py product on one line", "a.py", "def a(x, hs):\n    n = int(x)\n    m = 2 * n\n    os.system('kill ' + str(n))\n", false},
		{"js value on the next line", "a.js", "function a(x, hs) {\n  let n = parseInt(x);\n  const m =\n    n;\n  execSync('kill ' + n);\n}\n", false},
		{"js product on the next line", "a.js", "function a(x, hs) {\n  let n = parseInt(x);\n  const m = 2\n    * n;\n  execSync('kill ' + n);\n}\n", false},
		{"js value behind a comment", "a.js", "function a(x, hs) {\n  let n = parseInt(x);\n  const m =\n    // the process\n    n;\n  execSync('kill ' + n);\n}\n", false},
		{"js condition over lines", "a.js", "function a(x, hs) {\n  let n = parseInt(x);\n  const m = ok ?\n    n : 0;\n  execSync('kill ' + n);\n}\n", false},
		{"js arrow on the next line", "a.js", "function a(x, hs) {\n  let n = parseInt(x);\n  const f = () =>\n    n;\n  execSync('kill ' + n);\n}\n", false},
		{"js argument on its own line", "a.js", "function a(x, hs) {\n  let n = parseInt(x);\n  log(\n    n,\n    1\n  );\n  execSync('kill ' + n);\n}\n", false},
		{"js object over lines", "a.js", "function a(x, hs) {\n  let n = parseInt(x);\n  const m = {\n    a: 1,\n    n,\n  };\n  execSync('kill ' + n);\n}\n", false},
		{"php joined over lines", "a.php", "<?php\nfunction a($x) {\n  $n = intval($x);\n  $m = 'a' .\n    $n;\n  system(\"kill $n\");\n}\n", false},
		{"go sum over lines", "a.go", "package a\n\nfunc a(x string) {\n	n, _ := strconv.Atoi(x)\n	m := 1 +\n		n\n	log(m)\n	exec.Command(\"sh\", \"-c\", \"kill \"+n).Run()\n}\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src)); (len(got) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v", len(got) > 0, tc.reported)
			}
		})
	}
}

// Names in any script, an escape that is taken off again, and conversions
// written in one line with the call.
func TestNeutralizedShapes(t *testing.T) {
	for _, tc := range []struct {
		name, path, src string
		reported        bool
	}{
		{"py name in another script", "a.py", "def a(x, req):\n    os.system('ping -c ' + str(int(x)) + ' ' + 主机)\n", true},
		{"js name in another script", "a.js", "function a(x, req) {\n  execSync('ping -c ' + parseInt(x) + ' ' + größe)\n}\n", true},
		{"kotlin name in another script, in the string", "A.kt", "fun a(raw: String, größe: String) {\n    val id = raw.toInt()\n    Runtime.getRuntime().exec(\"job $größe \" + raw.toInt())\n}\n", true},
		{"kotlin name that goes on in another script", "A.kt", "fun a(raw: String, idß: String) {\n    val id = raw.toInt()\n    Runtime.getRuntime().exec(\"job $idß $id\")\n}\n", true},
		{"py name that ends like the converted one", "a.py", "def a(x, req):\n    n = req\n    ßn = int(x)\n    os.system('kill ' + n)\n", true},
		{"py converted name in another script", "a.py", "def a(x, req):\n    größe = int(x)\n    os.system('kill ' + str(größe))\n", false},
		{"py escaped, then sliced", "a.py", "def a(x, req):\n    os.system('echo ' + shlex.quote(x)[1:-1])\n", true},
		{"py bound escaped and sliced", "a.py", "def a(x, req):\n    q = shlex.quote(x)[1:-1]\n    os.system('echo ' + q)\n", true},
		{"py bound escaped, then sliced", "a.py", "def a(x, req):\n    q = shlex.quote(x)\n    os.system('echo ' + q[1:-1])\n", true},
		{"py escaped, as text, then sliced", "a.py", "def a(x, req):\n    os.system('echo ' + str(shlex.quote(x))[1:-1])\n", true},
		{"py escaped, then stripped", "a.py", "def a(x, req):\n    os.system('echo ' + shlex.quote(x).strip(\"'\"))\n", true},
		{"ruby escaped, then sliced", "a.rb", "def a(x)\n  system(\"echo #{Shellwords.escape(x)[1..]}\")\nend\n", true},
		{"php escaped, then sliced", "a.php", "<?php\nfunction a($x) {\n  system('echo ' . escapeshellarg($x)[1]);\n}\n", true},
		{"php escaped, then joined", "a.php", "<?php\nfunction a($x) {\n  system('echo ' . escapeshellarg($x) . ' done');\n}\n", false},
		{"py number, then sliced", "a.py", "def a(x, req):\n    os.system('echo ' + str(int(x))[0:3])\n", false},
		{"js own quote", "a.js", "function quote(s) { return '\"' + s + '\"' }\nfunction a(x, req) {\n  execSync('echo ' + quote(x))\n}\n", true},
		{"js shellQuote", "a.js", "function a(x, req) {\n  execSync('echo ' + shellQuote(x))\n}\n", false},
		{"py quote", "a.py", "from shlex import quote\ndef a(x, req):\n    os.system('echo ' + quote(x))\n", false},
		{"java array of arguments", "A.java", "class A {\n  void a(String x, String raw) {\n    new ProcessBuilder(new String[]{\"sh\", \"-c\", \"kill \" + Integer.parseInt(x)}).start();\n  }\n}\n", false},
		{"java array of arguments, one raw", "A.java", "class A {\n  void a(String x, String raw) {\n    new ProcessBuilder(new String[]{\"sh\", \"-c\", \"kill \" + Integer.parseInt(x) + raw}).start();\n  }\n}\n", true},
		{"java list of arguments", "A.java", "class A {\n  void a(String x, String raw) {\n    new ProcessBuilder(List.of(\"sh\", \"-c\", \"kill \" + Integer.parseInt(x))).start();\n  }\n}\n", false},
		{"java asList", "A.java", "class A {\n  void a(String x, String raw) {\n    new ProcessBuilder(Arrays.asList(\"sh\", \"-c\", \"kill \" + Integer.parseInt(x))).start();\n  }\n}\n", false},
		{"java exec with an array", "A.java", "class A {\n  void a(String x, String raw) {\n    Runtime.getRuntime().exec(new String[] {\"sh\", \"-c\", \"kill \" + Integer.parseInt(x)});\n  }\n}\n", false},
		{"kotlin listOf", "A.kt", "fun a(x: String) {\n    ProcessBuilder(listOf(\"sh\", \"-c\", \"kill \" + x.toInt())).start()\n}\n", false},
		{"kotlin arrayOf", "A.kt", "fun a(x: String) {\n    Runtime.getRuntime().exec(arrayOf(\"sh\", \"-c\", \"kill \" + x.toInt()))\n}\n", false},
		{"go list", "a.go", "package a\n\nfunc a(x string) {\n	n, _ := strconv.Atoi(x)\n	exec.Command(\"sh\", []string{\"-c\", \"kill \" + strconv.Itoa(n)}...)\n}\n", false},
		{"java another constructor", "A.java", "class A {\n  void a(String x, String raw) {\n    new ProcessBuilder(\"sh\", \"-c\", new Job(raw) + \" \" + Integer.parseInt(x)).start();\n  }\n}\n", true},
		{"js bound on the call's line", "a.js", "function a(x, req) {\n  const n = parseInt(x); execSync('kill ' + n);\n}\n", false},
		{"py bound on the call's line", "a.py", "def a(x, req):\n    n = int(x); os.system('kill ' + str(n))\n", false},
		{"js bound and set again on the call's line", "a.js", "function a(x, req) {\n  let n = parseInt(x); n = req.query.n; execSync('kill ' + n);\n}\n", true},
		{"js bound and unpacked on the call's line", "a.js", "function a(x, req) {\n  let n = parseInt(x); [n] = req.list; execSync('kill ' + n);\n}\n", true},
		{"js bound raw on the call's line", "a.js", "function a(x, req) {\n  let n = parseInt(x);\n  n = req.query.n; execSync('kill ' + n);\n}\n", true},
		{"js bound in a block that has ended, on the call's line", "a.js", "function a(x, req) {\n  let n = x; if (ok) { log(); n = parseInt(x); } execSync('kill ' + n);\n}\n", true},
		{"py bound in a condition on the line", "a.py", "def a(x, req):\n    n = x\n    if req: n = int(x); os.system('kill ' + n)\n", true},
		{"js bound in a loop on one line", "a.js", "function a(x, req) {\n  while (x) { let n = parseInt(x); execSync('kill ' + n); }\n}\n", true},
		{"js number as text", "a.js", "function a(x, req) {\n  execSync('kill ' + parseInt(x, 10).toString());\n}\n", false},
		{"js number as text, bound", "a.js", "function a(x, req) {\n  const n = Number(x).toFixed(0);\n  execSync('kill ' + n);\n}\n", false},
		{"js number as text, then changed", "a.js", "function a(x, req) {\n  execSync('kill ' + parseInt(x, 10).toString().replace('1', req.query.n));\n}\n", true},
		{"csharp number as text", "a.cs", "class A {\n  void B(string x) {\n    Process.Start(\"cmd.exe\", \"/c\", \"kill \" + int.Parse(x).ToString());\n  }\n}\n", false},
		{"ruby number as text", "a.rb", "def a(x)\n  system('kill ' + Integer(x).to_s)\nend\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src))
			if (len(got) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v\n%s", len(got) > 0, tc.reported, tc.src)
			}
		})
	}
}

// A name that ends or begins like a known one, in another script, is another
// name: nothing is known about what it does.
func TestNeutralizedNamesInAnotherScript(t *testing.T) {
	const (
		py     = "def a(x):\n    os.system('kill ' + %s)\n"
		js     = "function a(x) {\n  execSync('kill ' + %s);\n}\n"
		java   = "class A {\n  void a(String x) {\n    Runtime.getRuntime().exec(\"kill \" + %s);\n  }\n}\n"
		php    = "<?php\nfunction a($x) {\n  system('kill ' . %s);\n}\n"
		ruby   = "def a(x)\n  system('kill ' + %s)\nend\n"
		csharp = "class A {\n  void B(string x) {\n    Process.Start(\"cmd.exe\", \"/c\", \"kill \" + %s);\n  }\n}\n"
		golang = "package a\n\nfunc a(x string) {\n\texec.Command(\"sh\", \"-c\", \"kill \"+%s)\n}\n"
		kotlin = "fun a(x: String) {\n    Runtime.getRuntime().exec(\"kill \" + %s)\n}\n"
	)
	for _, tc := range []struct {
		path, src string
		calls     []string
	}{
		{"a.py", py, []string{"int(x)", "float(x)", "shlex.quote(x)", "pipes.quote(x)", "str(int(x))"}},
		{"a.js", js, []string{"parseInt(x)", "parseFloat(x)", "Number(x)", "Number.parseInt(x)", "shellQuote(x)", "shellescape(x)", "String(Number(x))"}},
		{"A.java", java, []string{"Integer.parseInt(x)", "Long.parseLong(x)", "UUID.fromString(x)", "String.valueOf(Integer.parseInt(x))"}},
		{"a.php", php, []string{"intval($x)", "floatval($x)", "escapeshellarg($x)", "escapeshellcmd($x)", "strval(intval($x))"}},
		{"a.rb", ruby, []string{"Integer(x)", "Float(x)", "Shellwords.escape(x)"}},
		{"a.cs", csharp, []string{"int.Parse(x)", "Guid.Parse(x)", "Convert.ToInt32(x)"}},
		{"a.go", golang, []string{"strconv.Itoa(int(x))"}},
		{"A.kt", kotlin, []string{"x.toInt()"}},
	} {
		lang := lexctx.LangFromPath(tc.path)
		for _, call := range tc.calls {
			if got := ScanFile(tc.path, lang, []byte(fmt.Sprintf(tc.src, call))); len(got) > 0 {
				t.Errorf("%s: %s is reported", tc.path, call)
			}
			open := strings.IndexByte(call, '(')
			for _, other := range []string{"数" + call, call[:open] + "数" + call[open:]} {
				if got := ScanFile(tc.path, lang, []byte(fmt.Sprintf(tc.src, other))); len(got) == 0 {
					t.Errorf("%s: %s is not reported", tc.path, other)
				}
			}
		}
	}
	for _, word := range []string{"if", "for", "while", "switch", "catch", "with", "else", "do", "try", "default"} {
		src := "const n = parseInt(x);\nmodule.exports = {\n  " + word + "数(n) {\n    execSync('kill ' + n);\n  },\n};\n"
		if got := ScanFile("a.js", lexctx.LangJavaScript, []byte(src)); len(got) == 0 {
			t.Errorf("method %s数 is not reported", word)
		}
	}
}

// In Python a bare quote() escapes for the shell only when it is the one from
// shlex or pipes.
func TestNeutralizedPythonQuote(t *testing.T) {
	const call = "\ndef a(x):\n    os.system('echo ' + quote(x))\n"
	for _, tc := range []struct {
		name, src string
		reported  bool
	}{
		{"from shlex", "from shlex import quote\n" + call, false},
		{"from pipes", "from pipes import quote\n" + call, false},
		{"among others", "from shlex import split, quote\n" + call, false},
		{"in parentheses", "from shlex import (\n    split,\n    quote,\n)\n" + call, false},
		{"over lines", "from shlex import split, \\\n    quote\n" + call, false},
		{"either of the two", "try:\n    from shlex import quote\nexcept ImportError:\n    from pipes import quote\n" + call, false},
		{"in the function", "def a(x):\n    from shlex import quote\n    os.system('echo ' + quote(x))\n", false},
		{"with a comment", "from shlex import quote  # for the shell\n" + call, false},
		{"used elsewhere", "from shlex import quote\n\ndef b(xs):\n    return ' '.join(map(quote, xs)) + quote('a')\n" + call, false},
		{"another object's", "from shlex import quote\n\ndef b(p):\n    p.quote = 1\n" + call, false},
		{"longer names", "from shlex import quote\nquote_all = unquote = 1\n" + call, false},

		{"in a list", "from shlex import quote\n\ndef b(xs):\n    return [quote(v) for v in xs]\n" + call, false},

		{"no import", call, true},
		{"something else from shlex", "from shlex import split\n" + call, true},
		{"set before the import", "quote = str\nfrom shlex import quote\n" + call, true},
		{"the module only", "import shlex\n" + call, true},
		{"its own", "def quote(s):\n    return '\"' + s + '\"'\n" + call, true},
		{"its own, behind the import", "from shlex import quote\n\ndef quote(s):\n    return s\n" + call, true},
		{"a class", "from shlex import quote\n\nclass quote(str): pass\n" + call, true},
		{"set again", "from shlex import quote\nquote = str\n" + call, true},
		{"set again, unpacked", "from shlex import quote\nquote, b = str, 1\n" + call, true},
		{"a parameter", "from shlex import quote\n\ndef b(x, quote):\n    os.system('echo ' + quote(x))\n", true},
		{"from urllib", "from urllib.parse import quote\n" + call, true},
		{"from urllib too", "from shlex import quote\nfrom urllib.parse import quote\n" + call, true},
		{"from urllib too, in parentheses", "from shlex import quote\nfrom urllib.parse import (\n    quote,\n    unquote,\n)\n" + call, true},
		{"anything from elsewhere", "from shlex import quote\nfrom helpers import *\n" + call, true},
		{"another one under its name", "from shlex import join as quote\n" + call, true},
		{"another one under its name too", "from shlex import quote, join as quote\n" + call, true},
		{"under another name", "from shlex import quote as q\n" + call, true},
		{"in a comment", "# from shlex import quote\n" + call, true},
		{"in a string", "DOC = '''\nfrom shlex import quote\n'''\n" + call, true},
		{"from another shlex", "from helpers.shlex import quote\n" + call, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanFile("a.py", lexctx.LangPython, []byte(tc.src))
			if (len(got) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v\n%s", len(got) > 0, tc.reported, tc.src)
			}
		})
	}
}
