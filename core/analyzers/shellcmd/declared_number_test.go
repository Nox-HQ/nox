package shellcmd

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A declared number holds no text that could change the command (#1438).
func TestDeclaredNumbers(t *testing.T) {
	java := func(params, body string) string {
		return "class A {\n  void z(" + params + ") {\n    " + body + "\n  }\n}\n"
	}
	goFn := func(params, body string) string {
		return "package a\n\nimport \"fmt\"\n\nfunc z(" + params + ") {\n\t" + body + "\n}\n"
	}
	const (
		run   = `Runtime.getRuntime().exec("x " + n);`
		goRun = `exec.Command("sh", "-c", fmt.Sprintf("x %d", n)).Run()`
	)
	for name, c := range map[string]struct {
		path, src string
		want      bool
	}{
		"java":                        {"A.java", java("long n", run), false},
		"java, a local one":           {"A.java", java("String s", "int n = count(s);\n    "+run), true},
		"java, a text":                {"A.java", java("String n", run), true},
		"java, both":                  {"A.java", java("long n, String s", `Runtime.getRuntime().exec("x " + n + s);`), true},
		"java, a loop's":              {"A.java", java("long n, List<String> all", "for (String n : all) {\n      "+run+"\n    }"), true},
		"java, a lambda's":            {"A.java", java("long n, List<String> all", "all.forEach(n -> {\n      "+run+"\n    });"), true},
		"java, what it leads to":      {"A.java", java("int n, String[] names", `Runtime.getRuntime().exec("x " + names[n]);`), true},
		"java, found by it":           {"A.java", java("long n", `Runtime.getRuntime().exec("x " + find(n));`), true},
		"java, a character":           {"A.java", java("int n", `Runtime.getRuntime().exec("x " + (char) n);`), true},
		"java, of the method above":   {"A.java", "class A {\n  void a(long n) {\n    use(n);\n  }\n  void b(String n) {\n    " + run + "\n  }\n}\n", true},
		"java, a type of its own":     {"A.java", java("Date n", run), true},
		"java, a method of the name":  {"A.java", "class A {\n  String n() { return s; }\n  void z(long n) {\n    Runtime.getRuntime().exec(\"x \" + n());\n  }\n}\n", true},
		"go, a time":                  {"a.go", "package a\n\nimport (\n\t\"fmt\"\n\t\"time\"\n)\n\nfunc z(n time.Time) {\n\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"x %v\", n)).Run()\n}\n", true},
		"go, as a value":              {"a.go", goFn("n int", `exec.Command("sh", "-c", fmt.Sprintf("x %v", n)).Run()`), false},
		"go, a number beside a time":  {"a.go", "package a\n\nimport (\n\t\"fmt\"\n\t\"time\"\n)\n\nfunc z(at time.Time, n int) {\n\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"x %v\", n)).Run()\n}\n", false},
		"go, an own fmt":              {"a.go", goFn("n int", "fmt := printer{}\n\t"+goRun), true},
		"go, a fmt handed in":         {"a.go", "package a\n\nfunc z(fmt printer, n int) {\n\t" + goRun + "\n}\n", true},
		"java, a method, spaced":      {"A.java", "class A {\n  void z(long n) {\n    Runtime.getRuntime().exec(\"x \" + n ());\n  }\n}\n", true},
		"java, a field before it":     {"A.java", "class A {\n  String n;\n  void z() {\n    " + run + "\n    int n = 1;\n  }\n}\n", true},
		"go, a time elsewhere":        {"a.go", goFn("n int", goRun) + "\nfunc other(n time.Time) {}\n", true}, // a limit: the name is a time, too
		"go, a literal's":             {"a.go", goFn("n int", "each(func(n string) { "+goRun+" })"), true},
		"kotlin, it":                  {"a.kt", "fun z(it: Long, all: List<String>) {\n    all.forEach {\n        Runtime.getRuntime().exec(\"x \" + it)\n    }\n}\n", true},
		"java, an own str":            {"A.java", "class A {\n  String str(long n) { return names[(int) n]; }\n  void z(long n) {\n    Runtime.getRuntime().exec(\"x \" + str(n));\n  }\n}\n", true},
		"python, str":                 {"a.py", "def z(s):\n    os.system('x ' + str(int(s)))\n", false},
		"python, a str handed in":     {"a.py", "def z(s, str):\n    os.system('x ' + str(int(s)))\n", true},
		"go, a time, spaced":          {"a.go", "package a\n\nimport (\n\t\"fmt\"\n\t\"time\"\n)\n\nfunc z(n time. /* x */ Time) {\n\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"x %v\", n)).Run()\n}\n", true},
		"go, another fmt":             {"a.go", "package a\n\nimport \"example.org/fmt\"\n\nvar name = \"fmt\"\n\nfunc z(n int) {\n\t" + goRun + "\n}\n", true},
		"go, an own String":           {"a.go", goFn("n int", `exec.Command("sh", "-c", "x "+String(n)).Run()`), true},
		"js, an own str":              {"a.js", "const str = 'a';\nfunction z(n) {\n  child_process.exec('x ' + String(parseInt(n)));\n}\n", false},
		"js, an own String":           {"a.js", "function String(a) { return names[a]; }\nfunction z(n) {\n  child_process.exec('x ' + String(parseInt(n)));\n}\n", true},
		"two on a line":               {"A.java", "class A { void y(String n) { Runtime.getRuntime().exec(\"x \" + n); } void z(long n) { Runtime.getRuntime().exec(\"x \" + n); } }\n", true},
		"go, a joined format":         {"a.go", goFn("n int", `exec.Command("sh", "-c", fmt.Sprintf("x " + "%c", n)).Run()`), true},
		"kotlin":                      {"a.kt", "fun z(n: Long) {\n    Runtime.getRuntime().exec(\"x \" + n)\n}\n", false},
		"kotlin, in the text":         {"a.kt", "fun z(n: Long) {\n    Runtime.getRuntime().exec(\"x $n\")\n}\n", false},
		"kotlin, a text":              {"a.kt", "fun z(n: String) {\n    Runtime.getRuntime().exec(\"x \" + n)\n}\n", true},
		"csharp":                      {"A.cs", java("int n", `Process.Start("cmd.exe", "/c x " + n);`), false},
		"csharp, a text":              {"A.cs", java("string n", `Process.Start("cmd.exe", "/c x " + n);`), true},
		"csharp, converted":           {"A.cs", java("string s", `Process.Start("cmd.exe", "/c x " + int.Parse(s));`), false},
		"csharp, an own Number":       {"A.cs", "class A {\n  string Number(string s) => s;\n  void z(string s) {\n    Process.Start(\"cmd.exe\", \"/c \" + Number(s));\n  }\n}\n", true},
		"csharp, an own escape":       {"A.cs", java("string s", `Process.Start("cmd.exe", "/c " + shellEscape(s));`), true},
		"go, an own Number":           {"a.go", goFn("s string", `exec.Command("sh", "-c", fmt.Sprintf("echo %s", Number(s))).Run()`), true},
		"go, an own Integer":          {"a.go", goFn("s string", `exec.Command("sh", "-c", "echo "+Integer(s)).Run()`), true},
		"java, an own Number":         {"A.java", java("String s", `Runtime.getRuntime().exec("x " + Number(s));`), true},
		"python, an own Number":       {"a.py", "def z(s):\n    os.system('x ' + Number(s))\n", true},
		"python, a character":         {"a.py", "def z(s):\n    os.system('x %c' % int(s))\n", true},
		"python, a named one":         {"a.py", "def z(s):\n    os.system('x %(n)c' % {'n': int(s)})\n", true},
		"python, one in braces":       {"a.py", "def z(s):\n    os.system(f'x {int(s):c}')\n", true},
		"python, a percent":           {"a.py", "def z(s):\n    os.system('x 100% complete ' + str(int(s)))\n", false},
		"python, a rest, far off":     {"a.py", "def z(s):\n    os.system('x 100% complete ' + str(int\n                    (s) % 10))\n", false},
		"python, a rest":              {"a.py", "def z(s):\n    os.system('x 100% complete ' + str(int(s) % 10))\n", false},
		"python, a format in a call":  {"a.py", "def z(s):\n    os.system(str('x %c') % int(s))\n", true},
		"python, joined, a character": {"a.py", "def z(s):\n    os.system(('x ' + '%c') % int(s))\n", true},
		"python, filled in":           {"a.py", "def z(s):\n    os.system('x %d' % int(s))\n", false},
		"go, digits of a number":      {"a.go", goFn("n int", `exec.Command("sh", "-c", fmt.Sprintf("echo %.8x", n)).Run()`), false},
		"go, behind quotes":           {"a.go", goFn("n int", "exec.Command(\"sh\", \"-c\", fmt.Sprintf(\"echo 'count' %v\", n)).Run()"), false},
		"go, in open quotes":          {"a.go", goFn("a string", "exec.Command(\"sh\", \"-c\", fmt.Sprintf(\"echo 'a %s\", shellescape(a))).Run()"), true},
		"go, a written percent":       {"a.go", goFn("n int", "exec.Command(\"sh\", \"-c\", fmt.Sprintf(\"echo %%c %d\", n)).Run()"), false},
		"go, in quotes in quotes":     {"a.go", goFn("a string", "exec.Command(\"sh\", \"-c\", fmt.Sprintf(`echo \"$(echo \"%s\")\"`, shellescape(a))).Run()"), true},
		"go, behind a command":        {"a.go", goFn("a string", "exec.Command(\"sh\", \"-c\", fmt.Sprintf(`echo \"$(date)\" %s`, shellescape(a))).Run()"), false},
		"go, a command in it":         {"a.go", goFn("a string", "exec.Command(\"sh\", \"-c\", fmt.Sprintf(\"kill $(cat %s)\", shellescape(a))).Run()"), false},
		"go, an escape in quotes":     {"a.go", goFn("a string", "exec.Command(\"sh\", \"-c\", fmt.Sprintf(\"echo '%s'\", shellescape(a))).Run()"), true},
		"go, a number in quotes":      {"a.go", goFn("n int", "exec.Command(\"sh\", \"-c\", fmt.Sprintf(\"echo '%d'\", n)).Run()"), false},
		"go, an escape cut off":       {"a.go", goFn("a, b string", `exec.Command("sh", "-c", fmt.Sprintf("echo %.5s %s", shellescape(a), shellescape(b))).Run()`), true},
		"csharp, in three":            {"A.cs", java("int n", `Process.Start("cmd.exe", "/c", "x " + n);`), false},
		"two on one line":             {"A.java", "class A {\n  void a(long n) { use(n); } void b(String n) { " + run + " }\n}\n", true},
		"go":                          {"a.go", goFn("n int", goRun), false},
		"go, a text":                  {"a.go", goFn("n string", goRun), true},
		"go, shadowed":                {"a.go", goFn("n int, all []string", "for _, n := range all {\n\t\t"+goRun+"\n\t}"), true},
		"go, as a character":          {"a.go", goFn("n int", `exec.Command("sh", "-c", fmt.Sprintf("x %c", n)).Run()`), true},
		"go, as a quoted one":         {"a.go", goFn("n int", `exec.Command("sh", "-c", fmt.Sprintf("x %q", n)).Run()`), true},
		"go, in an escape":            {"a.go", goFn("n int", `exec.Command("sh", "-c", fmt.Sprintf("x \x25c", n)).Run()`), true},
		"go, with a width":            {"a.go", goFn("n int", `exec.Command("sh", "-c", fmt.Sprintf("x %05d 100%%", n)).Run()`), false},
		"go, a rune":                  {"a.go", goFn("n int", `exec.Command("sh", "-c", "x "+string(n)).Run()`), true},
		"go, another text":            {"a.go", goFn("n int, f string", `exec.Command("sh", "-c", fmt.Sprintf(f, n)).Run()`), true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := len(ScanFile(c.path, lexctx.LangFromPath(c.path), []byte(c.src))) > 0; got != c.want {
				t.Errorf("reported = %v, want %v\n%s", got, c.want, c.src)
			}
		})
	}
}
