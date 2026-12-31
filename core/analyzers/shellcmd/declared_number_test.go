package shellcmd

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A parameter declared as a number holds no shell syntax (#1438). Only the parameter of the
// function right around the call counts, and only while its name is plainly read.
func TestDeclaredNumberParameter(t *testing.T) {
	java := func(params, body string) string { return "class A {\n  void z(" + params + ") {\n" + body + "  }\n}\n" }
	kotlin := func(params, body string) string { return "fun z(" + params + ") {\n" + body + "}\n" }
	goFn := func(params, body string) string { return "package a\n\nfunc z(" + params + ") {\n" + body + "}\n" }
	csharp := func(params, body string) string {
		return "class A {\n  void Z(" + params + ")\n  {\n" + body + "  }\n}\n"
	}
	const (
		jv = "    Runtime.getRuntime().exec(\"x \" + n);\n"
		kt = "    Runtime.getRuntime().exec(\"x \" + n)\n"
		gf = "\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"x %d\", n)).Run()\n"
		cs = "    Process.Start(\"cmd.exe\", \"/c x \" + n);\n"
	)
	for _, c := range []struct {
		name, path, src string
		reported        bool
	}{
		{"java", "A.java", java("long n", jv), false},
		{"java, annotated and final", "A.java", java("@RequestParam(\"n\") final int n, String s", jv), false},
		{"java, read before", "A.java", java("long n", "    if (n > 5) {\n      log(n);\n    }\n"+jv), false},
		{"kotlin", "a.kt", kotlin("n: Long", kt), false},
		{"kotlin, in the text", "a.kt", kotlin("s: String, n: Int", "    Runtime.getRuntime().exec(\"x $n\")\n"), false},
		{"go", "a.go", goFn("n int", gf), false},
		{"go, two of a type", "a.go", goFn("s string, m, n int64", "\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"x %d %03d\", m, n)).Run()\n"), false},
		{"go, with two results", "a.go", "package a\n\nfunc z(n int) (string, error) {\n" + gf + "}\n", false},
		{"csharp", "A.cs", csharp("int n", cs), false},
		{"csharp, in the text", "A.cs", csharp("int n", "    Process.Start(\"cmd.exe\", $\"/c x {n}\");\n"), false},
		{"csharp, converted at the call", "A.cs", csharp("string s", "    Process.Start(\"cmd.exe\", \"/c x \" + int.Parse(s));\n"), false},

		{"java, a text", "A.java", java("String n", jv), true},
		{"java, a text beside it", "A.java", java("long n, String s", "    Runtime.getRuntime().exec(\"x \" + n + s);\n"), true},
		{"java, many numbers", "A.java", java("long[] n", jv), true},
		{"java, a list of numbers", "A.java", java("List<Integer> n", jv), true},
		{"java, a character", "A.java", java("char n", jv), true},
		{"java, made a character", "A.java", java("int n", "    Runtime.getRuntime().exec(\"x \" + (char) n);\n"), true},
		{"java, an entry", "A.java", java("int n", "    Runtime.getRuntime().exec(\"x \" + names[n]);\n"), true},
		{"java, found by it", "A.java", java("int n", "    Runtime.getRuntime().exec(\"x \" + find(n));\n"), true},
		{"java, a field of the name", "A.java", java("int n", "    Runtime.getRuntime().exec(\"x \" + this.n);\n"), true},
		{"java, a loop's", "A.java", java("long n", "    for (String n : all) {\n  "+jv+"    }\n"), true},
		{"java, a lambda's", "A.java", java("long n", "    all.forEach(n -> {\n  "+jv+"    });\n"), true},
		{"java, a method within", "A.java", java("long n", "    run(new B() {\n      void b(String n) {\n    "+jv+"      }\n    });\n"), true},
		{"java, of the method above", "A.java", "class A {\n  void a(long n) {\n    use(n);\n  }\n  void b(String n) {\n" + jv + "  }\n}\n", true},
		{"java, of a method on the same line", "A.java", "class A {\n  void a(long n) {} void b(String n) {\n" + jv + "  }\n}\n", true},
		{"java, of an open method on the same line", "A.java", "class A {\n  void a(long n) { run(new B() { void b(String n) {\n" + jv + "  }});}\n}\n", true},
		{"java, a field for another method", "A.java", "class A {\n  String n;\n  void a(long n) {\n    use(n);\n  }\n  void b() {\n" + jv + "  }\n}\n", true},
		{"kotlin, a text", "a.kt", kotlin("n: String", kt), true},
		{"kotlin, a function that gives numbers", "a.kt", kotlin("n: (String) -> Int", "    Runtime.getRuntime().exec(\"x \" + n)\n"), true},
		{"kotlin, hidden", "a.kt", kotlin("n: Long", "    val n = read()\n"+kt), true},
		{"kotlin, a lambda's", "a.kt", kotlin("n: Long", "    all.forEach { n ->\n    "+kt+"    }\n"), true},
		{"kotlin, a branch's", "a.kt", kotlin("n: Long", "    when (val n = read()) {\n      else -> {\n    "+kt+"      }\n    }\n"), true},
		{"kotlin, a character moved by it", "a.kt", kotlin("n: Int", "    Runtime.getRuntime().exec(\"x \" + ('A' + n))\n"), true},
		{"go, a text", "a.go", goFn("n string", gf), true},
		{"go, a character", "a.go", goFn("n int", "\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"x %c\", n)).Run()\n"), true},
		{"go, a text beside it", "a.go", goFn("n int, s string", "\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"x %d %s\", n, s)).Run()\n"), true},
		{"go, a text under a number's verb", "a.go", goFn("n int, s string", "\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"x %d %d\", n, s)).Run()\n"), true},
		{"go, a format from elsewhere", "a.go", goFn("n int, f string", "\texec.Command(\"sh\", \"-c\", fmt.Sprintf(f, n)).Run()\n"), true},
		{"go, a joined format", "a.go", goFn("n int, f string", "\texec.Command(\"sh\", \"-c\", fmt.Sprintf(\"x %d\"+f, n)).Run()\n"), true},
		{"go, a loop's", "a.go", goFn("n int", "\tfor _, n := range all {\n\t"+gf+"\t}\n"), true},
		{"go, hidden", "a.go", goFn("n int", "\tif n := read(); n != \"\" {\n\t"+gf+"\t}\n"), true},
		{"go, a function within", "a.go", goFn("n int", "\trun(func(n string) {\n\t"+gf+"\t})\n"), true},
		{"csharp, a text", "A.cs", csharp("string n", cs), true},
		{"csharp, a loop's", "A.cs", csharp("int k", "    foreach (var n in all) {\n  "+cs+"    }\n"), true},
		{"csharp, a pattern's", "A.cs", csharp("int k", "    if (o is string n) {\n  "+cs+"    }\n"), true},
		{"csharp, in the tuple it returns", "A.cs", "class A {\n  (bool ok, int n) Z(string n) {\n" + cs + "  }\n}\n", true},
		{"csharp, in a task's tuple", "A.cs", "class A {\n  string n;\n  async Task<(bool ok, int n)> Z(string s) {\n" + cs + "  }\n}\n", true},
		{"csharp, in a tuple", "A.cs", csharp("(int n, string s) p", cs), true},
	} {
		if got := len(ScanFile(c.path, lexctx.LangFromPath(c.path), []byte(c.src))) > 0; got != c.reported {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.reported)
		}
	}
}
