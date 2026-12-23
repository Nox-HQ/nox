package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A value declared as a number, a date or a UUID holds no text a sink could
// read as syntax (#1413).
func TestTypedValuesCarryNoTaint(t *testing.T) {
	java := func(params, body string) string {
		return "class A {\n  @GetMapping(\"/x\")\n  public String x(" + params + ") {\n" + body + "    return \"ok\";\n  }\n}\n"
	}
	kotlin := func(params, body string) string {
		return "class A {\n  @GetMapping(\"/x\")\n  fun x(" + params + "): String {\n" + body + "    return \"ok\"\n  }\n}\n"
	}
	for _, tc := range []struct {
		name, path string
		lang       lexctx.Lang
		src        string
		reported   bool
	}{
		{"java text", "A.java", lexctx.LangJava, java("@RequestParam String id", "    Runtime.getRuntime().exec(\"order \" + id);\n"), true},
		{"java Long", "A.java", lexctx.LangJava, java("@RequestParam Long id", "    Runtime.getRuntime().exec(\"order \" + id);\n"), false},
		{"java final long with arguments", "A.java", lexctx.LangJava, java("@RequestParam(value = \"id\", required = false) final long id", "    Runtime.getRuntime().exec(\"order \" + id);\n"), false},
		{"java qualified UUID", "A.java", lexctx.LangJava, java("@PathVariable java.util.UUID id", "    Runtime.getRuntime().exec(\"order \" + id);\n"), false},
		{"java date", "A.java", lexctx.LangJava, java("@RequestParam LocalDate day", "    Runtime.getRuntime().exec(\"day \" + day);\n"), false},
		{"java unknown type", "A.java", lexctx.LangJava, java("@RequestParam OrderId id", "    Runtime.getRuntime().exec(\"order \" + id);\n"), true},
		{"java Object", "A.java", lexctx.LangJava, java("@RequestParam Object id", "    Runtime.getRuntime().exec(\"order \" + id);\n"), true},
		{"java text beside a list of numbers", "A.java", lexctx.LangJava, java("@RequestParam List<Long> ids, @RequestParam String q", "    Runtime.getRuntime().exec(\"q \" + q);\n"), true},
		{"java text beside a number", "A.java", lexctx.LangJava, java("@RequestParam Long id, @RequestParam String body", "    Runtime.getRuntime().exec(\"order \" + id + body);\n"), true},
		{"java text named like the number elsewhere", "A.java", lexctx.LangJava, "class A {\n  public String a(@RequestParam Long id) {\n    return \"\" + id;\n  }\n  public String b(@RequestParam String id) {\n    Runtime.getRuntime().exec(\"order \" + id);\n    return \"\";\n  }\n}\n", true},
		{"java local number", "A.java", lexctx.LangJava, java("@RequestParam String q", "    int n = count(q);\n    Runtime.getRuntime().exec(\"n \" + n);\n"), false},
		{"java local text", "A.java", lexctx.LangJava, java("@RequestParam String q", "    String n = trim(q);\n    Runtime.getRuntime().exec(\"n \" + n);\n"), true},
		{"java var", "A.java", lexctx.LangJava, java("@RequestParam String q", "    var n = trim(q);\n    Runtime.getRuntime().exec(\"n \" + n);\n"), true},
		{"java number in one block, text in another", "A.java", lexctx.LangJava, java("@RequestParam String q", "    if (a) {\n      int n = count(q);\n    }\n    if (b) {\n      String n = trim(q);\n      Runtime.getRuntime().exec(\"n \" + n);\n    }\n"), true},
		{"java text set after its declaration in another block", "A.java", lexctx.LangJava, java("@RequestParam String q", "    if (a) {\n      int n = count(q);\n    }\n    String n;\n    n = trim(q);\n    Runtime.getRuntime().exec(\"n \" + n);\n"), true},
		{"java helper with a number", "A.java", lexctx.LangJava, java("@RequestParam String q", "    save(q);\n") + "class B {\n  void save(long n) {\n    Runtime.getRuntime().exec(\"n \" + n);\n  }\n}\n", false},
		{"java helper with text", "A.java", lexctx.LangJava, java("@RequestParam String q", "    save(q);\n") + "class B {\n  void save(String n) {\n    Runtime.getRuntime().exec(\"n \" + n);\n  }\n}\n", true},
		{"java helper, text after a number", "A.java", lexctx.LangJava, java("@RequestParam String q", "    save(1, q);\n") + "class B {\n  void save(long k, String n) {\n    Runtime.getRuntime().exec(\"n \" + n);\n  }\n}\n", true},
		{"java call in a number's value", "A.java", lexctx.LangJava, java("@RequestParam String q", "    int n = jdbcTemplate.update(\"DELETE FROM t WHERE q = '\" + q + \"'\");\n"), true},
		{"java brace on the next line", "A.java", lexctx.LangJava, "class A {\n  public String x(@RequestParam Long id)\n  {\n    Runtime.getRuntime().exec(\"order \" + id);\n    return \"\";\n  }\n}\n", false},
		{"java route on the same line", "A.java", lexctx.LangJava, "class A {\n  @GetMapping(\"/x\") public String x(@RequestParam Long id) {\n    Runtime.getRuntime().exec(\"order \" + id);\n    return \"\";\n  }\n}\n", false},
		{"kotlin route on the same line", "A.kt", lexctx.LangKotlin, "class A {\n  @GetMapping(\"/x\") fun x(@RequestParam id: Long): String {\n    Runtime.getRuntime().exec(\"order \" + id)\n    return \"\"\n  }\n}\n", false},
		{"kotlin text, and a number of that name in a block", "A.kt", lexctx.LangKotlin, kotlin("@RequestParam n: String", "    Runtime.getRuntime().exec(\"order \" + n)\n    later {\n      val n: Int = 1\n      log(n)\n    }\n"), true},
		{"go helper with a UUID", "a.go", lexctx.LangGo, "package a\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query().Get(\"q\")\n\trun(find(q))\n}\n\nfunc run(n uuid.UUID) {\n\texec.Command(\"sh\", \"-c\", fmt.Sprint(\"kill \", n)).Run()\n}\n", false},
		{"java record found by a number", "A.java", lexctx.LangJava, java("@PathVariable Long id", "    Request r = requests.find(id);\n    Runtime.getRuntime().exec(\"run \" + r.getSubject());\n"), true},
		{"java record found by a number, at the call", "A.java", lexctx.LangJava, java("@PathVariable Long id", "    Runtime.getRuntime().exec(\"run \" + requests.find(id).getSubject());\n"), true},
		{"java number written out", "A.java", lexctx.LangJava, java("@PathVariable Long id", "    Runtime.getRuntime().exec(\"run \" + String.valueOf(id));\n"), false},
		{"java number in brackets", "A.java", lexctx.LangJava, java("@PathVariable Long id", "    Runtime.getRuntime().exec(\"run \" + (id + 1));\n"), false},
		{"java number and a record found by another", "A.java", lexctx.LangJava, java("@PathVariable Long id, @PathVariable Long k", "    Runtime.getRuntime().exec(\"run \" + requests.find(k) + id);\n"), true},
		{"java number after a call for something else", "A.java", lexctx.LangJava, java("@PathVariable Long id", "    Runtime.getRuntime().exec(prefix(name) + id);\n"), false},
		{"java number and the record found by it", "A.java", lexctx.LangJava, java("@PathVariable Long id", "    Runtime.getRuntime().exec(requests.find(id) + \" \" + id);\n"), true},
		{"kotlin text", "A.kt", lexctx.LangKotlin, kotlin("@RequestParam id: String", "    Runtime.getRuntime().exec(\"order \" + id)\n"), true},
		{"kotlin Long", "A.kt", lexctx.LangKotlin, kotlin("@RequestParam id: Long", "    Runtime.getRuntime().exec(\"order \" + id)\n"), false},
		{"kotlin Long that may be missing", "A.kt", lexctx.LangKotlin, kotlin("@RequestParam(required = false) id: Long? = null", "    Runtime.getRuntime().exec(\"order \" + id)\n"), false},
		{"kotlin local number", "A.kt", lexctx.LangKotlin, kotlin("@RequestParam q: String", "    val n: Int = count(q)\n    Runtime.getRuntime().exec(\"n \" + n)\n"), false},
		{"kotlin local without a type", "A.kt", lexctx.LangKotlin, kotlin("@RequestParam q: String", "    val n = trim(q)\n    Runtime.getRuntime().exec(\"n \" + n)\n"), true},
		{"csharp local number", "A.cs", lexctx.LangCSharp, "class A {\n  public void X() {\n    int n = Count(Request.Query[\"q\"]);\n    Process.Start(\"sh\", \"-c \" + n);\n  }\n}\n", false},
		{"csharp local that may be missing", "A.cs", lexctx.LangCSharp, "class A {\n  public void X() {\n    Guid? n = Find(Request.Query[\"q\"]);\n    Process.Start(\"sh\", \"-c \" + n);\n  }\n}\n", false},
		{"csharp local text", "A.cs", lexctx.LangCSharp, "class A {\n  public void X() {\n    string n = Trim(Request.Query[\"q\"]);\n    Process.Start(\"sh\", \"-c \" + n);\n  }\n}\n", true},
		{"csharp helper with a number", "A.cs", lexctx.LangCSharp, "class A {\n  public void X() {\n    string q = Request.Query[\"q\"];\n    Run(q);\n  }\n  void Run([Range(1, 9)] int n = 1) {\n    Process.Start(\"sh\", \"-c \" + n);\n  }\n}\n", false},
		{"csharp helper with text", "A.cs", lexctx.LangCSharp, "class A {\n  public void X() {\n    string q = Request.Query[\"q\"];\n    Run(q);\n  }\n  void Run(string n) {\n    Process.Start(\"sh\", \"-c \" + n);\n  }\n}\n", true},
		{"go helper with a number", "a.go", lexctx.LangGo, "package a\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query().Get(\"q\")\n\trun(count(q))\n}\n\nfunc run(n int) {\n\texec.Command(\"sh\", \"-c\", fmt.Sprint(\"kill \", n)).Run()\n}\n", false},
		{"go helper with text", "a.go", lexctx.LangGo, "package a\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query().Get(\"q\")\n\trun(q)\n}\n\nfunc run(n string) {\n\texec.Command(\"sh\", \"-c\", \"kill \"+n).Run()\n}\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := analyzeRuleIDs(t, tc.path, tc.lang, tc.src)
			got = slices.DeleteFunc(got, func(id string) bool { return id == "TAINT-014" })
			if (len(got) > 0) != tc.reported {
				t.Errorf("findings = %v, want reported = %v\n%s", got, tc.reported, tc.src)
			}
		})
	}
}
