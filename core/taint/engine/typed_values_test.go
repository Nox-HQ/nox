package engine

import (
	"slices"
	"strings"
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
		{"java date", "A.java", lexctx.LangJava, java("@RequestParam java.time.LocalDate day", "    Runtime.getRuntime().exec(\"day \" + day);\n"), false},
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
		{"go helper with a UUID", "a.go", lexctx.LangGo, "package a\n\nimport \"github.com/google/uuid\"\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query().Get(\"q\")\n\trun(find(q))\n}\n\nfunc run(n uuid.UUID) {\n\texec.Command(\"sh\", \"-c\", fmt.Sprint(\"kill \", n)).Run()\n}\n", false},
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

// Where a number leads to other text, the finding stays. The sinks are SQL and
// paths: no second rule reports those.
func TestTypedValuesThatLeadToText(t *testing.T) {
	java := func(imports, param, sql string) string {
		return imports + "class A {\n  @GetMapping(\"/x\")\n  public String x(" + param + ") {\n    jdbcTemplate.queryForList(\"SELECT * FROM t WHERE a = \" + " + sql + ");\n    return \"ok\";\n  }\n}\n"
	}
	kotlin := func(imports, param, sql string) string {
		return imports + "class A {\n  @GetMapping(\"/x\")\n  fun x(" + param + "): String {\n    jdbcTemplate.queryForList(\"SELECT * FROM t WHERE a = \" + " + sql + ")\n    return \"ok\"\n  }\n}\n"
	}
	csharp := func(imports, typ, sql string) string {
		return imports + "class A {\n  public void X() {\n    " + typ + " n = Count(Request.Query[\"q\"]);\n    var c = new SqlCommand(\"SELECT * FROM t WHERE a = \" + " + sql + ");\n  }\n}\n"
	}
	golang := func(imports, typ, path string) string {
		return "package a\n\n" + imports + "\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tq := r.URL.Query().Get(\"q\")\n\trun(count(q))\n}\n\nfunc run(n " + typ + ") {\n\tos.ReadFile(\"/data/\" + " + path + ")\n}\n"
	}
	request := func(url string) string {
		return "class A {\n  @GetMapping(\"/x\")\n  public String x(@RequestParam long n) {\n    return restTemplate.getForObject(" + url + ", String.class);\n  }\n}\n"
	}
	const jv, kt, cs, gg = "A.java", "A.kt", "A.cs", "a.go"
	const long = "@RequestParam long n"
	for _, tc := range []struct {
		name, path, src string
		reported        bool
	}{
		// The controls: the same sinks with text, and with the number itself.
		{"java text", jv, java("", "@RequestParam String n", "n"), true},
		{"java number", jv, java("", long, "n"), false},
		{"kotlin text", kt, kotlin("", "@RequestParam n: String", "n"), true},
		{"kotlin number", kt, kotlin("", "@RequestParam n: Long", "n"), false},
		{"csharp text", cs, csharp("", "string", "n"), true},
		{"csharp number", cs, csharp("", "int", "n"), false},
		{"go text", gg, golang("", "string", "n"), true},
		{"go number", gg, golang("", "int", "fmt.Sprint(n)"), false},

		{"java number after a minus", jv, java("", long, "\"10-\" + n"), true},
		{"csharp number after a minus", cs, csharp("", "int", "\"10-\" + n"), true},
		{"java number after a minus and a space", jv, java("", long, "\"10 - \" + n"), false},
		{"go path after a minus", gg, golang("", "int", "\"a-\" + fmt.Sprint(n)"), false},
		{"csharp format", cs, csharp("", "int", "n.ToString(names[0])"), true},
		{"java date of a class in the package", jv, java("import java.lang.*;\nimport java.util.List;\n", "@RequestParam Date n", "n"), true},
		{"kotlin date of a class in the package", kt, kotlin("import kotlin.*\n", "@RequestParam n: Date", "n"), true},
		{"java long of java.lang", jv, java("import java.lang.*;\n", "@RequestParam Long n", "n"), false},

		// Looked up with the number.
		{"java index", jv, java("", long, "names[n]"), true},
		{"kotlin index", kt, kotlin("", "@RequestParam n: Int", "names[n]"), true},
		{"csharp index", cs, csharp("", "int", "names[n]"), true},
		{"go index", gg, golang("", "int", "names[n]"), true},
		{"space before the parenthesis", jv, java("", long, "names.find (n).getText()"), true},
		{"line break before the parenthesis", jv, java("", long, "names.find\n        (n).getText()"), true},
		{"kotlin call with a type argument", kt, kotlin("", "@RequestParam n: Long", "find<Name>(n).text"), true},
		{"csharp call with a type argument", cs, csharp("", "int", "Find<Name>(n).Text"), true},
		{"kotlin call of a function value", kt, kotlin("", "@RequestParam n: Long", "find!!(n)"), true},
		{"kotlin lambda", kt, kotlin("", "@RequestParam n: Long", "names.first { it.id == n }.text"), true},
		{"kotlin infix call", kt, kotlin("", "@RequestParam n: Long", "(names get n)"), true},
		{"kotlin infix call on the number", kt, kotlin("", "@RequestParam n: Long", "(n nameIn names)"), true},
		{"a method of the number that nox does not know", kt, kotlin("", "@RequestParam n: Long", "n.nameIn(names)"), true},
		{"looked up beside the number", jv, java("", long, "n + names[n]"), true},
		{"looked up inside a kotlin template, beside the number", kt, kotlin("", "@RequestParam n: Int", "n + \"${names[n]}\""), true},
		{"a literal that only names it", kt, kotlin("", "@RequestParam n: Int", "n + \" and n = 1\""), false},

		// The port or the host of a request picks where it goes.
		{"java request to a port", jv, request(`"http://localhost:" + n`), true},
		{"java request to a port, written out", jv, request(`"http://localhost:" + String.valueOf(n) + "/x"`), true},
		{"java request to a port, formatted", jv, request(`String.format("http://localhost:%d/x", n)`), true},
		{"java request to a part of the host", jv, request(`"http://10.0.0." + n + "/x"`), true},
		{"java request to a number as the host", jv, request(`"http://" + n`), true},
		{"java request to a port without a scheme", jv, request(`"//localhost:" + n`), true},
		{"java request to something that ends in a number", jv, request(`base + n`), true},
		{"java request to a path", jv, request(`"http://localhost/orders/" + n`), false},
		{"java request to a path below a base", jv, request(`base + "/orders/" + n`), false},
		{"java request with a query", jv, request(`base + "?id=" + n`), false},
		{"java request to a path, formatted", jv, request(`String.format("http://localhost/orders/%d", n)`), false},

		// Turned into a character.
		{"java cast", jv, java("", long, "(char) n"), true},
		{"java cast of a sum", jv, java("", long, "(char) (n + 1)"), true},
		{"java format as a character", jv, java("", long, "String.format(\"%c\", n)"), true},
		{"java format as a character, padded", jv, java("", long, "String.format(\"%d %-3c\", n, n)"), true},
		{"java format as a character, after a comma", jv, java("", long, "String.format(\"%d, %c\", n, n)"), true},
		{"java format as an upper-case character", jv, java("", long, "String.format(\"%C\", n)"), true},
		{"java format from a variable", jv, java("", long, "String.format(pattern, n)"), true},
		{"java format joined from a literal", jv, java("", long, "String.format(\"%d\" + pattern, n)"), true},
		{"java format in a text block", jv, java("", long, "String.format(\"\"\"\n        %c\"\"\", n)"), true},
		{"java format with a character by its code", jv, java("", long, `String.format("\x25c", n)`), true},
		{"java format with a character by its Unicode number", jv, java("", long, `String.format("\u0025c", n)`), true},
		{"java format with known escapes", jv, java("", long, `String.format("\t\"%d\"\\\n", n)`), false},
		{"java characters at the number", jv, java("", long, "String.valueOf(chars, n, 1)"), true},
		{"java character beside the number", jv, java("", long, `n + ','`), false},
		{"kotlin character moved by the number", kt, kotlin("", "@RequestParam n: Int", "('A' + n)"), true},
		{"kotlin quote inside a text", kt, kotlin("", "@RequestParam n: Int", `n + " it's"`), false},
		{"java format as a number", jv, java("", long, "String.format(\"%05d\", n)"), false},
		{"java written out", jv, java("", long, "String.valueOf(n)"), false},
		{"java toString", jv, java("", "@RequestParam Long n", "n.toString()"), false},
		{"kotlin toChar", kt, kotlin("", "@RequestParam n: Int", "n.toChar()"), true},
		{"kotlin toChar, safe call", kt, kotlin("", "@RequestParam n: Int?", "n?.toChar()"), true},
		{"kotlin toChar of a sum", kt, kotlin("", "@RequestParam n: Int", "(n + 1).toChar()"), true},
		{"kotlin toChar at the end of a chain", kt, kotlin("", "@RequestParam n: Long", "n.toInt().toChar()"), true},
		{"kotlin toString", kt, kotlin("", "@RequestParam n: Long?", "n!!.toString()"), false},
		{"csharp cast", cs, csharp("", "int", "(char)n"), true},
		{"csharp cast to the type in full", cs, csharp("", "int", "(Char)n"), true},
		{"csharp ToString", cs, csharp("", "int", "n.ToString()"), false},
		{"go rune", gg, golang("", "int", "string(rune(n))"), true},
		{"go format as a character", gg, golang("", "int", "fmt.Sprintf(\"%c\", n)"), true},
		{"go format as a quoted character", gg, golang("", "int", "fmt.Sprintf(\"%q\", n)"), true},
		{"go format as a number", gg, golang("", "int", "fmt.Sprintf(\"%d.txt\", n)"), false},
		{"go converted number", gg, golang("", "int", "strconv.FormatInt(int64(n), 10)"), false},

		// A parenthesis inside a literal closes nothing.
		{"go literal parenthesis", gg, golang("", "int", "lookup(\")\", n)"), true},
		{"go literal parenthesis, raw", gg, golang("", "int", "lookup(`)`, n)"), true},
		{"go literal parenthesis, character", gg, golang("", "int", "lookup(')', n)"), true},
		{"go literal parenthesis, escaped quote", gg, golang("", "int", "lookup(\"\\\")\", n)"), true},
		{"java literal parenthesis", jv, java("", long, "lookup(\")\", n)"), true},

		// A type of the same name that is not the one meant.
		{"java date", jv, java("import java.util.Date;\n", "@RequestParam Date n", "n"), false},
		{"java date by its package", jv, java("import java.sql.*;\n", "@RequestParam Date n", "n"), false},
		{"java date in full", jv, java("", "@RequestParam java.util.Date n", "n"), false},
		{"own date in full", jv, java("", "@RequestParam com.example.Date n", "n"), true},
		{"own date imported", jv, java("import com.example.Date;\n", "@RequestParam Date n", "n"), true},
		{"own date beside a package import", jv, java("import java.util.*;\nimport com.example.Date;\n", "@RequestParam Date n", "n"), true},
		{"own date by its package", jv, java("import com.example.*;\n", "@RequestParam Date n", "n"), true},
		{"own date in the same package", jv, java("", "@RequestParam Date n", "n"), true},
		{"own UUID beside another package's wildcard", jv, java("import java.time.*;\n", "@RequestParam UUID n", "n"), true},
		{"java UUID by its package", jv, java("import java.util.*;\n", "@RequestParam UUID n", "n"), false},
		{"date with an unknown wildcard beside the known one", jv, java("import java.util.*;\nimport com.example.*;\n", "@RequestParam Date n", "n"), true},
		{"date with wildcards that have none beside the known one", jv, java("import java.io.*;\nimport java.util.*;\nimport org.springframework.web.bind.annotation.*;\n", "@RequestParam Date n", "n"), false},
		{"type its package does not have", jv, java("", "@RequestParam java.sql.UUID n", "n"), true},
		{"type its package does not have, imported", jv, java("import java.sql.UUID;\n", "@RequestParam UUID n", "n"), true},
		{"date imported by name, with an unknown wildcard", jv, java("import java.util.Date;\nimport com.example.*;\n", "@RequestParam Date n", "n"), false},
		{"Long with an unknown wildcard", jv, java("import com.example.*;\n", "@RequestParam Long n", "n"), false},
		{"own date declared below", jv, java("import java.util.*;\n", "@RequestParam Date n", "n") + "class Date {\n}\n", true},
		{"java Long needs no import", jv, java("", "@RequestParam Long n", "n"), false},
		{"own Long imported", jv, java("import com.example.Long;\n", "@RequestParam Long n", "n"), true},
		{"own type nested", jv, java("import com.example.Shop;\n", "@RequestParam Shop.Date n", "n"), true},
		{"kotlin UUID", kt, kotlin("import java.util.UUID\n", "@RequestParam n: UUID", "n"), false},
		{"kotlin own type under that name", kt, kotlin("import com.example.Text as UUID\n", "@RequestParam n: UUID", "n"), true},
		{"kotlin java type under another's name", kt, kotlin("import java.util.Locale as UUID\n", "@RequestParam n: UUID", "n"), true},
		{"kotlin own type called Long", kt, kotlin("import com.example.Text as Long\n", "@RequestParam n: Long", "n"), true},
		{"kotlin own alias", kt, kotlin("typealias Long = String\n", "@RequestParam n: Long", "n"), true},
		{"csharp Guid", cs, csharp("using System;\n", "Guid", "n"), false},
		{"csharp Guid in full", cs, csharp("", "System.Guid", "n"), false},
		{"csharp own Guid in full", cs, csharp("", "Shop.Guid", "n"), true},
		{"csharp own type under that name", cs, csharp("using Guid = Shop.Text;\n", "Guid", "n"), true},
		{"csharp own Guid declared", cs, csharp("", "Guid", "n") + "struct Guid {\n}\n", true},
		{"go UUID", gg, golang("import \"github.com/google/uuid\"\n", "uuid.UUID", "fmt.Sprint(n)"), false},
		{"go own int", gg, golang("type int string\n", "int", "fmt.Sprint(n)"), true},
		{"go own type of another name", gg, golang("type id string\n", "int", "fmt.Sprint(n)"), false},
		{"go UUID, package named", gg, golang("import uuid \"github.com/gofrs/uuid/v5\"\n", "uuid.UUID", "fmt.Sprint(n)"), false},
		{"go own UUID", gg, golang("import \"example.com/shop/uuid\"\n", "uuid.UUID", "fmt.Sprint(n)"), true},
		{"go own UUID beside the known one", gg, golang("import (\n\tknown \"github.com/google/uuid\"\n\t\"example.com/shop/uuid\"\n)\n", "uuid.UUID", "fmt.Sprint(n)"), true},
		{"go own package under that name", gg, golang("import uuid \"example.com/shop\"\n", "uuid.UUID", "fmt.Sprint(n)"), true},

		// The parameter list is split at its own commas only.
		{"kotlin number after a map", kt, kotlin("", "@RequestParam m: Map<String, Long>, @RequestParam n: Long", "n"), false},
		{"kotlin text after a map", kt, kotlin("", "@RequestParam m: Map<String, Long>, @RequestParam n: String", "n"), true},
		{"kotlin text, and a number inside a function type", kt, kotlin("", "@RequestParam n: String, f: (String, n: Long, Int) -> Unit", "n"), true},
		{"kotlin map that ends in a number", kt, kotlin("", "@RequestParam n: Map<String, Long>", "n"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := analyzeRuleIDs(t, tc.path, lexctx.LangFromPath(tc.path), tc.src)
			if (len(got) > 0) != tc.reported {
				t.Errorf("findings = %v, want reported = %v\n%s", got, tc.reported, tc.src)
			}
		})
	}
}

// The name of a number may be given to a text in the same function, in ways that
// are no assignment: by a loop, a lambda, a pattern.
func TestTypedValuesNamedTwice(t *testing.T) {
	java := func(body string) string {
		return "class A {\n  @GetMapping(\"/x\")\n  public String x(@RequestParam List<String> names, @RequestParam Object q) {\n" + body + "    return \"ok\";\n  }\n}\n"
	}
	kotlin := func(body string) string {
		return "class A {\n  @GetMapping(\"/x\")\n  fun x(@RequestParam n: Long, @RequestParam names: List<String>): String {\n" + body + "    return \"ok\"\n  }\n}\n"
	}
	csharp := func(body string) string {
		return "class A {\n  public void X() {\n    var names = Request.Query[\"q\"];\n" + body + "  }\n}\n"
	}
	golang := func(body string) string {
		return "package a\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\trun(count(r.URL.Query().Get(\"q\")), r.URL.Query()[\"q\"])\n}\n\nfunc run(n int, names []string) {\n" + body + "}\n"
	}
	const (
		sqlK = "jdbcTemplate.queryForList(\"SELECT * FROM t WHERE a = \" + n)"
		sqlJ = "jdbcTemplate.queryForList(\"SELECT * FROM t WHERE a = \" + n);"
		sqlC = "var c = new SqlCommand(\"SELECT * FROM t WHERE a = \" + n);"
		open = "os.ReadFile(\"/data/\" + fmt.Sprint(n))"
	)
	// The engine does not read these calls yet, so nothing depends on the name. A case
	// that stops being one of them has to be checked.
	unread := map[string]bool{}
	for _, name := range []string{"kotlin loop on one line", "kotlin when subject", "go received", "go function literal", "go function literal started", "go function literal kept", "go function literal with a range"} {
		unread[name] = true
	}
	for _, tc := range []struct {
		name, path, src string
		sure            bool // the number is known to be one wherever it is named
	}{
		{"kotlin nothing else", "A.kt", kotlin("    " + sqlK + "\n"), true},
		{"kotlin loop", "A.kt", kotlin("    for (n in names) {\n      " + sqlK + "\n    }\n"), false},
		{"kotlin loop on one line", "A.kt", kotlin("    for (n in names) " + sqlK + "\n"), false},
		{"kotlin loop over pairs", "A.kt", kotlin("    for ((i, n) in names.withIndex()) {\n      " + sqlK + "\n    }\n"), false},
		{"kotlin lambda", "A.kt", kotlin("    names.forEach { n -> " + sqlK + " }\n"), false},
		{"kotlin lambda of two", "A.kt", kotlin("    names.forEachIndexed { n, i -> " + sqlK + " }\n"), false},
		{"kotlin lambda of a pair", "A.kt", kotlin("    pairs.forEach { (n, i) ->\n      " + sqlK + "\n    }\n"), false},
		{"kotlin lambda with a type", "A.kt", kotlin("    names.forEach { n: String -> " + sqlK + " }\n"), false},
		{"kotlin destructuring", "A.kt", kotlin("    run {\n      val (n, i) = names\n      " + sqlK + "\n    }\n"), false},
		{"kotlin when subject", "A.kt", kotlin("    when (val n = names.first()) {\n      else -> " + sqlK + "\n    }\n"), false},
		{"kotlin function inside", "A.kt", kotlin("    fun go(n: String) = " + sqlK + "\n"), false},
		{"kotlin set again without a type", "A.kt", kotlin("    run {\n      val n = names.first()\n      " + sqlK + "\n    }\n"), false},
		{"kotlin lambda beside the declaration", "A.kt", "class A {\n  @GetMapping(\"/x\")\n  fun x(@RequestParam names: List<String>): String {\n    val n: Long = names.sumOf { n -> go(" + sqlK + ") }\n    return \"ok\"\n  }\n}\n", false},
		{"kotlin catch", "A.kt", kotlin("    try {\n      go(names)\n    } catch (n: Exception) {\n      " + sqlK + "\n    }\n"), false},
		{"kotlin number read in many ways", "A.kt", kotlin("    if (n > 3 && n in ids || 2 < n) log(n)\n    for (i in 0..n) go(i, n)\n    val m = if (i == 1) n else n + 1\n    names.forEach { go(it, n) }\n    " + sqlK + "\n"), true},

		{"java nothing else", "A.java", java("    long n = count(q);\n    " + sqlJ + "\n"), true},
		{"java lambda", "A.java", java("    if (a) {\n      long n = count(q);\n    }\n    names.forEach(n -> " + sqlJ[:len(sqlJ)-1] + ");\n"), false},
		{"java lambda of two", "A.java", java("    if (a) {\n      long n = count(q);\n    }\n    names.forEach((n, i) -> {\n      " + sqlJ + "\n    });\n"), false},
		{"java pattern", "A.java", java("    if (a) {\n      long n = count(q);\n    }\n    if (q instanceof String n) {\n      " + sqlJ + "\n    }\n"), false},
		{"java loop", "A.java", java("    if (a) {\n      long n = count(q);\n    }\n    for (String n : names) {\n      " + sqlJ + "\n    }\n"), false},
		{"java lambda with a generic type", "A.java", java("    if (a) {\n      long n = count(q);\n    }\n    go((i, List<String> n) -> {\n      " + sqlJ + "\n    });\n"), false},
		{"java loop over lists", "A.java", java("    if (a) {\n      long n = count(q);\n    }\n    for (List<String> n : names) {\n      " + sqlJ + "\n    }\n"), false},
		{"java loop over arrays", "A.java", java("    if (a) {\n      long n = count(q);\n    }\n    for (String[] n : names) {\n      " + sqlJ + "\n    }\n"), false},
		{"java pattern of a list", "A.java", java("    if (a) {\n      long n = count(q);\n    }\n    if (q instanceof List<String> n) {\n      " + sqlJ + "\n    }\n"), false},
		{"java pattern of an array", "A.java", java("    if (a) {\n      long n = count(q);\n    }\n    if (q instanceof String[] n) {\n      " + sqlJ + "\n    }\n"), false},
		{"java set again", "A.java", java("    long n = count(q);\n    while ((n = next(q)) > 0) {\n      " + sqlJ + "\n    }\n"), true},
		{"java resource", "A.java", java("    if (a) {\n      long n = count(q);\n    }\n    try (Text n = open(q)) {\n      " + sqlJ + "\n    }\n"), false},
		{"java catch", "A.java", java("    if (a) {\n      long n = count(q);\n    }\n    try {\n      go(q);\n    } catch (Exception n) {\n      " + sqlJ + "\n    }\n"), false},
		{"java compared with a number", "A.java", java("    long n = count(q);\n    if (a < b && b > n) { go(m[0] > n ? n : 1); }\n    " + sqlJ + "\n"), true},
		{"java number read in many ways", "A.java", java("    long n = count(q);\n    if (n > 3 && ids.contains(n)) { log(n); }\n    for (int i = 0; i < n; i++) { go(i, n); }\n    long m = a ? n : n + 1;\n    names.forEach(s -> go(s, n));\n    " + sqlJ + "\n"), true},

		{"csharp nothing else", "A.cs", csharp("    int n = Count(names);\n    " + sqlC + "\n"), true},
		{"csharp lambda", "A.cs", csharp("    if (a) {\n      int n = Count(names);\n    }\n    names.ForEach(n => {\n      " + sqlC + "\n    });\n"), false},
		{"csharp loop", "A.cs", csharp("    if (a) {\n      int n = Count(names);\n    }\n    foreach (var n in names) {\n      " + sqlC + "\n    }\n"), false},
		{"csharp pattern", "A.cs", csharp("    if (a) {\n      int n = Count(names);\n    }\n    if (names is string n) {\n      " + sqlC + "\n    }\n"), false},
		{"csharp type that may be missing", "A.cs", csharp("    if (a) {\n      int n = Count(names);\n    }\n    go((string? n) => {\n      " + sqlC + "\n    });\n"), false},
		{"csharp loop over pairs", "A.cs", csharp("    if (a) {\n      int n = Count(names);\n    }\n    foreach (var (n, i) in names) {\n      " + sqlC + "\n    }\n"), false},
		{"csharp out that may be missing", "A.cs", csharp("    if (a) {\n      int n = Count(names);\n    }\n    if (Find(names, out string? n)) {\n      " + sqlC + "\n    }\n"), false},
		{"csharp query", "A.cs", csharp("    if (a) {\n      int n = Count(names);\n    }\n    var all = from n in names select go(n);\n    " + sqlC + "\n"), false},
		{"csharp number read in many ways", "A.cs", csharp("    int n = Count(names);\n    if (n > 3 && ids.Contains(n)) { log(n); }\n    for (int i = 0; i < n; i++) { go(i, n); }\n    var m = a ? n : n + 1;\n    names.ForEach(s => go(s, n));\n    " + sqlC + "\n"), true},
		{"csharp out", "A.cs", csharp("    if (a) {\n      int n = Count(names);\n    }\n    if (Find(names, out var n)) {\n      " + sqlC + "\n    }\n"), false},

		{"go nothing else", "a.go", golang("\t" + open + "\n"), true},
		{"go range", "a.go", golang("\tfor _, n := range names {\n\t\t" + open + "\n\t}\n"), false},
		{"go function literal", "a.go", golang("\teach(names, func(n string) {\n\t\t" + open + "\n\t})\n"), false},
		{"go type switch", "a.go", golang("\tswitch n := any(names[0]).(type) {\n\tcase string:\n\t\t" + open + "\n\t}\n"), false},
		{"go var without a value", "a.go", golang("\tif len(names) > 0 {\n\t\tvar n string\n\t\tread(names, &n)\n\t\t" + open + "\n\t}\n"), false},
		{"go function literal started", "a.go", golang("\tgo func(n string) {\n\t\t" + open + "\n\t}(names[0])\n"), false},
		{"go function literal kept", "a.go", golang("\tone := func(n string) { " + open + " }\n\teach(names, one)\n"), false},
		{"go range over keys", "a.go", golang("\tfor n := range tags {\n\t\t" + open + "\n\t}\n"), false},
		{"go function literal with a range", "a.go", golang("\tdefer func() {\n\t\tfor _, n := range names {\n\t\t\t" + open + "\n\t\t}\n\t}()\n"), false},
		{"go received", "a.go", golang("\tselect {\n\tcase n := <-queue:\n\t\t" + open + "\n\t}\n"), false},
		{"go set again", "a.go", golang("\tif n > 9 {\n\t\tn = 9\n\t}\n\t" + open + "\n"), true},
		{"go var", "a.go", golang("\tif len(names) > 0 {\n\t\tvar n string = names[0]\n\t\t" + open + "\n\t}\n"), false},
		{"go number read in many ways", "a.go", golang("\tfor i := range n {\n\t\tgo2(i, n)\n\t}\n\tif n > 3 {\n\t\tn = 3\n\t}\n\t" + open + "\n"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, calls := holdsNumber(tc.path, tc.src, "n")
			if (calls == 0) != unread[tc.name] {
				t.Fatalf("%d calls with the name\n%s", calls, tc.src)
			}
			if got != tc.sure {
				t.Errorf("a number wherever it is named: %v, want %v\n%s", got, tc.sure, tc.src)
			}
		})
	}
}

// holdsNumber reports whether every call that is given name takes it for a number
// written out, in the function with a sink, and how many calls there are.
func holdsNumber(path, src, name string) (sure bool, calls int) {
	sure = true
	for _, u := range extractUnitsAt(path, lexctx.LangFromPath(path), []byte(src)) {
		for i := range u.stmts {
			for call, info := range u.stmts[i].sinkArgs {
				if !strings.Contains(call, "queryForList") && !strings.Contains(call, "SqlCommand") && !strings.Contains(call, "ReadFile") {
					continue
				}
				calls++
				if !info.textless[name] {
					sure = false
				}
			}
		}
	}
	return sure && calls > 0, calls
}

func TestPassedItself(t *testing.T) {
	for _, tc := range []struct {
		args   string
		itself bool
	}{
		{`n`, true},
		{`"a " + n`, true},
		{`n + "{a} n"`, true},
		{`"{" + n + " n"`, true},
		{`n + "{a[n]}"`, false},
		{`new String[]{"a" + n}`, true},
		{`new Name{n}`, false},
		{`n shl 2`, true},
		{`n!!`, true},
		{`n!!.toChar()`, false},
		{`n != 2`, true},
		{`n ?: 2`, true},
		{`user.n`, false},
		{`n(1)`, false},
		{`n[0]`, false},
		{`("a" + n).toString()`, true},
		{`String.valueOf(n).trim()`, false},
		// Unfinished code: nothing is certain, and the reader has to end.
		{`+ (n`, false},
		{`n.toString(`, false},
		{`.toString() + n.toString(`, false},
		{`String.valueOf(n`, false},
		{`)n`, true},
		{`n.`, false},
		{`n.ToString()`, true},
		{`n.ToString( )`, true},
		{`n.ToString(format)`, false},
		{`Convert.ToString(n)`, true},
		{`Convert.ToString(n, format)`, false},
	} {
		got, _, _ := passedItself(false, blankLiterals(tc.args), tc.args, map[string]bool{"n": true})
		if got["n"] != tc.itself {
			t.Errorf("%s: itself = %v, want %v", tc.args, got["n"], tc.itself)
		}
	}
	if got, _, _ := passedItself(false, "n", "n ", map[string]bool{"n": true}); len(got) != 0 {
		t.Errorf("texts that do not line up: %v", got)
	}
}

// A negative number behind a minus is a comment in SQL.
func TestPassedAfterMinus(t *testing.T) {
	for args, after := range map[string]bool{
		`"a = 10-" + n`:                 true,
		`"a = 10-" + (n)`:               true,
		`'-' + n`:                       true,
		`"a = 10-" + x + n`:             true,
		`"a = 10-" + x + "-1+" + n`:     true,
		`String.format("a = 10-%d", n)`: true,
		`"a = 10 - " + n`:               false,
		`"a-b = " + n`:                  false,
		`"a = " + n + "-"`:              false,
		`"a-", n`:                       false,
		`"a = " + n`:                    false,
	} {
		if itself, _, got := passedItself(false, blankLiterals(args), args, map[string]bool{"n": true}); !itself["n"] || got["n"] != after {
			t.Errorf("%s: itself %v, after a minus = %v, want %v", args, itself["n"], got["n"], after)
		}
	}
}

func TestPassedInHost(t *testing.T) {
	for args, inHost := range map[string]bool{
		`"http://h/" + n`:    false,
		`"http://h:" + n`:    true,
		`"http://h/x", n`:    true,
		`f("http://h/", n)`:  false, // not itself
		`("http://h/" + n)`:  false,
		`"a\"/" + n`:         false,
		`"a\\" + "/" + n`:    false,
		`"a\\\\/" + n`:       false,
		`"100% of /" + n`:    true,
		`"http://h" + x + n`: true,
		`"http://h?a=" + n`:  false,
		`"http://h#" + n`:    false,
		`"/a" + x + ":" + n`: false,
		// Each branch starts at the host again.
		`a ? "http://h/x" : "http://h:" + n`:       true,
		`(a ? "http://h/x" : "http://h:") + n`:     true,
		`if (a) "http://h/x" else "http://h:" + n`: true,
		`"http://h/" + (a ? 1 : 2) + "/" + n`:      false,
		`a ? "http://h:" + 1 : "http://h/" + n`:    false,
		`u?.x + "http://h/" + n`:                   false,
		// A text in the condition is no part of the address.
		`a.equals("x/y") ? "http://h:" + n : ""`:        true,
		`if (a == "x/y") "http://h:" + n else ""`:       true,
		`"http://h/" + if (a) n else ""`:                false,
		`when (a) { "x/y" -> "http://h:" + n }`:         false, // not itself
		`"http://h/" + u?.x + n`:                        false,
		`"http://h/" + (a ? "100% " : "http://h/") + n`: true,
	} {
		if _, got, _ := passedItself(false, blankLiterals(args), args, map[string]bool{"n": true}); got["n"] != inHost {
			t.Errorf("%s: in the host = %v, want %v", args, got["n"], inHost)
		}
	}
}

func TestBlankLiterals(t *testing.T) {
	for src, want := range map[string]string{
		`f(")", n)`:       `f(   , n)`,
		`f("\")", n)`:     `f(     , n)`,
		"f(`\\`, n)":      `f(   , n)`,
		`f(')', '\'', n)`: `f(   ,     , n)`,
		`f("a`:            `f(  `,
		`f("a\`:           `f(   `,
	} {
		if got := blankLiterals(src); got != want {
			t.Errorf("%s: %q, want %q", src, got, want)
		}
	}
}

// A Go function written in assembly has parameters and no body.
func TestTypedValuesWithoutBody(t *testing.T) {
	for _, u := range extractUnitsAt("a.go", lexctx.LangGo, []byte("package a\n\nfunc sum(n int) int\n")) {
		if len(u.stmts) != 0 {
			t.Errorf("statements in a function without a body: %+v", u.stmts)
		}
	}
}
