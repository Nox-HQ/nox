package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// TestJavaDenseLayout covers Java written with several members, or a whole
// method, on one physical line. The statement splitter splits only at
// semicolons outside brackets, so `String q(){return x;}` stayed one statement
// that was neither a method header nor a statement: the method had no unit
// and nothing in it was analysed.
func TestJavaDenseLayout(t *testing.T) {
	for name, src := range map[string]string{
		"method on one line": "@Controller public class A {\n" +
			" @GetMapping(\"/u\") String u(@RequestParam String id){String sql=\"SELECT * FROM U WHERE id='\"+id+\"'\";jdbc.queryForList(sql);return\"u\";}\n" +
			"}\n",
		"class and method on one line": "class A { void doPost(HttpServletRequest request) throws Exception { String p=request.getParameter(\"q\"); statement.executeQuery(\"SELECT * FROM U WHERE N='\"+p+\"'\"); } }\n",
		"after fields and a constructor": "@Controller public class A {\n" +
			" private final JdbcTemplate jdbc;A(JdbcTemplate j){jdbc=j;}\n" +
			" @PostMapping(\"/d\") String d(@RequestParam String id){jdbc.update(\"DELETE FROM U WHERE id='\"+id+\"'\");return\"d\";}\n" +
			"}\n",
		"anonymous class passed to a call": "class A { void run(HttpServletRequest request){ String p=request.getParameter(\"q\"); exec.submit(new Runnable(){ public void work(){ log(); } }); statement.executeQuery(\"SELECT * FROM U WHERE N='\"+p+\"'\"); } }\n",
		"empty method before":              "class A { void a(){} void b(HttpServletRequest request){ String p=request.getParameter(\"q\"); statement.executeQuery(\"SELECT * FROM U WHERE N='\"+p+\"'\"); } }\n",
		"if block on the method line": "@Controller public class A {\n" +
			" @GetMapping(\"/u\") String u(@RequestParam String id){if(id!=null){jdbc.queryForList(\"SELECT * FROM U WHERE id='\"+id+\"'\");}return\"u\";}\n" +
			"}\n",
	} {
		if got := analyzeRuleIDs(t, "A.java", lexctx.LangJava, src); !slices.Contains(got, "TAINT-001") {
			t.Errorf("%s: SQL injection not reported (got %v)", name, got)
		}
	}

	// The split must not invent flows: a sink in one dense method does not
	// read a value of the method before it.
	apart := "@Controller public class A {\n" +
		" @GetMapping(\"/a\") String a(@RequestParam String id){String sql=\"x\"+id;return sql;} String b(){jdbc.queryForList(sql);return\"b\";}\n" +
		"}\n"
	if got := analyzeRuleIDs(t, "A.java", lexctx.LangJava, apart); slices.Contains(got, "TAINT-001") {
		t.Errorf("flow across dense methods reported (got %v)", got)
	}
	// A method annotation with arguments on the header line does not name
	// the method or supply its parameters.
	annotated := extractUnits(lexctx.LangJava, []byte("class A {\n @PostMapping(\"/d\") String d(@RequestParam String id) {\n  return id;\n }\n}\n"))
	if d := findUnit(t, annotated, "d"); len(d.params) != 1 || d.params[0] != "id" {
		t.Errorf("params of d = %v, want [id]", d.params)
	}
	// A lambda body stays inside its call.
	lambda := "class A { void run(HttpServletRequest request) { String p=request.getParameter(\"q\"); list.forEach(x -> { log(x); }); } }\n"
	units := extractUnits(lexctx.LangJava, []byte(lambda))
	u := findUnit(t, units, "run")
	if s := stmtWithCall(t, u, "list.forEach"); s.assigns != "" {
		t.Errorf("lambda split from its call: %+v", s)
	}
}

// TestJavaJdbcTemplateUpdate covers Spring's JdbcTemplate.update(sql, args...)
// in every JVM language: SQL built from a request value is injection, a
// value passed as a bind parameter after constant SQL is not.
func TestJavaJdbcTemplateUpdate(t *testing.T) {
	head := "class A {\n  void doPost(HttpServletRequest request) throws Exception {\n    String p = request.getParameter(\"q\");\n"
	tail := "  }\n}\n"
	for _, recv := range []string{"jdbc", "jdbcTemplate"} {
		if got := analyzeRuleIDs(t, "A.java", lexctx.LangJava, head+"    "+recv+".update(\"DELETE FROM U WHERE N='\" + p + \"'\");\n"+tail); !slices.Contains(got, "TAINT-001") {
			t.Errorf("%s.update with concatenated SQL not reported (got %v)", recv, got)
		}
		if got := analyzeRuleIDs(t, "A.java", lexctx.LangJava, head+"    "+recv+".update(\"DELETE FROM U WHERE N=?\", p);\n"+tail); slices.Contains(got, "TAINT-001") {
			t.Errorf("%s.update with a bind parameter reported (got %v)", recv, got)
		}
	}
	other := map[string]struct {
		file string
		lang lexctx.Lang
		src  string
	}{
		"kotlin": {"A.kt", lexctx.LangKotlin, "class A {\n  fun doPost(request: HttpServletRequest) {\n    val p = request.getParameter(\"q\")\n    jdbc.update(\"DELETE FROM U WHERE N='\" + p + \"'\")\n  }\n}\n"},
		"groovy": {"A.groovy", lexctx.LangGroovy, "class A {\n  def doPost(HttpServletRequest request) {\n    def p = request.getParameter(\"q\")\n    jdbcTemplate.update(\"DELETE FROM U WHERE N='\" + p + \"'\")\n  }\n}\n"},
		"scala":  {"A.scala", lexctx.LangScala, "class A {\n  def doPost(request: HttpServletRequest): Unit = {\n    val p = request.getParameter(\"q\")\n    jdbc.update(\"DELETE FROM U WHERE N='\" + p + \"'\")\n  }\n}\n"},
	}
	for name, c := range other {
		if got := analyzeRuleIDs(t, c.file, c.lang, c.src); !slices.Contains(got, "TAINT-001") {
			t.Errorf("%s: JdbcTemplate.update with concatenated SQL not reported (got %v)", name, got)
		}
	}
}
