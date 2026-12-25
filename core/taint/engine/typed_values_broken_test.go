package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// Code that is cut off, or whose brackets do not match, is read without a panic
// at every place where it can break.
func TestTypedValuesInBrokenCode(t *testing.T) {
	arg := `n + names[n] + String.format("%d\t", n) + f!!(n)?.toString() + (n).toChar() + "${n}" + 'c' + String.valueOf(n, 1) + new String[]{"a" + n}`
	for _, tc := range []struct{ path, src string }{
		{"A.java", "import java.util.*;\nclass A {\n  @GetMapping(\"/x\")\n  public String x(@RequestParam long n, Date d) {\n    int m = count(n);\n    jdbcTemplate.queryForList(\"a\" + " + arg + ");\n  }\n}\n"},
		{"A.kt", "import java.util.Date as D\nclass A {\n  @GetMapping(\"/x\")\n  fun x(@RequestParam n: Long, m: Map<String, Long>): String {\n    val k: Int = count(n)\n    jdbcTemplate.queryForList(\"a\" + " + arg + ")\n  }\n}\n"},
		{"A.cs", "using D = System.Guid;\nclass A {\n  public void X([Range(1, 9)] int n = 1) {\n    int m = Count(Request.Query[\"q\"]);\n    var c = new SqlCommand(\"a\" + " + arg + ");\n  }\n}\n"},
		{"a.go", "package a\n\nimport \"github.com/google/uuid\"\n\ntype id int\n\nfunc run(n int, u uuid.UUID) {\n\tos.ReadFile(\"/data/\" + fmt.Sprintf(\"%d\\t\", n) + names[n] + `)` + string(rune(n)) + u.String())\n}\n"},
	} {
		lang := lexctx.LangFromPath(tc.path)
		for i := range len(tc.src) {
			analyzeRuleIDs(t, tc.path, lang, tc.src[:i])
			if !strings.ContainsRune("()[]{}\"'`", rune(tc.src[i])) {
				continue
			}
			for _, other := range []string{"", "(", ")", "[", "]", "{", "}", "\"", "'"} {
				analyzeRuleIDs(t, tc.path, lang, tc.src[:i]+other+tc.src[i+1:])
			}
		}
		for i := range len(arg) {
			for _, part := range []string{arg[:i], arg[i:]} {
				passedItself(true, blankLiterals(part), part, map[string]bool{"n": true})
				passedItself(false, blankLiterals(part), part, map[string]bool{"n": true})
			}
		}
	}
}

func FuzzPassedItself(f *testing.F) {
	f.Add(`n + String.format("%d", n) + names[n]`)
	f.Add(`.toString() + n.toString(`)
	f.Add("f(`)`, 'c', \"\\\"\", n!!?.")
	f.Fuzz(func(_ *testing.T, raw string) {
		code := blankLiterals(raw)
		for _, kotlin := range []bool{true, false} {
			passedItself(kotlin, code, raw, map[string]bool{"n": true})
			passedItself(kotlin, raw, raw, map[string]bool{"n": true})
		}
	})
}
