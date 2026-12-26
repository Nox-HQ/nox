package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A user's value is followed into a text it is placed in (#1455).
func TestValuePlacedInText(t *testing.T) {
	const kotlin = "fun handle(request: HttpServletRequest, st: Statement) {\n\tval to = request.getParameter(\"p\")\n\tval fixed = \"a\"\n\tBODY\n}\n"
	const csharp = "class A {\n\tvoid Handle() {\n\t\tvar to = Request.Form[\"p\"];\n\t\tvar fixedName = \"a\";\n\t\tBODY\n\t}\n}\n"
	const (
		sql     = taint.VulnSQLInjection
		command = taint.VulnCommandInjection
		path    = taint.VulnPathTraversal
		address = taint.VulnSSRF
	)
	for _, tc := range []struct {
		lang  lexctx.Lang
		class taint.VulnClass // "" for no finding
		body  string
	}{
		{lexctx.LangKotlin, sql, `st.executeQuery("select * from t where a = '" + to + "'")`},
		{lexctx.LangKotlin, sql, `st.executeQuery("select * from t where a = '$to'")`},
		{lexctx.LangKotlin, sql, `st.executeQuery("select * from t where a = '${to}'")`},
		{lexctx.LangKotlin, sql, `st.executeQuery("select * from t where a = '${to.trim()}'")`},
		{lexctx.LangKotlin, sql, `val q = "select * from t where a = '$to'"; st.executeQuery(q)`},
		{lexctx.LangKotlin, sql, `val q = """select * from t where a = '$to'"""; st.executeQuery(q)`},
		{lexctx.LangKotlin, command, `Runtime.getRuntime().exec("ping $to")`},
		{lexctx.LangKotlin, path, `File("/data/$to").readText()`},
		{lexctx.LangKotlin, address, `URL("http://$to/x").openStream()`},
		{lexctx.LangKotlin, "", `st.executeQuery("select * from t where a = '\$to'")`},
		{lexctx.LangKotlin, "", `st.executeQuery("select * from t where a = 'to'")`},
		{lexctx.LangKotlin, "", `st.executeQuery("select * from t where a = '$fixed'")`},
		{lexctx.LangKotlin, "", `val n = to.toInt(); st.executeQuery("select * from t where a = $n")`},

		{lexctx.LangCSharp, sql, `var c = new SqlCommand("select * from t where a = '" + to + "'");`},
		{lexctx.LangCSharp, sql, `var c = new SqlCommand($"select * from t where a = '{to}'");`},
		{lexctx.LangCSharp, sql, `var c = new SqlCommand($@"select * from t where a = '{to}'");`},
		{lexctx.LangCSharp, sql, `var c = new SqlCommand($"""select * from t where a = '{to}'""");`},
		{lexctx.LangCSharp, sql, `var q = $"select * from t where a = '{to}'"; var c = new SqlCommand(q);`},
		{lexctx.LangCSharp, command, `Process.Start("cmd.exe", $"/c ping {to}");`},
		{lexctx.LangCSharp, path, `File.ReadAllText($"/data/{to}");`},
		{lexctx.LangCSharp, address, `client.DownloadString($"http://{to}/x");`},
		{lexctx.LangCSharp, "", `var c = new SqlCommand("select * from t where a = '{to}'");`},
		{lexctx.LangCSharp, "", `var c = new SqlCommand($"select * from t where a = '{{to}}'");`},
		{lexctx.LangCSharp, "", `var c = new SqlCommand($"select * from t where a = '{fixedName}'");`},
		{lexctx.LangCSharp, "", `var c = new SqlCommand($"select * from t where a = {int.Parse(to)}");`},
	} {
		t.Run(string(tc.class)+"/"+tc.body, func(t *testing.T) {
			file, src := "A.cs", csharp
			if tc.lang == lexctx.LangKotlin {
				file, src = "a.kt", kotlin
			}
			src = strings.Replace(src, "BODY", strings.ReplaceAll(tc.body, "; ", "\n\t"), 1)
			var got []taint.VulnClass
			for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(file, tc.lang, []byte(src))) {
				got = append(got, f.Sink.VulnClass)
			}
			if tc.class == "" && len(got) > 0 || tc.class != "" && (len(got) != 1 || got[0] != tc.class) {
				t.Errorf("found %v, want %q", got, tc.class)
			}
		})
	}
}
