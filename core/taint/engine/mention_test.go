package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A value is clean in a call only if every place it stands in is: cleaned beside raw is
// raw (#1524), and a method that makes a number of it cleans it there (#1512).
func TestEachMentionOfAValueIsJudged(t *testing.T) {
	const (
		sql     = taint.VulnSQLInjection
		command = taint.VulnCommandInjection
		path    = taint.VulnPathTraversal
		address = taint.VulnSSRF
		xss     = taint.VulnXSS
	)
	langs := map[string]struct {
		file, src string
		lang      lexctx.Lang
	}{
		"kt":     {"a.kt", "fun h(request: HttpServletRequest, st: Statement) {\n\tval p = request.getParameter(\"p\")\n\tBODY\n}\n", lexctx.LangKotlin},
		"groovy": {"a.groovy", "def h(HttpServletRequest request) {\n\tdef p = request.getParameter(\"p\")\n\tBODY\n}\n", lexctx.LangGroovy},
		"scala":  {"a.scala", "class A {\n  def h(request: HttpServletRequest) = {\n    val p = request.getParameter(\"p\")\n    BODY\n  }\n}\n", lexctx.LangScala},
		"rb":     {"a.rb", "def h\n  p = params[:p]\n  BODY\nend\n", lexctx.LangRuby},
		"js":     {"a.js", "app.get(\"/x\", (req, res) => {\n  const p = req.query.p;\n  BODY\n});\n", lexctx.LangJavaScript},
		"py":     {"a.py", "import html, os, shlex, subprocess\nfrom flask import request\n\ndef h():\n    p = request.args.get(\"p\")\n    BODY\n", lexctx.LangPython},
		"php":    {"a.php", "<?php\n$p = $_GET[\"p\"];\nBODY\n", lexctx.LangPHP},
		"go":     {"a.go", "package a\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tp := r.FormValue(\"p\")\n\tBODY\n}\n", lexctx.LangGo},
		"cs":     {"A.cs", "class A {\n\tvoid H() {\n\t\tvar p = Request.Form[\"p\"];\n\t\tBODY\n\t}\n}\n", lexctx.LangCSharp},
	}
	for _, tc := range []struct {
		lang  string
		class taint.VulnClass // "" for no finding
		body  string
	}{
		// A method that makes a number, #1512.
		{"kt", "", `st.executeQuery("select * from t where a = " + p.toInt())`},
		{"kt", "", `st.executeQuery("select * from t where a = " + p.trim().toInt())`},
		{"kt", "", `st.executeQuery("select * from t where a = " + p?.toIntOrNull())`},
		{"kt", "", `st.executeQuery("select * from t where a = " + p.toInt().toString())`},
		{"kt", "", `st.executeQuery("select * from t where a = ${p.toInt()}")`},
		{"kt", "", `st.executeQuery("select * from t where a = " + f(p).toInt())`},
		{"kt", sql, `st.executeQuery("select * from t where a = " + p)`},
		{"kt", sql, `st.executeQuery("select * from t where a = " + p.toInt() + p)`},
		{"kt", sql, `st.executeQuery("select * from t where a = " + p + p.toInt())`},
		{"kt", sql, `st.executeQuery("select * from t where a = ${p.toInt()} and b = '$p'")`},
		{"kt", sql, `st.executeQuery("select * from t where a = " + p.also { it.toInt() })`},
		{"kt", sql, `st.executeQuery("select * from t where a = " + p.trim())`},
		{"kt", "", `st.executeQuery("select * from t where a = " + p.toInt(16))`},
		{"kt", "", `st.executeQuery("select * from t where a = " + p.toInt() + " and b = " + own.p)`},
		{"kt", "", `st.executeQuery("select * from t where a = " + (if (p != null) p.toInt() else 0))`},
		{"kt", "", `st.executeQuery("select * from t where a = " + (if (null != p) p.toInt() else 0))`},
		{"kt", "", `st.executeQuery("select * from t where a = " + f(g(p)).toInt())`},
		{"kt", sql, `st.executeQuery("select * from t where a = " + p.toInt().let { own(it) })`},
		{"kt", sql, `st.executeQuery("select * from t where a = " + p.toInt() + own(p))`},
		{"kt", address, `URL("http://" + p.toInt()).openStream()`}, // a number is an address too
		{"groovy", "", `st.executeQuery("select * from t where a = " + p.toInteger())`},
		{"groovy", sql, `st.executeQuery("select * from t where a = " + p.toInteger() + p)`},
		{"scala", "", `st.executeQuery("select * from t where a = " + p.toInt)`},
		{"scala", sql, `st.executeQuery("select * from t where a = " + p.toInt + p)`},
		{"rb", "", `conn.execute("select * from t where a = #{p.to_i}")`},
		{"rb", "", `conn.execute("select * from t where a = " + p.to_i.to_s)`},
		{"rb", address, `URI.open("http://#{p.to_i}/")`}, // a number is an address too
		{"rb", sql, `conn.execute("select * from t where a = #{p.to_i} and b = '#{p}'")`},

		// Cleaned beside raw, #1524.
		{"js", sql, `db.query("select * from t where a = " + parseInt(p) + " and b = '" + p + "'");`},
		{"js", sql, "db.query(`select * from t where a = ${Number(p)} and b = '${p}'`);"},
		{"js", sql, `db.query("select * from t where a = " + parseInt(p) + p.trim());`},
		{"js", "", `db.query("select * from t where a = " + parseInt(p) + " and b = " + Number(p));`},
		{"js", "", `db.query("select * from t where a = " + parseInt(p) + " and b = $1", [p]);`},
		{"js", "", `db.query("select * from t where a = " + (p ? parseInt(p) : 0));`},
		{"js", "", `db.query("select * from t where a = " + (p == null ? 0 : parseInt(p)));`},
		{"js", "", `db.query("select * from t where a = " + (p && parseInt(p)));`},
		{"py", command, `os.system("ls " + shlex.quote(p) + " " + p)`},
		{"py", command, `os.system(f"ls {shlex.quote(p)} {p}")`},
		{"py", command, `os.system("ls {} {}".format(shlex.quote(p), p))`},
		{"py", command, `os.system("ls %s %s" % (shlex.quote(p), p))`},
		{"py", command, `subprocess.run(args="ls " + shlex.quote(p) + p, shell=True)`},
		{"py", "", `os.system("ls " + shlex.quote(p) + " " + shlex.quote(p.strip()))`},
		{"py", "", `os.system("ls " + (shlex.quote(p) if p else ""))`},
		{"py", path, `open("/data/" + os.path.basename(p) + "/" + p)`},
		{"py", "", `open("/data/" + os.path.basename(p))`},
		{"py", "", `cursor.execute("select * from t where a = %d and b = %%s" % int(p), (p,))`},
		{"php", xss, `echo "<b title='" . htmlspecialchars($p) . "'>" . $p . "</b>";`},
		{"php", "", `echo "<b title='" . htmlspecialchars($p) . "'>" . htmlspecialchars($p) . "</b>";`},
		{"php", "", `echo "<b>" . (isset($p) ? htmlspecialchars($p) : "") . "</b>";`},
		{"cs", sql, `var c = new SqlCommand($"select * from t where a = {int.Parse(p)} and b = '{p}'");`},
		{"cs", "", `var c = new SqlCommand($"select * from t where a = {int.Parse(p)}");`},
		{"cs", sql, `var c = new SqlCommand($"select * from t where a = '{p}' and b = {int.Parse(p)}");`},
		{"cs", "", `var c = new SqlCommand($"select * from t where a = {int.Parse(p)} and b = {int.Parse(p)}");`},

		// Put together first.
		{"py", command, "q = \"ls \" + shlex.quote(p) + \" \" + p\n    os.system(q)"},
		{"py", command, "q = f\"ls {shlex.quote(p)} {p}\"\n    os.system(q)"},
		{"py", "", "q = \"ls \" + shlex.quote(p) + shlex.quote(p.strip())\n    os.system(q)"},
		{"py", "", "q = shlex.quote(p) if p else \"\"\n    os.system(q)"},
		{"js", sql, "const q = \"select * from t where a = \" + parseInt(p) + p;\n  db.query(q);"},
		{"js", "", "const q = \"select * from t where a = \" + (p ? parseInt(p) : 0);\n  db.query(q);"},
		{"js", "", "const n = parseInt(p);\n  db.query(\"select * from t where a = \" + n);"},
		{"kt", sql, "val q = \"select * from t where a = \" + p.toInt() + p\n\tst.executeQuery(q)"},
		{"kt", "", "val q = \"select * from t where a = \" + p.toInt()\n\tst.executeQuery(q)"},
		{"php", xss, "$q = htmlspecialchars($p) . $p;\necho $q;"},
		{"php", "", "$q = htmlspecialchars($p) . \"x\";\necho $q;"},
		{"py", command, "b = request.args.get(\"b\")\n    q = \"ls \" + shlex.quote(p) + b\n    os.system(q)"},
		{"py", "", "b = shlex.quote(request.args.get(\"b\"))\n    q = \"ls \" + shlex.quote(p) + b\n    os.system(q)"},
		{"py", "", "z = shlex.quote(request.args.get(\"z\"))\n    q = \"ls \" + shlex.quote(p) + z\n    os.system(q)"},
		{"py", "", "z = find(p)\n    q = \"ls \" + shlex.quote(p) + z\n    os.system(q)"}, // what is found by a value is not that value
		{"rb", sql, "q = \"select * from t where a = #{p.to_i} and b = '#{p}'\"\n  conn.execute(q)"},
		{"cs", sql, "var q = $\"select * from t where a = {int.Parse(p)} and b = '{p}'\";\n\t\tvar c = new SqlCommand(q);"},

		// Go.
		{"go", xss, `fmt.Fprintf(w, "<b>"+html.EscapeString(p)+"</b>"+p)`},
		{"go", xss, `fmt.Fprintf(w, "<b>%s %s</b>", html.EscapeString(p), p)`},
		{"go", xss, `fmt.Fprintf(w, "<b>"+html.EscapeString(r.FormValue("a"))+"</b>"+p)`},
		{"go", xss, "q := html.EscapeString(p) + p\n\tfmt.Fprintf(w, \"<b>\"+q)"},
		{"go", path, `os.ReadFile("d/" + filepath.Base(p) + "/" + p)`},
		{"go", path, `os.ReadFile(filepath.Join("d", filepath.Base(p), p))`},
		{"go", path, "q := filepath.Join(\"d\", filepath.Base(p), p)\n\tos.ReadFile(q)"},
		{"go", "", `fmt.Fprintf(w, "<b>"+html.EscapeString(p)+"</b>")`},
		{"go", "", `fmt.Fprintf(w, "<b>"+html.EscapeString(p)+" + p + ")`},
		{"go", "", `fmt.Fprintf(w, "<b>%s %s</b>", html.EscapeString(p), html.EscapeString(strings.TrimSpace(p)))`},
		{"go", "", "q := html.EscapeString(p) + \"x\"\n\tfmt.Fprintf(w, \"<b>\"+q)"},
		{"go", "", `os.ReadFile(filepath.Join("d", filepath.Base(p)))`},
		{"go", "", `fmt.Fprintf(w, "<b>%s %d</b>", html.EscapeString(p), len(p))`},
		{"go", "", "q, ok := names[filepath.Base(p)]\n\t_ = ok\n\tn := filepath.Base(p)\n\tif p == n {\n\t\tos.ReadFile(n)\n\t}"},

		// An address with a fixed host.
		{"js", "", "const q = `https://a.b/v1?key=${p}&q=${encodeURIComponent(p)}`;\n  fetch(q)"},
		{"go", "", "q := \"https://a.b/v1?q=\" + url.QueryEscape(p) + p\n\thttp.Get(q)"},
		{"js", taint.VulnSSRF, "const q = `https://${p}/v1?q=${encodeURIComponent(p)}`;\n  fetch(q)"},
		{"js", taint.VulnSSRF, "const q = `${p}?q=${encodeURIComponent(p)}`;\n  fetch(q)"},
		{"js", taint.VulnSSRF, "const q = `https://a.b${p}?q=${encodeURIComponent(p)}`;\n  fetch(q)"},
		{"go", taint.VulnSSRF, "q := \"https://\" + p + \"/?q=\" + url.QueryEscape(p)\n\thttp.Get(q)"},

		{"php", xss, `$q = "<a href='https://a.b/" . htmlspecialchars($p) . "'>" . $p; echo $q;`},

		// Unclear, so as before: what an unknown function makes of it, or another's field.
		{"js", "", `db.query("select * from t where a = " + parseInt(p) + " and b = " + known(p));`},
		{"js", "", `db.query("select * from t where a = " + parseInt(p) + " and b = " + known((p)));`},
		{"js", "", `db.query("select * from t where a = " + parseInt(p) + " and b = " + own.p);`},
		{"js", "", `db.query("select * from t where a = " + parseInt(p) + " and b = " + p.length);`},
		{"js", "", `db.query("select * from t where a = " + parseInt(p) + " and b = " + typeof p);`},
		{"js", "", `db.query("select * from t where a = " + parseInt(p) + " and b = " + (p - 1));`},
	} {
		t.Run(tc.lang+"/"+tc.body, func(t *testing.T) {
			l := langs[tc.lang]
			var got []string
			for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(l.file, l.lang, []byte(strings.Replace(l.src, "BODY", tc.body, 1)))) {
				got = append(got, string(f.Sink.VulnClass))
			}
			if g := strings.Join(got, " "); g != string(tc.class) {
				t.Errorf("found %q, want %q", g, tc.class)
			}
		})
	}
}
