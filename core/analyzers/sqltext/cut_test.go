package sqltext

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// A file may end anywhere, also in the line of a query and without a line break. Each is read
// to its end, and the query is judged as in a whole file.
func TestAFileThatEndsAnywhere(t *testing.T) {
	const (
		js = "function f(db, on, name) { return db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = ?`, [name]) }"
		py = "def f(db, on, name):\n    more = ' AND a = 1' if on else ''\n    db.execute(f\"SELECT id FROM orders WHERE b = ?{more}\", [name])"
		gg = "package a\n\nfunc f(db *sql.DB, on bool) {\n\tmore := \"\"\n\tif on {\n\t\tmore = \" AND a = 1\"\n\t}\n\tdb.Query(\"SELECT id FROM orders WHERE b = 2\" + more) }"
	)
	for _, c := range []struct {
		file string
		lang lexctx.Lang
		src  string
	}{{"a.js", lexctx.LangJavaScript, js}, {"a.ts", lexctx.LangJavaScript, js}, {"a.py", lexctx.LangPython, py}, {"a.go", lexctx.LangGo, gg}} {
		for _, end := range []string{"", "\n", "\r\n", ";", " // é"} {
			if strings.HasPrefix(end, " //") && c.lang == lexctx.LangPython || end == ";" && c.lang == lexctx.LangGo {
				continue
			}
			if got := ScanFile(c.file, c.lang, []byte(c.src+end)); len(got) > 0 {
				t.Errorf("%s that ends with %q is reported", c.file, end)
			}
		}
		for n := range len(c.src) {
			ScanFile(c.file, c.lang, []byte(c.src[:n]))
		}
	}
}

// Each query of a chain looks at what is around it, which may not grow with the chain.
func TestAChainOfQueriesIsLinearWork(t *testing.T) {
	for _, c := range []struct {
		file              string
		lang              lexctx.Lang
		head, query, tail string
	}{
		{"a.js", lexctx.LangJavaScript, "const f = (db, on) => db", "\n  .query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`)", ";\n"},
		{"a.py", lexctx.LangPython, "def f(db, on):\n    more = ' AND a = 1' if on else ''\n    return (db", "\n        .execute(f\"SELECT id FROM t WHERE b = 1{more}\")", ")\n"},
		{"a.go", lexctx.LangGo, "package a\n\nfunc f(db *sql.DB, on bool) {\n\tmore := \"\"\n\tif on {\n\t\tmore = \" AND a = 1\"\n\t}\n\tdb", ".\n\t\tQuery(\"SELECT id FROM t WHERE b = 1\" + more)", "\n}\n"},
	} {
		t.Run(c.file, func(t *testing.T) {
			testenv.Linear(t, 300, func(n int) func() {
				src := []byte(c.head + strings.Repeat(c.query, n) + c.tail)
				return func() { ScanFile(c.file, c.lang, src) }
			})
		})
	}
}
