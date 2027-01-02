package sqltext

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A value called schema is judged like any other; a member of an object called
// so names one of its tables and is not a value.
func TestAValueCalledSchema(t *testing.T) {
	for name, c := range map[string]struct {
		path string
		lang lexctx.Lang
		src  string
		want int
	}{
		"go":            {"a.go", lexctx.LangGo, "package a\n\nimport \"fmt\"\n\nfunc f(db *sql.DB, schema string) {\n\tdb.Exec(fmt.Sprintf(\"DELETE FROM %s.orders\", schema))\n}\n", 1},
		"python":        {"a.py", lexctx.LangPython, "def f(cur, schema):\n    cur.execute(f\"DELETE FROM {schema}.orders\")\n", 1},
		"javascript":    {"a.js", lexctx.LangJavaScript, "function f(db, schema) {\n  db.query(`DELETE FROM ${schema}.orders`)\n}\n", 1},
		"of self":       {"a.py", lexctx.LangPython, "class A:\n    def f(self, cur):\n        cur.execute(f\"DELETE FROM {self.schema}.orders\")\n", 1},
		"of this":       {"a.js", lexctx.LangJavaScript, "class A {\n  f(db) {\n    db.query(`DELETE FROM ${this.schema}.orders`)\n  }\n}\n", 1},
		"table of self": {"a.py", lexctx.LangPython, "class A:\n    def f(self, cur):\n        cur.execute(f\"SELECT * FROM {self.schema.orders}\")\n", 0},
		"table of this": {"a.js", lexctx.LangJavaScript, "class A {\n  f(db) {\n    db.query(`SELECT * FROM ${this.schema.orders}`)\n  }\n}\n", 0},
		"a table of it": {"a.js", lexctx.LangJavaScript, "function f(db) {\n  db.query(`SELECT * FROM ${schema.orders}`)\n}\n", 0},
		"an entry":      {"a.py", lexctx.LangPython, "def f(cur):\n    cur.execute(f\"SELECT * FROM {schema['orders']}\")\n", 0},
		"go constant":   {"a.go", lexctx.LangGo, "package a\n\nimport \"fmt\"\n\nconst schema = \"shop\"\n\nfunc f(db *sql.DB) {\n\tdb.Exec(fmt.Sprintf(\"DELETE FROM %s.orders\", schema))\n}\n", 0},
	} {
		if got := ScanFile(c.path, c.lang, []byte(c.src)); len(got) != c.want {
			t.Errorf("%s: %d findings, want %d", name, len(got), c.want)
		}
	}
}
