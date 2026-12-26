package engine

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func TestZZProbeUnknownOther(t *testing.T) {
	cases := []struct {
		name, file, src string
		lang           lexctx.Lang
	}{
		{"py build()", "t.py", `from flask import request

def handle():
    color = request.args.get("color")
    text = build()
    cursor.execute(text, (color,))
`, lexctx.LangPython},
		{"py fixed local", "t.py", `from flask import request

def handle():
    color = request.args.get("color")
    text = "SELECT id FROM items WHERE color = %s"
    cursor.execute(text, (color,))
`, lexctx.LangPython},
		{"py tainted text", "t.py", `from flask import request

def handle():
    color = request.args.get("color")
    text = "SELECT id FROM items WHERE color = '%s'" % color
    cursor.execute(text)
`, lexctx.LangPython},
		{"go build(tainted)", "t.go", `package p

import "database/sql"

func handle(db *sql.DB, r *Req) {
	color := r.URL.Query().Get("color")
	text := build(color)
	_, _ = db.Query(text, color)
}
`, lexctx.LangGo},
	}
	for _, c := range cases {
		eng := NewStructuralEngine(nil)
		units := ExtractUnits(c.file, c.lang, []byte(c.src))
		t.Logf("%s => %v", c.name, ruleIDs(eng.AnalyzeFile(units)))
	}
}
