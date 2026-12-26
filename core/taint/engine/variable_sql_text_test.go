package engine

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// Issue #1503: a parameterized query — fixed SQL text with the user's value as
// a bind parameter — was reported as TAINT-001 whenever the SQL text was held
// in a variable instead of written inline, in Go and JavaScript. The
// extractor sets FirstArgTainted from "the first argument contains a
// variable" before any taint state exists, so `db.Query(text, color)` counted
// the fixed text as taint in the SQL string. Python and Java already narrow
// the flag on taint state (firstArgTaintFromState); Go and JavaScript extract
// the same slot-0 semantics, so the same narrowing applies.

func analyzeGoFinding(t *testing.T, src string) []string {
	t.Helper()
	eng := NewStructuralEngine(nil)
	units := ExtractUnits("t.go", lexctx.LangGo, []byte(src))
	return ruleIDs(eng.AnalyzeFile(units))
}

// The issue's own example: the SQL text is fixed and sits in a local variable.
func TestGoParameterizedQueryTextInLocalVariableIsNotReported(t *testing.T) {
	src := `package p

import "database/sql"

func handle(db *sql.DB, r *req) {
	color := r.URL.Query().Get("color")
	text := "SELECT id FROM items WHERE color = $1"
	_, _ = db.Query(text, color)
}
`
	if got := analyzeGoFinding(t, src); len(got) != 0 {
		t.Errorf("fixed SQL text in a local variable: reported %v, want none", got)
	}
}

// A constant is a variable to the extractor too.
func TestGoParameterizedQueryTextInConstantIsNotReported(t *testing.T) {
	src := `package p

import "database/sql"

const text = "SELECT id FROM items WHERE color = $1"

func handle(db *sql.DB, r *Req) {
	color := r.URL.Query().Get("color")
	_, _ = db.Query(text, color)
}
`
	if got := analyzeGoFinding(t, src); len(got) != 0 {
		t.Errorf("fixed SQL text in a constant: reported %v, want none", got)
	}
}

// A package-level var.
func TestGoParameterizedQueryTextInPackageVarIsNotReported(t *testing.T) {
	src := `package p

import "database/sql"

var text = "SELECT id FROM items WHERE color = $1"

func handle(db *sql.DB, r *Req) {
	color := r.URL.Query().Get("color")
	_, _ = db.Query(text, color)
}
`
	if got := analyzeGoFinding(t, src); len(got) != 0 {
		t.Errorf("fixed SQL text in a package var: reported %v, want none", got)
	}
}

// The other Go sinks the issue names.
func TestGoParameterizedQueryOtherSinksTextInVariableIsNotReported(t *testing.T) {
	for _, c := range []struct {
		name, call string
	}{
		{"QueryRow", "db.QueryRow(text, color)"},
		{"QueryContext", "db.QueryContext(ctx, text, color)"},
		{"Exec", "db.Exec(text, color)"},
	} {
		src := "package p\n\nimport (\n\t\"context\"\n\t\"database/sql\"\n)\n\nfunc handle(ctx context.Context, db *sql.DB, r *Req) {\n\tcolor := r.URL.Query().Get(\"color\")\n\ttext := \"SELECT id FROM items WHERE color = $1\"\n\t_, _ = " + c.call + "\n\t_ = ctx\n}\n"
		if got := analyzeGoFinding(t, src); len(got) != 0 {
			t.Errorf("%s with fixed text in a variable: reported %v, want none", c.name, got)
		}
	}
}

// JavaScript: the issue's example, a constant holding fixed SQL text.
func TestJavaScriptParameterizedQueryTextInConstantIsNotReported(t *testing.T) {
	src := "const db = require('db');\napp.get(\"/x\", (req, res) => {\n  const color = req.query.c;\n  const text = \"SELECT id FROM items WHERE color = $1\";\n  db.query(text, [color]);\n});\n"
	eng := NewStructuralEngine(nil)
	units := ExtractUnits("t.js", lexctx.LangJavaScript, []byte(src))
	if got := ruleIDs(eng.AnalyzeFile(units)); len(got) != 0 {
		t.Errorf("JS constant fixed SQL text: reported %v, want none", got)
	}
}

// Expected: text put together from fixed pieces is still fixed — the pieces
// carry nothing of the user's. The accumulator is never tainted by them.
func TestGoQueryTextBuiltFromFixedPiecesIsNotReported(t *testing.T) {
	src := `package p

import "database/sql"

func handle(db *sql.DB, r *Req) {
	color := r.URL.Query().Get("color")
	text := "SELECT id FROM items"
	where := " WHERE color = $2"
	text += where
	text += " AND size = $3"
	_, _ = db.Query(text, color)
}
`
	if got := analyzeGoFinding(t, src); len(got) != 0 {
		t.Errorf("SQL text assembled from fixed pieces: reported %v, want none", got)
	}
}

// A value built from fixed pieces, used as a PARAM, is also clean.
func TestGoFixedPieceParamIsNotReported(t *testing.T) {
	src := `package p

import "database/sql"

func handle(db *sql.DB, r *Req) {
	color := r.URL.Query().Get("color")
	fixed := "prefix" + "suffix"
	text := "SELECT id FROM items WHERE color = $1"
	_, _ = db.Query(text, fixed)
	_ = color
}
`
	if got := analyzeGoFinding(t, src); len(got) != 0 {
		t.Errorf("fixed param: reported %v, want none", got)
	}
}

func TestJavaScriptQueryTextBuiltFromFixedPiecesIsNotReported(t *testing.T) {
	src := "const db = require('db');\napp.get(\"/x\", (req, res) => {\n  let text = \"SELECT id FROM items\";\n  text += \" WHERE color = $1\";\n  db.query(text, [req.query.c]);\n});\n"
	eng := NewStructuralEngine(nil)
	units := ExtractUnits("t.js", lexctx.LangJavaScript, []byte(src))
	if got := ruleIDs(eng.AnalyzeFile(units)); len(got) != 0 {
		t.Errorf("JS fixed-piece SQL text: reported %v, want none", got)
	}
}

// MUST STAY REPORTED: every text that holds the user's value. A variable is
// unknown when the engine cannot prove what it holds — fail open, keep the
// finding.
func TestGoTaintedValueInTextStaysReported(t *testing.T) {
	for _, c := range []struct {
		name, build, call string
	}{
		{"concat at build", "text := \"SELECT id FROM items WHERE color = '\" + color + \"'\"", "db.Query(text)"},
		{"concat at call", "", "db.Query(\"SELECT id FROM items WHERE color = '\" + color + \"'\")"},
		{"built from tainted piece", "text := \"SELECT id FROM items WHERE color = \" + color", "db.Query(text)"},
		{"concat with parameters", "text := \"SELECT id FROM items WHERE color = '\" + color + \"'\"", "db.Query(text, other)"},
	} {
		src := "package p\n\nimport \"database/sql\"\n\nfunc handle(db *sql.DB, r *Req) {\n\tcolor := r.URL.Query().Get(\"color\")\n\tother := r.URL.Query().Get(\"other\")\n\t" + c.build + "\n\t_, _ = " + c.call + "\n}\n"
		if got := analyzeGoFinding(t, src); len(got) == 0 {
			t.Errorf("%s: not reported, want TAINT-001", c.name)
		}
	}
}

func TestJavaScriptTaintedValueInTextStaysReported(t *testing.T) {
	for _, c := range []struct {
		name, build, call string
	}{
		{"concat at build", "const text = 'SELECT id FROM items WHERE color = ' + color;", "db.query(text);"},
		{"concat at call", "", "db.query('SELECT id FROM items WHERE color = ' + color);"},
		{"concat with parameters", "const text = 'SELECT id FROM items WHERE color = ' + color;", "db.query(text, [other]);"},
	} {
		src := "const db = require('db');\napp.get(\"/x\", (req, res) => {\n  const color = req.query.c;\n  const other = 1;\n  " + c.build + "\n  " + c.call + "\n});\n"
		eng := NewStructuralEngine(nil)
		units := ExtractUnits("t.js", lexctx.LangJavaScript, []byte(src))
		if got := ruleIDs(eng.AnalyzeFile(units)); len(got) == 0 {
			t.Errorf("%s: not reported, want TAINT-001", c.name)
		}
	}
}

// A helper that interpolates a genuinely tainted parameter stays reported
// through the interprocedural summary — the narrowing only clears a text the
// engine can PROVE untainted.
func TestGoTextFromHelperWithTaintedParamStaysReported(t *testing.T) {
	src := `package p

import "database/sql"

func build(color string) string {
	return "SELECT id FROM items WHERE color = '" + color + "'"
}

func handle(db *sql.DB, r *Req) {
	color := r.URL.Query().Get("color")
	text := build(color)
	_, _ = db.Query(text, color)
}
`
	if got := analyzeGoFinding(t, src); len(got) == 0 {
		t.Errorf("SQL text built from a tainted helper param: not reported, want TAINT-001")
	}
}
