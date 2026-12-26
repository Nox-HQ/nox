package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A value the query binds is not in its text, wherever the text is written (#1503).
// BODY is the handler; color holds the user's value.
func TestOnlyTheSQLTextCanBeInjected(t *testing.T) {
	const goFile = `package store

func handle(ctx context.Context, db *sql.DB, r *http.Request) {
	color := r.URL.Query().Get("color")
	BODY
}

const fixed = "SELECT id FROM items WHERE color = $1"

func bound(db *sql.DB, c string) (*sql.Rows, error) {
	text := "SELECT id FROM items WHERE color = $1"
	return db.Query(text, c)
}

func spliced(db *sql.DB, c string) (*sql.Rows, error) {
	text := "SELECT id FROM items WHERE shop = $1 AND color = '" + c + "'"
	return db.Query(text, 1)
}
`
	const jsFile = `const FIXED = "SELECT id FROM items WHERE color = $1";
app.get("/items", async (req, res) => {
  const color = req.query.color;
  BODY
});
`
	for _, lang := range []struct {
		name, file, src string
		lang            lexctx.Lang
		found           bool
		bodies          []string
	}{
		{"go/bound", "a.go", goFile, lexctx.LangGo, false, []string{
			`db.Query("SELECT id FROM items WHERE color = $1", color)`,
			`text := "SELECT id FROM items WHERE color = $1"; db.Query(text, color)`,
			`text := "SELECT id FROM items WHERE color = $1"; db.QueryRow(text, color)`,
			`text := "DELETE FROM items WHERE color = $1"; db.Exec(text, color)`,
			`text := "SELECT id FROM items WHERE color = $1"; db.QueryContext(ctx, text, color)`,
			`text := "SELECT id FROM items WHERE color = $1"; db.QueryRowContext(r.Context(), text, color)`,
			`text := "DELETE FROM items WHERE color = $1"; db.ExecContext(ctx, text, color)`,
			`db.QueryContext(ctx, "SELECT id FROM items WHERE color = $1", color)`,
			`db.Query(fixed, color)`,
			`text := "SELECT id FROM items WHERE shop = $1"; text += " AND color = $2"; db.Query(text, 1, color)`,
			`text := fmt.Sprintf("SELECT id FROM items WHERE color = $%d", 1); db.Query(text, color)`,
			`args := []any{color}; text := "SELECT id FROM items WHERE color = $1"; db.Query(text, args...)`,
			`bound(db, color)`,
		}},
		{"go/spliced", "a.go", goFile, lexctx.LangGo, true, []string{
			`db.Query("SELECT id FROM items WHERE color = '" + color + "'")`,
			`text := "SELECT id FROM items WHERE color = '" + color + "'"; db.Query(text)`,
			`text := "SELECT id FROM items WHERE shop = $1 AND color = '" + color + "'"; db.Query(text, 1)`,
			`text := "SELECT id FROM items WHERE shop = $1 AND color = '" + color + "'"; db.Query(text, color)`,
			`text := "SELECT id FROM items WHERE shop = $1 AND color = '" + color + "'"; db.QueryContext(ctx, text, 1)`,
			`db.QueryContext(ctx, "SELECT id FROM items WHERE shop = $1 AND color = '"+color+"'", 1)`,
			`db.ExecContext(ctx, "DELETE FROM items WHERE shop = $1 AND color = '"+color+"'", 1)`,
			`text := fmt.Sprintf("SELECT id FROM items WHERE shop = $1 AND color = '%s'", color); db.Query(text, 1)`,
			`text := "SELECT id FROM items"; text += " WHERE shop = $1 AND color = '" + color + "'"; db.Query(text, 1)`,
			`db.Query("SELECT id FROM items WHERE shop = $1 AND color = '"+r.FormValue("color")+"'", 1)`,
			`db.QueryContext(ctx, "SELECT id FROM items WHERE shop = $1 AND color = '"+r.FormValue("color")+"'", 1)`,
			`text := "SELECT id FROM items WHERE shop = $1 AND color = '" + color + "'"; db.QueryContext(nil, text, 1)`,
			`db.ExecContext(context.TODO(), "DELETE FROM items WHERE shop = $1 AND color = '"+color+"'", 1)`,
			`db.QueryContext(build(ctx, color))`,
			`spliced(db, color)`,
		}},
		{"js/bound", "a.js", jsFile, lexctx.LangJavaScript, false, []string{
			`db.query("SELECT id FROM items WHERE color = $1", [color]);`,
			`const text = "SELECT id FROM items WHERE color = $1"; db.query(text, [color]);`,
			`const text = "SELECT id FROM items WHERE color = ?"; pool.query(text, [color]);`,
			`const text = "SELECT id FROM items WHERE color = ?"; connection.execute(text, [color]);`,
			`const text = "SELECT id FROM items WHERE color = $1"; prisma.$queryRawUnsafe(text, color);`,
			`const text = "SELECT id FROM items WHERE color = ?"; connection.query(text, [color], (err, rows) => res.json(rows));`,
			`db.query(FIXED, [color]);`,
			`let text = "SELECT id FROM items WHERE shop = $1"; text += " AND color = $2"; db.query(text, [1, color]);`,
			`const values = [color]; const text = "SELECT id FROM items WHERE color = $1"; db.query(text, values);`,
			`const text = "SELECT id FROM items WHERE color = $1"; db.query(text, [req.query.color]);`,
		}},
		{"js/spliced", "a.js", jsFile, lexctx.LangJavaScript, true, []string{
			`db.query("SELECT id FROM items WHERE color = '" + color + "'");`,
			"db.query(`SELECT id FROM items WHERE shop = $1 AND color = '${color}'`, [1]);",
			"const text = `SELECT id FROM items WHERE shop = $1 AND color = '${color}'`; db.query(text, [1]);",
			"const text = `SELECT id FROM items WHERE shop = $1 AND color = '${color}'`; db.query(text, [color]);",
			`let text = "SELECT id FROM items"; text += " WHERE shop = $1 AND color = '" + color + "'"; db.query(text, [1]);`,
			"db.query(`SELECT id FROM items WHERE shop = $1 AND color = '${req.query.color}'`, [1]);",
			`db.query("SELECT id FROM items WHERE shop = $1 AND color = '" + req.query.color + "'", [1]);`,
			`const q = [color, []]; db.query(...q);`,
			"const text = `SELECT id FROM items WHERE shop = ? AND color = '${color}'`; connection.query(text, [1], (err, rows) => res.json(rows));",
		}},
	} {
		for _, body := range lang.bodies {
			t.Run(lang.name+"/"+body, func(t *testing.T) {
				src := strings.Replace(lang.src, "BODY", strings.ReplaceAll(body, "; ", "\n\t"), 1)
				found := false
				for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(lang.file, lang.lang, []byte(src))) {
					found = found || f.Sink.VulnClass == taint.VulnSQLInjection
				}
				if found != lang.found {
					t.Errorf("found %v, want %v", found, lang.found)
				}
			})
		}
	}
}
