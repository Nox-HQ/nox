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

func colorQuery(c string) string {
	return "SELECT id FROM items WHERE shop = $1 AND color = '" + c + "'"
}

const (
	inBlock = "SELECT id FROM items WHERE color = $1"
)

func boundAfterContext(ctx context.Context, db *pgxpool.Pool, c string) (pgx.Rows, error) {
	return db.Query(ctx, "SELECT id FROM items WHERE color = $1", c)
}

func splicedAfterContext(ctx context.Context, db *pgxpool.Pool, c string) (pgx.Rows, error) {
	text := "SELECT id FROM items WHERE shop = $1 AND color = '" + c + "'"
	return db.Query(ctx, text, 1)
}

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
			`boundAfterContext(ctx, db, color)`,
			`ctx := context.WithValue(ctx, "color", color); db.Query(ctx, "SELECT id FROM items WHERE shop = $1", 1)`,
			`callCtx := context.WithValue(ctx, "color", color); db.Exec(callCtx, "DELETE FROM items WHERE shop = $1", 1)`,
			`call := "CALL mark($1)"; db.Exec(call, color)`,
			`var typed string = "SELECT id FROM items WHERE color = $1"; db.Query(typed, color)`,
			`db.Query(inBlock, color)`,
			`db.Exec("NOTIFY items, $1", color)`,
			`parent := context.WithValue(ctx, "color", color); db.QueryContext(parent, "SELECT id FROM items WHERE shop = $1", 1)`,
			`db.Query("SELECT id FROM "+table+" WHERE color = $1", color)`,
			`db.Query(fmt.Sprintf("SELECT id FROM %s WHERE color = $1", table), color)`,
			`long := ` + "`" + `
		SELECT id FROM items WHERE color = $1` + "`" + `; db.Query(long, color)`,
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
			`splicedAfterContext(ctx, db, color)`,
			`text := colorQuery(color); db.Query(text, 1)`,
			`db.Query(ctx, colorQuery(color), 1)`,
			`db.Query(client, "SELECT id FROM items WHERE shop = $1 AND color = '"+color+"'", 1)`,
			`db.Query("items-"+kind, "SELECT id FROM items WHERE shop = $1 AND color = '"+color+"'", 1)`,
			`text := pick(); db.Query(text, "SELECT id FROM items WHERE shop = $1 AND color = '"+color+"'", 1)`,
			`name := "items by color"; db.Query(name, "SELECT id FROM items WHERE shop = $1 AND color = '"+color+"'", 1)`,
		}},
		{"js/bound", "a.js", jsFile, lexctx.LangJavaScript, false, []string{
			`db.query("SELECT id FROM items WHERE color = $1", [color]);`,
			`const text = "SELECT id FROM items WHERE color = $1"; db.query(text, [color]);`,
			`const text = "SELECT id FROM items WHERE color = ?"; pool.query(text, [color]);`,
			`const text = "SELECT id FROM items WHERE color = ?"; connection.execute(text, [color]);`,
			`const text = "SELECT id FROM items WHERE color = $1"; prisma.$queryRawUnsafe(text, color);`,
			`const text = "SELECT id FROM items WHERE color = ?"; connection.query(text, [color], (err, rows) => res.json(rows));`,
			`db.query(FIXED, [color]);`,
			`const typed: string = "SELECT id FROM items WHERE color = $1"; db.query(typed, [color]);`,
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
				found := findsSQLInjection(lang.file, lang.lang, lang.src, body)
				if found != lang.found {
					t.Errorf("found %v, want %v", found, lang.found)
				}
			})
		}
	}
}

// pgx and clickhouse-go take a context before the text, under the names database/sql
// uses without one.
func TestTheSQLTextMayFollowAContext(t *testing.T) {
	const src = `package store

func handle(ctx context.Context, db *pgxpool.Pool, c *gin.Context, r *http.Request) {
	color := r.FormValue("color")
	BODY
}
`
	for _, first := range []string{
		"ctx", "context.Background()", "context.TODO()", "r.Context()", "c.Request.Context()", "nil", "c", "s.ctx", "parent",
	} {
		for _, call := range []string{"Query", "QueryRow", "Exec"} {
			for body, want := range map[string]bool{
				`db.` + call + `(` + first + `, "SELECT id FROM items WHERE shop = $1 AND color = '"+color+"'", 1)`:                            true,
				`text := "SELECT id FROM items WHERE shop = $1 AND color = '" + color + "'"; db.` + call + `(` + first + `, text, 1)`:          true,
				`text := fmt.Sprintf("SELECT id FROM items WHERE shop = $1 AND color = '%s'", color); db.` + call + `(` + first + `, text, 1)`: true,
				`db.` + call + `(` + first + `, "SELECT id FROM items WHERE color = $1", color)`:                                               false,
				`text := "SELECT id FROM items WHERE color = $1"; db.` + call + `(` + first + `, text, color)`:                                 false,
			} {
				t.Run(body, func(t *testing.T) {
					if found := findsSQLInjection("a.go", lexctx.LangGo, src, body); found != want {
						t.Errorf("found %v, want %v", found, want)
					}
				})
			}
		}
	}
}

// Not every JavaScript call of these names has the text first.
func TestTheSQLTextInJavaScriptMayNotBeFirst(t *testing.T) {
	const src = `app.get("/items", async (req, res) => {
  const color = req.query.color;
  BODY
});
`
	for body, want := range map[string]bool{
		"db.query({ text: `SELECT id FROM items WHERE color = '${color}'`, values: [1] });":            true,
		"db.query({ text: `SELECT id FROM items WHERE color = '${color}'` }, [1]);":                    true,
		"connection.query({ sql: `SELECT id FROM items WHERE color = '${color}'`, timeout: 1 }, [1]);": true,
		"const q = { text: `SELECT id FROM items WHERE color = '${color}'` }; db.query(q, [1]);":       true,
		"db.query(client, `SELECT id FROM items WHERE color = '${color}'`, [1]);":                      true,
		"db.query(req.db, `SELECT id FROM items WHERE color = '${color}'`, [1]);":                      true,
		"const text = `SELECT id FROM items WHERE color = '${color}'`; db.query(client, text, [1]);":   true,
		"db.query({ timeout: 1 }, `SELECT id FROM items WHERE color = '${color}'`, [1]);":              true,
		`db.query({ text: "SELECT id FROM items WHERE color = $1" }, [color]);`:                        false,
		`db.query("SELECT id FROM items WHERE color = $1", [color]);`:                                  false,
	} {
		t.Run(body, func(t *testing.T) {
			if found := findsSQLInjection("a.js", lexctx.LangJavaScript, src, body); found != want {
				t.Errorf("found %v, want %v", found, want)
			}
		})
	}
}

func findsSQLInjection(file string, lang lexctx.Lang, src, body string) bool {
	src = strings.Replace(src, "BODY", strings.ReplaceAll(body, "; ", "\n\t"), 1)
	for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(file, lang, []byte(src))) {
		if f.Sink.VulnClass == taint.VulnSQLInjection {
			return true
		}
	}
	return false
}
