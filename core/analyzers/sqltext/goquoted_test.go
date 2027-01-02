package sqltext

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// quotedPage is a Go file with the two driver packages, helpers and one method.
func quotedPage(imports, helpers, body string) []byte {
	return []byte("package shop\n\nimport (\n\t\"fmt\"\n" + imports + ")\n" + helpers +
		"\nfunc remove(ctx context.Context, db *sql.DB, schema, name, id string) {\n" + body + "}\n")
}

const drivers = "\t\"github.com/lib/pq\"\n\t\"github.com/jackc/pgx/v5\"\n"

const qualifyPQ = "\nfunc qualify(schema, table string) string { return pq.QuoteIdentifier(schema) + \".\" + pq.QuoteIdentifier(table) }\n"

func exec(expr string) string {
	return "\tdb.ExecContext(ctx, fmt.Sprintf(\"DELETE FROM %s WHERE id = $1\", " + expr + "), id)\n"
}

// A table name that the driver's own function quotes changes no statement (#1561).
func TestAQuotedIdentifierIsNoFinding(t *testing.T) {
	for _, c := range []struct{ name, imports, helpers, body string }{
		{"pq", drivers, "", exec("pq.QuoteIdentifier(schema)")},
		{"pq under another name", "\tq \"github.com/lib/pq\"\n", "", exec("q.QuoteIdentifier(schema)")},
		{"pgx", drivers, "", exec("pgx.Identifier{schema, \"orders\"}.Sanitize()")},
		{"pgx without a version", "\t\"github.com/jackc/pgx\"\n", "", exec("pgx.Identifier{schema}.Sanitize()")},
		{"schema and table", drivers, "", "\tdb.Exec(fmt.Sprintf(`SELECT id FROM %s.%s`, pq.QuoteIdentifier(schema), pq.QuoteIdentifier(name)))\n"},
		{"joined with +", drivers, "", "\tdb.Exec(\"DELETE FROM \" + pq.QuoteIdentifier(name) + \" WHERE id = $1\", id)\n"},
		{"a helper", drivers, qualifyPQ, exec("qualify(schema, \"orders\")")},
		{"a helper with Sprintf", drivers, "\nfunc table(s, t string) string { return fmt.Sprintf(\"%s.%s\", pgx.Identifier{s}.Sanitize(), pq.QuoteIdentifier(t)) }\n", exec("table(schema, name)")},
		{"after a schema part of the code", drivers, "", "\tdb.Exec(fmt.Sprintf(`SELECT a FROM shop.%s`, pq.QuoteIdentifier(name)))\n"},
		{"join, only and if exists", drivers, "", "\tdb.Exec(fmt.Sprintf(`SELECT a FROM ONLY %s JOIN %s ON true`, pq.QuoteIdentifier(schema), pq.QuoteIdentifier(name)))\n\tdb.Exec(\"DROP TABLE IF EXISTS \" + pq.QuoteIdentifier(name))\n"},
		{"in the head of an if", drivers, "", "\tif _, err := db.ExecContext(ctx, fmt.Sprintf(\"UPDATE %s SET a = $1\", pq.QuoteIdentifier(name)), id); err != nil {\n\t\treturn\n\t}\n"},
		{"with values of other kinds", drivers, "", "\tdb.Exec(fmt.Sprintf(\"UPDATE %s SET a = $1, b = $2, c = $3, d = $4\", pq.QuoteIdentifier(name)), u.ID, m[\"k\"], time.Now(), \"new\")\n"},
		{"the result is kept", drivers, "", "\t_, err := db.ExecContext(ctx, fmt.Sprintf(\"UPDATE %s SET a = 1\", pq.QuoteIdentifier(name)))\n\tlog(err)\n"},
		{"over lines", drivers, "", "\t_, err := db.ExecContext(ctx,\n\t\tfmt.Sprintf(\"INSERT INTO %s (a) VALUES ($1)\",\n\t\t\tpq.QuoteIdentifier(name)),\n\t\tid)\n\tlog(err)\n"},
	} {
		if got := ScanFile("shop/page.go", lexctx.LangGo, quotedPage(c.imports, c.helpers, c.body)); len(got) != 0 {
			t.Errorf("%s: %s", c.name, got[0].Message)
		}
	}
}

// Everything that is not exactly that stays reported.
func TestWhatOnlyLooksQuotedStaysReported(t *testing.T) {
	beside := func(s string) string {
		return "\t" + s + "; db.Exec(fmt.Sprintf(`SELECT a FROM %s`, pq.QuoteIdentifier(name)))\n\t_ = q\n"
	}
	format := func(f string) string { return "\tdb.Exec(fmt.Sprintf(`" + f + "`, pq.QuoteIdentifier(name)))\n" }
	for _, c := range []struct{ name, imports, helpers, body string }{
		{"a helper that returns more than a name", drivers, "\nfunc tbl(s string) string { return \"orders WHERE owner_id = \" + pq.QuoteIdentifier(s) }\n", exec("tbl(name)")},
		{"a helper with a literal table", drivers, "\nfunc tbl(s string) string { return pq.QuoteIdentifier(s) + \".orders\" }\n", exec("tbl(schema)")},
		{"a column after a dot", drivers, "", format("SELECT a FROM t o WHERE o.owner_id = o.%s")},
		{"order by", drivers, "", format("SELECT a FROM t ORDER BY %s")},
		{"set", drivers, "", format("UPDATE t SET %s = 1")},
		{"a selected column", drivers, "", format("SELECT t.%s FROM t")},
		{"a comparison", drivers, "", format("SELECT a FROM t WHERE %s = 1")},
		{"distinct from", drivers, "", format("SELECT a FROM t WHERE a IS DISTINCT FROM %s")},
		{"from inside brackets", drivers, "", format("SELECT extract(epoch FROM %s) FROM t")},
		{"a function call", drivers, "", format("SELECT a FROM %s()")},
		{"a function of a schema", drivers, "", format("SELECT a FROM %s.run(1)")},
		{"two schema parts", drivers, "", format("SELECT a FROM x.y.%s")},
		{"a word from a comment", drivers, "", format("SELECT a -- FROM\n%s")},
		{"inside single quotes", drivers, "", format("SELECT a FROM t WHERE b = '%s'")},
		{"inside double quotes", drivers, "", format(`SELECT a FROM "%s"`)},
		{"inside backticks", drivers, "", "\tdb.Exec(fmt.Sprintf(\"SELECT a FROM `%s`\", pq.QuoteIdentifier(name)))\n"},
		{"inside dollar quotes", drivers, "", format("SELECT $$ FROM %s $$")},
		{"inside a comment", drivers, "", format("SELECT a FROM t -- FROM %s")},
		{"inside quotes opened before +", drivers, "", "\tdb.Exec(\"SELECT a FROM t WHERE b = 'x FROM \" + pq.QuoteIdentifier(name) + \"'\")\n"},
		{"after a backslash", drivers, "", format(`SELECT a FROM t WHERE b = E'\' FROM %s`)},
		{"where a value is read", drivers, "", format("SELECT a FROM t WHERE owner = %s")},
		{"in a list of values", drivers, "", format("INSERT INTO t (a) VALUES (%s)")},
		{"as a column", drivers, "", format("SELECT %s FROM t")},
		{"one of two is plain", drivers, "", "\tdb.Exec(fmt.Sprintf(`SELECT a FROM %s.%s`, pq.QuoteIdentifier(name), schema))\n"},
		{"changed afterwards", drivers, "", exec("strings.Trim(pq.QuoteIdentifier(name), `\"`)")},
		{"sliced", drivers, "", exec("pq.QuoteIdentifier(name)[1:]")},
		{"kept and added to", drivers, "", "\tq := fmt.Sprintf(`SELECT a FROM %s`, pq.QuoteIdentifier(name))\n\tq += \" WHERE b = \" + id\n\tdb.Exec(q)\n"},
		{"beside a plain value", drivers, "", "\tdb.Exec(fmt.Sprintf(`SELECT a FROM %s WHERE b = '%s'`, pq.QuoteIdentifier(name), id))\n"},
		{"another query on the line", drivers, "", "\tdb.Exec(fmt.Sprintf(`SELECT a FROM %s`, pq.QuoteIdentifier(name))); db.Exec(`DELETE FROM t WHERE a = ` + id)\n"},
		{"another text on the line", drivers, "", "\tq := `DELETE FROM t WHERE a = ` + id; db.Exec(fmt.Sprintf(`SELECT a FROM %s`, pq.QuoteIdentifier(name)))\n\t_ = q\n"},
		{"another text on a line that is given a number", drivers, "", "//line page.go:900\n\tq := `DELETE FROM t WHERE a = ` + id; db.Exec(fmt.Sprintf(`SELECT a FROM %s`, pq.QuoteIdentifier(name)))\n\t_ = q\n"},
		{"a field on the line", drivers, "", beside("q := `SELECT a FROM t WHERE b = '` + u.Name + `'`")},
		{"an entry on the line", drivers, "", beside("q := `SELECT a FROM t WHERE b = '` + m[`k`] + `'`")},
		{"a field in a format on the line", drivers, "", beside("q := fmt.Sprintf(`SELECT a FROM t WHERE b = '%s'`, u.Name)")},
		{"what a call gives on the line", drivers, "", beside("q := `SELECT a FROM t WHERE b = ` + get()")},
		{"a field on the line, given to a function", drivers, "", beside("run(`SELECT a FROM t WHERE b = ` + u.Name)")},
		{"a field on the line, added", drivers, "", beside("q += `SELECT a FROM t WHERE b = ` + u.Name")},
		{"a field on the line, in a list", drivers, "", beside("q := []string{`SELECT a FROM t WHERE b = ` + u.Name}")},
		{"a field behind a text from the line before", drivers, "", "\tq := `\nSELECT a FROM t WHERE b = ` + u.Name; db.Exec(fmt.Sprintf(`SELECT a FROM %s`, pq.QuoteIdentifier(name)))\n\t_ = q\n"},
		{"a query in what is quoted", drivers, "", "\tdb.Exec(fmt.Sprintf(`SELECT a FROM %s`, pq.QuoteIdentifier(first(db.Query(`SELECT a FROM t WHERE b = `+u.Name)))))\n"},
		{"a field in a value of the query", drivers, "", "\tdb.Exec(fmt.Sprintf(`SELECT a FROM %s WHERE b = $1`, pq.QuoteIdentifier(name)), run(`SELECT a FROM t WHERE b = `+u.Name))\n"},
		{"a field on a line that is given a number", drivers, "", "//line page.go:900\n" + beside("q := `SELECT a FROM t WHERE b = ` + u.Name")},
		{"quoted by hand", drivers, "", exec("\"\\\"\" + name + \"\\\"\"")},
		{"another package of that name", "\t\"example.com/lib/pq\"\n", "", exec("pq.QuoteIdentifier(name)")},
		{"another pgx", "\t\"example.com/jackc/pgx/v5\"\n", "", exec("pgx.Identifier{name}.Sanitize()")},
		{"a variable called pq", drivers, "", "\tpq := other()\n" + exec("pq.QuoteIdentifier(name)")},
		{"a method of that name", drivers, "", exec("db.QuoteIdentifier(name)")},
		{"a conversion", drivers, "", exec("pgx.Identifier(parts).Sanitize()")},
		{"a helper with a branch", drivers, "\nfunc tbl(s string) string {\n\tif s == \"x\" {\n\t\treturn s\n\t}\n\treturn pq.QuoteIdentifier(s)\n}\n", exec("tbl(name)")},
		{"a helper with two statements", drivers, "\nfunc tbl(s string) string {\n\ts = add(s)\n\treturn pq.QuoteIdentifier(s)\n}\n", exec("tbl(name)")},
		{"a helper with a bare parameter", drivers, "\nfunc tbl(s, t string) string { return pq.QuoteIdentifier(s) + \".\" + t }\n", exec("tbl(schema, name)")},
		{"a helper that quotes by hand", drivers, "\nfunc tbl(s string) string { return `\"` + s + `\"` }\n", exec("tbl(name)")},
		{"a helper that puts it in quotes", drivers, "\nfunc tbl(s string) string { return \"'\" + pq.QuoteIdentifier(s) + \"'\" }\n", exec("tbl(name)")},
		{"a helper shadowed", drivers, qualifyPQ, "\tqualify := other()\n" + exec("qualify(schema, name)")},
		{"a helper that is set elsewhere", drivers, "\nvar tbl = func(s string) string { return pq.QuoteIdentifier(s) }\n", exec("tbl(name)")},
	} {
		if len(ScanFile("shop/page.go", lexctx.LangGo, quotedPage(c.imports, c.helpers, c.body))) == 0 {
			t.Errorf("%s: not reported", c.name)
		}
	}
}

// A file of many quoted statements is not searched again for each.
func TestManyQuotedStatementsAreReadOnce(t *testing.T) {
	work := func(n int) int {
		src := quotedPage(drivers, "", strings.Repeat(exec("pq.QuoteIdentifier(name)"), n))
		c := newGoConstants(src, func(string) goNames { return nil })
		c.quotedIn()
		before := c.work
		starts := c.quoted.calls
		if len(starts) != n {
			t.Fatalf("quoted calls: %d, want %d", len(starts), n)
		}
		for _, l := range starts {
			if !c.quotedRun(l[0], l[1]) {
				t.Fatal("a quoted statement is not seen")
			}
		}
		return c.work - before
	}
	if short, long := work(500), work(2_000); short == 0 || long > 5*short {
		t.Errorf("%d steps for 500 statements, %d for 2,000", short, long)
	}
}
