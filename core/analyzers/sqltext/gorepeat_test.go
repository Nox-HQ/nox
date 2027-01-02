package sqltext

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func repeatPage(imports, body string) []byte {
	return []byte("package shop\n\nimport (\n" + imports + ")\n\nfunc page(ctx context.Context, db *sql.DB, name string, names []string, ids []any) {\n" + body + "}\n")
}

const realStrings = "\t\"strings\"\n\t\"fmt\"\n"

// A literal that is repeated, and what a loop takes from a list of literals, are the code's
// own text (#1559).
func TestTextTheCodeRepeatsIsNoFinding(t *testing.T) {
	for _, c := range []struct{ name, body string }{
		{"repeated", "\tdb.Query(`SELECT id FROM t WHERE id IN (?`+strings.Repeat(\", ?\", len(ids)-1)+`)`, ids...)\n"},
		{"repeated, in a format", "\tdb.Query(fmt.Sprintf(`SELECT id FROM t WHERE id IN (?%s)`, strings.Repeat(\", ?\", len(ids)-1)), ids...)\n"},
		{"repeated, kept in a variable", "\tq := `SELECT id FROM t WHERE id IN (?` + strings.Repeat(`,?`, len(ids)-1) + `)`\n\tdb.Query(q, ids...)\n"},
		{"repeated, over lines", "\tdb.Query(`SELECT id FROM t WHERE id IN (?`+\n\t\tstrings.Repeat(\", ?\", len(ids)-1)+\n\t\t`)`, ids...)\n"},
		{"a list", "\tfor _, table := range []string{\"orders\", \"invoices\"} {\n\t\tdb.QueryRow(`SELECT MAX(at) FROM ` + table)\n\t}\n"},
		{"an array", "\tfor _, table := range [...]string{\"orders\", \"invoices\"} {\n\t\tdb.Exec(fmt.Sprintf(`DELETE FROM %s`, table))\n\t}\n"},
		{"a list, the text kept in a variable", "\tfor _, table := range []string{\"orders\"} {\n\t\tq := `DELETE FROM ` + table + ` WHERE a = 1`\n\t\tdb.Exec(q)\n\t}\n"},
		{"two lists", "\tfor _, t := range []string{\"orders\"} {\n\t\tdb.Exec(`DELETE FROM ` + t)\n\t}\n\tfor _, t := range []string{\"invoices\"} {\n\t\tdb.Exec(`DELETE FROM ` + t)\n\t}\n"},
	} {
		if got := ScanFile("shop/page.go", lexctx.LangGo, repeatPage(realStrings, c.body)); len(got) > 0 {
			t.Errorf("%s: %s", c.name, got[0].Message)
		}
	}
}

func TestTextThatOnlyLooksRepeatedStaysReported(t *testing.T) {
	in := func(part string) string {
		return "\tdb.Query(`SELECT id FROM t WHERE id IN (`+" + part + "+`)`)\n"
	}
	loop := func(list, body string) string {
		return "\tfor _, table := range " + list + " {\n" + body + "\t\tdb.QueryRow(`SELECT MAX(at) FROM ` + table)\n\t}\n"
	}
	two := "[]string{\"orders\", \"invoices\"}"
	for _, c := range []struct{ name, imports, body string }{
		{"a value repeated", realStrings, in("strings.Repeat(name, 2)")},
		{"a value in what is repeated", realStrings, in("strings.Repeat(\"?\"+name, 2)")},
		{"another function of strings", realStrings, in("strings.ToUpper(name)")},
		{"changed afterwards", realStrings, in("strings.Replace(strings.Repeat(\"?\", 2), \"?\", name, 1)")},
		{"beside a value", realStrings, in("strings.Repeat(\"?\", 2)+name")},
		{"two of them, one of a value", realStrings, in("strings.Repeat(\"?\", 2)+`,`+strings.Repeat(name, 2)")},
		{"two queries on a line, one of a value", realStrings, "\tdb.Query(`SELECT a FROM t WHERE a = `+strings.Repeat(\"?\", 1)); db.Query(`SELECT a FROM t WHERE a = `+strings.Repeat(name, 1))\n"},
		{"on a line that is given a number", realStrings, "//line page.go:900\n\tdb.Query(`SELECT a FROM t WHERE a = ` + strings.Repeat(name, 1))\n"},
		{"another package of that name", "\t\"shop.example/strings\"\n", in("strings.Repeat(\"?\", 2)")},
		{"another package under that name", "\tstrings \"shop.example/text\"\n", in("strings.Repeat(\"?\", 2)")},
		{"a variable called strings", realStrings, "\tstrings := other(name)\n" + in("strings.Repeat(\"?\", 2)")},
		{"a method called Repeat", realStrings, in("db.Repeat(\"?\", 2)")},
		{"a query in the number", realStrings, in("strings.Repeat(\"?\", count(db.Query(`SELECT a FROM t WHERE a = `+name)))")},
		{"added to later", realStrings, "\tq := `SELECT id FROM t WHERE id IN (` + strings.Repeat(\"?\", 2) + `)`\n\tq += name\n\tdb.Query(q)\n"},
		{"a list with a value", realStrings, loop("[]string{\"orders\", name}", "")},
		{"a list with the name of the loop", realStrings, "\ttable := name\n" + loop("[]string{table}", "")},
		{"a list with a name", realStrings, "\tnames = append(names, name)\n" + loop("names", "")},
		{"a list that a call gives", realStrings, loop("tables(name)", "")},
		{"a list of a type", realStrings, loop("list{\"orders\"}", "")},
		{"set again", realStrings, loop(two, "\t\ttable = name\n")},
		{"added to", realStrings, loop(two, "\t\ttable += name\n")},
		{"its address given", realStrings, loop(two, "\t\tadd(&table, name)\n")},
		{"another variable of that name", realStrings, loop(two, "") + "\tfor _, table := range names {\n\t\tdb.Exec(`DELETE FROM ` + table)\n\t}\n"},
		{"the keys of a map", realStrings, "\tfor table := range seen {\n\t\tdb.Exec(`DELETE FROM ` + table)\n\t}\n"},
		{"the value of a map", realStrings, loop("map[string]string{\"a\": name}", "")},
		{"beside a value from outside", realStrings, "\tfor _, table := range []string{\"orders\"} {\n\t\tdb.Exec(`DELETE FROM ` + table + ` WHERE a = ` + name)\n\t}\n"},
	} {
		if len(ScanFile("shop/page.go", lexctx.LangGo, repeatPage(c.imports, c.body))) == 0 {
			t.Errorf("%s: not reported", c.name)
		}
	}
	// A variable of the package may be set by any function that is called.
	src := strings.Replace(string(repeatPage(realStrings, "\tfor _, table = range "+two+" {\n\t\tadd(name)\n\t\tdb.Exec(`DELETE FROM ` + table)\n\t}\n")), "\nfunc page", "\nvar table string\n\nfunc add(name string) { table = name }\n\nfunc page", 1)
	if len(ScanFile("shop/page.go", lexctx.LangGo, []byte(src))) == 0 {
		t.Error("a variable of the package: not reported")
	}
}
