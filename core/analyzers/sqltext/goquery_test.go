package sqltext

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

const goHead = "package shop\n\nimport (\n\t\"encoding/json\"\n\t\"fmt\"\n\t\"os\"\n\t\"strings\"\n\n\t\"github.com/jackc/pgx/v5\"\n\t\"github.com/lib/pq\"\n\n\t\"example.test/shop/config\"\n)\n\nconst ordersTable = \"orders\"\n\nvar tables = []string{\"orders\"}\n\n"

// rated is "" for no finding, otherwise its severity.
func rated(src string) string {
	got := ScanFile("a.go", lexctx.LangGo, []byte(src))
	if len(got) == 0 {
		return ""
	}
	return string(got[0].Severity)
}

func TestGoRequestInQuery(t *testing.T) {
	for name, body := range map[string]string{
		"a value, kept":             "func f(db *sql.DB, r *http.Request) {\n\tshop := r.URL.Query().Get(\"shop\")\n\tq := \"SELECT id FROM orders WHERE shop = '\" + shop + \"'\"\n\tdb.Query(q)\n}",
		"a value, formatted":        "func f(db *sql.DB, r *http.Request) {\n\tshop := r.FormValue(\"shop\")\n\tq := fmt.Sprintf(\"SELECT id FROM orders WHERE shop = '%s'\", shop)\n\trows, err := db.QueryContext(r.Context(), q)\n\t_, _ = rows, err\n}",
		"handed on":                 "func f(db *sql.DB, shop string) {\n\tquery := fmt.Sprintf(\"SELECT id FROM orders WHERE shop = '%s'\", shop)\n\tdb.Query(query)\n}",
		"order by":                  "func f(db *sql.DB, r *http.Request) {\n\tq := \"SELECT id FROM orders ORDER BY \" + r.URL.Query().Get(\"by\")\n\tdb.Query(q)\n}",
		"order by, a parameter":     "func f(db *sql.DB, by string) {\n\tq := fmt.Sprintf(\"SELECT id FROM orders ORDER BY %s\", by)\n\tdb.Query(q)\n}",
		"order by, a field":         "func f(db *sql.DB, req listRequest) {\n\tq := fmt.Sprintf(\"SELECT id FROM orders ORDER BY %s\", req.SortBy)\n\tdb.Query(q)\n}",
		"a table, a field":          "func f(db *sql.DB, req *listRequest) {\n\tq := \"SELECT id FROM \" + req.Table + \" WHERE id = 1\"\n\tdb.Query(q)\n}",
		"a value, over lines":       "func (s *store) f(req listRequest) {\n\tq := `\n\t\tSELECT id\n\t\tFROM orders\n\t\tWHERE shop = '` + req.Shop + `'`\n\ts.db.Query(q)\n}",
		"a table beside a field":    "func (s *store) f(table string) {\n\tq := fmt.Sprintf(\"SELECT id FROM %s.%s WHERE id = 1\", s.table, table)\n\ts.db.Query(q)\n}",
		"a field as a value":        "func (s *store) f() {\n\tq := \"SELECT id FROM orders WHERE shop = '\" + s.table + \"'\"\n\ts.db.Query(q)\n}",
		"a request that is decoded": "func f(db *sql.DB, r *http.Request) {\n\tvar in listRequest\n\t_ = json.NewDecoder(r.Body).Decode(&in)\n\tq := \"SELECT id FROM \" + in.Table\n\tdb.Query(q)\n}",
		"decoded by a pointer":      "func f(db *sql.DB, r *http.Request) {\n\tin := &listRequest{}\n\t_ = json.NewDecoder(r.Body).Decode(in)\n\tq := \"SELECT id FROM \" + in.Table\n\tdb.Query(q)\n}",
		"beside a function's own":   "func f(db *sql.DB, shop string) {\n\tq := \"SELECT id FROM orders WHERE shop = \" + shop\n\trun(func(q string) {})\n\tdb.Query(q)\n}",
		"a clause beside a field":   "func (s *store) f(orderBy string) {\n\tq := \"SELECT id FROM \" + s.table + \" ORDER BY \" + orderBy\n\ts.db.Query(q)\n}",
		"all of it by a caller":     "func (s *store) f(custom string) {\n\tq := \"SELECT id FROM \" + s.table\n\tif custom != \"\" {\n\t\tq = custom\n\t}\n\ts.db.Query(q)\n}",
		"a constant in the format":  "func f(db *sql.DB, shop string) {\n\tq := fmt.Sprintf(\"SELECT id FROM \"+ordersTable+\" WHERE shop = '%s'\", shop)\n\tdb.Query(q)\n}",
		"after one that is fixed":   "func f(db *sql.DB, shop string, fast bool) {\n\tq := `SELECT id FROM orders WHERE shop = ` + shop\n\tif fast {\n\t\tq = `SELECT 1 FROM orders`\n\t\tdb.Query(q)\n\t}\n\tdb.Query(q)\n}",
		"kept in a field":           "func (s *store) f() {\n\ts.table = s.req.FormValue(\"t\")\n\tq := \"SELECT id FROM \" + s.table\n\ts.db.Query(q)\n}",
		"added alone":               "func f(db *sql.DB, shop string) {\n\tq := \"SELECT id FROM orders WHERE shop = \"\n\tq += shop\n\tdb.Query(q)\n}",
	} {
		if got := rated(goHead + body + "\n"); got == "" {
			t.Errorf("%s: no finding\n%s", name, body)
		}
	}
}

func TestGoQueryForms(t *testing.T) {
	long := strings.Repeat("\n\tJOIN more USING (id)", 12)
	for body, want := range map[string]bool{
		"db.Query(fmt.Sprintf(`SELECT id FROM orders WHERE shop = %s`, shop))":                                                                   true,
		"db.Query(fmt.Sprintf(`SELECT id FROM %[1]s WHERE id = 1`, shop))":                                                                       true,
		"db.Query(fmt.Sprintf(`\n\tSELECT id\n\tFROM orders" + long + "\n\tWHERE shop = %s\n\t`,\n\t\tshop))":                                    true,
		"q := fmt.Sprintf(\"SELECT id FROM %s WHERE id = 1\", shop)\n\tdb.Query(q)":                                                              true,
		"db.Raw(`SELECT id FROM orders WHERE shop = ` + shop).Exec()":                                                                            true,
		"q := `SELECT id FROM ` + fmt.Sprintf(ordersTable, shop) // it may hold a verb\n\tdb.Query(q)":                                           true,
		"q := `SELECT id FROM orders WHERE a = ` + shop\n\tif q := `SELECT 1`; ok {\n\t}\n\tdb.Query(q)":                                         true,
		"q := `SELECT id FROM orders WHERE a = ` + shop\n\tfor q := `SELECT 1`; ok; {\n\t}\n\tdb.Query(q)":                                       true,
		"q := `SELECT id FROM orders WHERE a = ` + shop\n\tswitch q := `SELECT 1`; q {\n\t}\n\tdb.Query(q)":                                      true,
		"q := `SELECT id FROM orders WHERE shop = ?`\n\tdb.Query(q, \"a\"+shop)":                                                                 false,
		"q := `SELECT id FROM orders`\n\tq += fmt.Sprintf(` LIMIT %d`, len(shop)+n)\n\tdb.Query(q)":                                              false,
		"q := `SELECT id FROM ` + ordersTable\n\tdb.Query(q)":                                                                                    false,
		"q := `SELECT id FROM orders WHERE shop = ` + shop\n\t_ = q\n\tq = `SELECT id FROM orders`\n\tdb.Query(q)":                               false,
		"q := `SELECT id FROM orders`\n\tif ok {\n\t\tq := `SELECT id FROM orders WHERE a = ` + shop\n\t\t_ = q\n\t}\n\tdb.Query(q)":             false,
		"q := `SELECT id FROM orders`\n\tif ok {\n\t\tq := `SELECT id FROM orders WHERE a = `\n\t\tq += shop\n\t\t_ = q\n\t}\n\tdb.Query(q)":     false,
		"var q string\n\tif ok {\n\t\tq := ``\n\t\t_ = q\n\t}\n\tif ok {\n\t\tq = `SELECT id FROM orders WHERE a = ` + shop\n\t}\n\tdb.Query(q)": true,
		"q := r.FormValue(`by`)\n\tq = `SELECT id FROM orders ORDER BY ` + q\n\tdb.Query(q)":                                                     true,
		"shop = `SELECT id FROM orders ORDER BY ` + shop\n\tdb.Query(shop)":                                                                      true,
		"var q string\n\tq = `SELECT id FROM orders`\n\tq = `SELECT 1 FROM (` + q + `) o`\n\tdb.Query(q)":                                        false,
		"q := build()\n\tq = q + ` WHERE id = 1`\n\tdb.Query(q)":                                                                                 false,
		"where := `shop = ` + shop\n\tdb.Query(`SELECT id FROM orders WHERE ` + where)":                                                          false,
	} {
		src := goHead + "func f(db *sql.DB, shop string) {\n\t" + body + "\n}\n"
		if got := rated(src); (got != "") != want {
			t.Errorf("%s: %q, want reported %v", body, got, want)
		}
	}
}

// However harmless a name looks, there is one level, and the lines alone keep theirs.
func TestGoOneLevel(t *testing.T) {
	if got := rated(goHead + "func (s *store) f(table string) {\n\ts.db.Query(\"SELECT id FROM \" + table)\n}\n"); got != "high" {
		t.Errorf("seen from the lines alone: %q, want high", got)
	}
	for _, name := range []string{"table", "s.table", "local", "tables[0]", "s.pick()", "pq.QuoteIdentifier(table)", "strings.TrimSpace(table)", "table + orderBy", "args[0].(string)", "(table)", "[]string{table}[0]"} {
		head := goHead + "func (s *store) f(table, orderBy string) {\n\tlocal := \"orders\"\n\t"
		if got := rated(head + "q := \"SELECT id FROM \" + " + name + "\n\ts.db.Query(q)\n}\n"); got != "medium" {
			t.Errorf("%s: %q, want medium", name, got)
		}
	}
}

// What nox can't see may look the same in two functions; each has its own finding.
func TestGoOneFindingForEachQuery(t *testing.T) {
	one := "func (s *store) %s() {\n\tq := \"SELECT id FROM \" + s.table\n\trewrite(&q)\n\ts.db.Query(q)\n\ts.db.Query(q)\n}\n"
	src := goHead + strings.ReplaceAll(one, "%s", "f") + strings.ReplaceAll(one, "%s", "g")
	if got := ScanFile("a.go", lexctx.LangGo, []byte(src)); len(got) != 2 {
		t.Errorf("%d findings, want one for each of the two", len(got))
	}
}

// The work on a file has a limit, however it is built, and what the lines alone show is still found.
func TestGoWorkHasALimit(t *testing.T) {
	nested := "s.id"
	for range 60 {
		nested = "fmt.Sprintf(`%[1]s%[1]s`, " + nested + ", 0)"
	}
	for name, line := range map[string]string{ // every second part is repeated
		"often":     "|\ts.db.Query(long)\n|",
		"numbers":   "\tq = fmt.Sprintf(`|%[1]d|`, name)\n",
		"set again": "|\tname = name + \"a\"\n\ts.db.Query(\"SELECT id FROM \" + name)\n|",
		"branches":  "|\tif s.ok {\n\t\tq = \"SELECT id FROM \" + s.id; s.db.Query(\"SELECT id FROM \" + s.id)\n\t}\n\ts.db.Query(q)\n|",
		"at once":   "\t|a, |q = f(0" + "|, b|)\n",
		"verbs":     "\tq = fmt.Sprintf(`SELECT id FROM |%[1]s|`, s|.b|)\n",
		"long name": "\tq = fmt.Sprintf(`SELECT id FROM |%[1]s|`, s.|b|)\n",
		"chain":     "\tx|.a()|\n",
		"calls":     "\tx|()|\n",
		"queries":   "\tx|.Query(`SELECT id FROM orders`)|\n",
		"nested":    "|\tq = func() string {\n|\treturn name\n|\t}()\n|",
		"one text":  "\tq = |\"SELECT id FROM \" + name +\n|name\n",
		"doubled":   "\ts.db.Query(" + nested + ")\n",
	} {
		t.Run(name, func(t *testing.T) {
			p, n := strings.Split(line+"||||", "|"), 5000
			src := []byte(goHead + "func (s *store) f(shop string) {\n\tname, q := \"a\", \"\"\n\tlong := `SELECT id FROM orders WHERE id = `" + strings.Repeat(" + s.id", 500) + "\n" +
				p[0] + strings.Repeat(p[1], n) + p[2] + strings.Repeat(p[3], n) + p[4] + "\ts.db.Query(q)\n\ts.db.Query(\"SELECT id FROM orders WHERE id = \" + shop)\n}\n")
			c := newGoConstants(src, func(string) goNames { return nil })
			_, all := c.queriesBeside(nil, func(int, []string) findings.Finding { return findings.Finding{} })
			var names int
			for _, r := range c.reads {
				for _, n := range r.names {
					names += len(n)
				}
			}
			if c.work > 2*maxWork || names > maxWork || all != (c.work <= maxWork) {
				t.Errorf("%d steps and %d bytes of names, the limit is %d; all of it: %v", c.work, names, maxWork, all)
			}
			if got := ScanFile("a.go", lexctx.LangGo, src); !slices.ContainsFunc(got, func(f findings.Finding) bool { return f.Severity == findings.SeverityHigh }) {
				t.Error("what the lines show is gone")
			}
		})
	}
}

func TestGoFileThatIsTooMuch(t *testing.T) {
	dir, deg := t.TempDir(), &degrade.Degradations{}
	nested := "s.id"
	for range 60 {
		nested = "fmt.Sprintf(`%[1]s%[1]s`, " + nested + ", 0)"
	}
	var artifacts []discovery.Artifact
	for name, src := range map[string]string{
		"much.go":     goHead + "func (s *store) f(shop string) {\n\ts.db.Query(\"SELECT id FROM orders WHERE id = \" + shop)\n\ts.db.Query(" + nested + ")\n}\n",
		"ordinary.go": goHead + strings.Repeat("func (s *store) f(shop string) {\n\tq := \"SELECT id FROM orders WHERE id = \" + shop\n\ts.db.Query(q)\n}\n", 5000),
	} {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		artifacts = append(artifacts, discovery.Artifact{Path: name, AbsPath: file})
	}
	got, err := NewAnalyzer(WithDegradations(deg)).ScanArtifacts(t.Context(), artifacts)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(got.Findings()); n != 5001 {
		t.Errorf("%d findings, want 5000 in the ordinary file and the one the lines show", n)
	}
	if notes := deg.Items(); len(notes) != 1 || !strings.Contains(notes[0].Detail, "1 Go file(s)") || !strings.HasSuffix(notes[0].Detail, ": much.go") {
		t.Errorf("notes: %v, want one that names much.go", notes)
	}
}
