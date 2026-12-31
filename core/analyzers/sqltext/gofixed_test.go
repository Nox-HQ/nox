package sqltext

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

func goPage(body string) []byte {
	return []byte("package shop\n\nimport \"fmt\"\n\nfunc page(ctx context.Context, db *sql.DB, on bool, name string, names []string) (*sql.Rows, error) {\n\tmore := \"\"\n\tif on {\n\t\tmore = ` AND id < 9`\n\t}\n" + body + "}\n")
}

// A text of fixed parts is no finding only if the database gets it as it is.
func TestAGoQueryThatChangesLater(t *testing.T) {
	for _, c := range []struct{ name, body string }{
		{"with :=, its address given", "\tq := `SELECT id FROM orders WHERE shop = ?` + more\n\tadd(&q, name)\n\treturn db.QueryContext(ctx, q)\n"},
		{"with :=, and set to what that returns", "\tq := `SELECT id FROM orders WHERE shop = ?` + more\n\tq = add(q, name)\n\treturn db.QueryContext(ctx, q)\n"},
		{"with :=, added in a loop", "\tq := `SELECT id FROM orders WHERE shop = ?` + more\n\tfor _, n := range names {\n\t\tq += \" AND c = \" + n\n\t}\n\treturn db.QueryContext(ctx, q)\n"},
		{"with :=, added in the next statement", "\tq := `SELECT id FROM orders WHERE shop = ?` + more\n\tq += \" AND c = \" + name\n\treturn db.QueryContext(ctx, q)\n"},
		{"its address given", "\tvar q string\n\tq = `SELECT id FROM orders WHERE shop = ?` + more\n\tadd(&q, name)\n\treturn db.QueryContext(ctx, q)\n"},
		{"added at the call", "\tvar q string\n\tq = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, q+name)\n"},
		{"given to a function that may add to it", "\tvar q string\n\tq = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, add(q, name))\n"},
		{"and set to what that returns", "\tvar q string\n\tq = `SELECT id FROM orders WHERE shop = ?` + more\n\tq = add(q, name)\n\treturn db.QueryContext(ctx, q)\n"},
		{"joined with a value", "\tvar q string\n\tq = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, strings.Join([]string{q, name}, \" \"))\n"},
		{"added in a loop", "\tvar q string\n\tq = `SELECT id FROM orders WHERE shop = ?` + more\n\tfor _, n := range names {\n\t\tq += \" AND c = \" + n\n\t}\n\treturn db.QueryContext(ctx, q)\n"},
		{"added in the next statement", "\tvar q string\n\tq = `SELECT id FROM orders WHERE shop = ?` + more\n\tq += \" AND c = \" + name\n\treturn db.QueryContext(ctx, q)\n"},
		{"with a part replaced", "\tvar q string\n\tq = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, strings.ReplaceAll(q, \"a\", name))\n"},
		{"a format that is filled later", "\tvar q string\n\tq = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, fmt.Sprintf(q, name))\n"},
		{"at once, given to a function that may add to it", "\treturn db.QueryContext(ctx, add(`SELECT id FROM orders WHERE shop = ?`+more, name))\n"},
		{"at once, joined with a value", "\treturn db.QueryContext(ctx, strings.Join([]string{`SELECT id FROM orders WHERE shop = ?` + more, name}, \" \"))\n"},
		{"at once, with a part replaced", "\treturn db.QueryContext(ctx, strings.ReplaceAll(`SELECT id FROM orders WHERE shop = ?`+more, \"a\", name))\n"},
		{"at once, a format that is filled later", "\treturn db.QueryContext(ctx, fmt.Sprintf(`SELECT id FROM orders WHERE a = %s`+more, name))\n"},
		{"with var, added at the call", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, q+name)\n"},
		{"with var, given to a function that may add to it", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, add(q, name))\n"},
		{"by a Sprintf of its own", "\treturn db.QueryContext(ctx, `SELECT id FROM orders WHERE shop = ?`+more+s.Sprintf(`%s`, more))\n"},
		{"and one that gets nothing but texts", "\treturn db.QueryContext(ctx, `SELECT id FROM orders WHERE shop = ?`+more+s.Sprintf(`%s`, `a`))\n"},
		{"by a variable called fmt", "\tfmt := other(name)\n\treturn db.QueryContext(ctx, `SELECT id FROM orders WHERE shop = ?`+more+fmt.Sprintf(`%s`, `a`))\n"},
		{"given back by a function called Query", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, Query(q, name))\n"},
		{"and by a method", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, s.Query(q, name)+` LIMIT 1`)\n"},
		{"by a function that is no method", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\trows, err := Query(ctx, q, name)\n\treturn rows, err\n"},
		{"another query filled by Sprintf, on the same line", "\tdb.Exec(fmt.Sprintf(`DELETE FROM orders WHERE a = '%s'`, name)); return db.QueryContext(ctx, `SELECT name FROM orders WHERE shop = ?` + more)\n"},
		{"another query with a value, on the same line", "\tdb.Exec(`DELETE FROM orders WHERE a = `+name); return db.QueryContext(ctx, `SELECT name FROM orders WHERE shop = ?` + more)\n"},
		{"by a method, in a variable", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\tr, err := s.Query(q, name)\n\tlog.Print(err)\n\treturn db.QueryContext(ctx, r+` LIMIT 1`)\n"},
		{"and declared so", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\tvar r, err = s.Query(q, name)\n\tlog.Print(err)\n\treturn db.QueryContext(ctx, r)\n"},
		{"and in brackets", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\tr, err := (s.Query(q, name))\n\tlog.Print(err)\n\treturn db.QueryContext(ctx, r)\n"},
		{"by a method, and added to at once", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, s.Query(q).Where(name))\n"},
		{"and by a function around it", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, add(s.Query(q), name))\n"},
		{"and then kept", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\tr := s.Query(q).Where(name)\n\treturn db.QueryContext(ctx, r)\n"},
		{"run by a function of its own", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\trun(ctx, q, name)\n\treturn nil, nil\n"},
		{"what a function like a log gives back", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, trace(q, name))\n"},
		{"under a second name beside it", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\tr := q\n\tr += name\n\tdb.Exec(q)\n\treturn db.QueryContext(ctx, r)\n"},
	} {
		if len(ScanFile("shop/page.go", lexctx.LangGo, goPage(c.body))) == 0 {
			t.Errorf("%s: not reported", c.name)
		}
	}
	for _, c := range []struct{ name, body string }{
		{"compared and logged", "\tq := `SELECT id FROM orders WHERE shop = ?` + more\n\tif q == \"\" {\n\t\treturn nil, nil\n\t}\n\tlog.Printf(q)\n\treturn db.QueryContext(ctx, q)\n"},
		{"with another part added", "\tvar q string\n\tq = `SELECT id FROM orders WHERE shop = ?` + more\n\tq += \" LIMIT 1\"\n\treturn db.QueryContext(ctx, q)\n"},
		{"and one at the call", "\tvar q = `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.QueryContext(ctx, (q + \" LIMIT 1\"))\n"},
		{"prepared", "\tq := `SELECT id FROM orders WHERE shop = ?` + more\n\treturn db.PrepareContext(ctx, q)\n"},
	} {
		if len(ScanFile("shop/page.go", lexctx.LangGo, goPage(c.body))) > 0 {
			t.Errorf("%s: reported", c.name)
		}
	}
	raw := strings.Replace(string(goPage("\treturn db.QueryContext(ctx, `SELECT id FROM orders WHERE shop = ?`+more+fmt.Sprintf(`%s`, `a`))\n")), `import "fmt"`, "import `fmt`", 1)
	if len(ScanFile("shop/page.go", lexctx.LangGo, []byte(raw))) > 0 {
		t.Error("fmt imported as `fmt`: reported")
	}
	for _, imported := range []string{`fmt "shop.example/text"`, `"shop.example/fmt"`, `"shop.example/go-fmt"`} {
		src := strings.Replace(string(goPage("\treturn db.QueryContext(ctx, `SELECT id FROM orders WHERE shop = ?`+more+fmt.Sprintf(`%s`, `a`))\n")), `import "fmt"`, "import "+imported, 1)
		if len(ScanFile("shop/page.go", lexctx.LangGo, []byte(src))) == 0 {
			t.Errorf("by the package %s: not reported", imported)
		}
	}
	// A variable of the package may be set by any function that is called.
	src := append([]byte("package shop\n\nimport \"fmt\"\n\nvar q string\n\nfunc add(name string) { q += name }\n"), goPage("\tif on {\n\t\tq := \"\"\n\t\tlog.Print(q)\n\t}\n\tq = `SELECT id FROM orders WHERE shop = ?` + more\n\tadd(name)\n\treturn db.QueryContext(ctx, q)\n")[len("package shop\n\nimport \"fmt\"\n"):]...)
	if len(ScanFile("shop/page.go", lexctx.LangGo, src)) == 0 {
		t.Error("a query in a variable of the package is not reported")
	}
}

func TestGoFixedQueriesTime(t *testing.T) {
	const q = "\tq := `SELECT id FROM orders WHERE shop = ?` + more\n"
	for name, body := range map[string]func(n int) string{
		"run often": func(n int) string { return q + strings.Repeat("\tdb.Exec(q)\n", n) },
		"added to":  func(n int) string { return q + strings.Repeat("\tq += more\n", n) + "\tdb.Exec(q)\n" },
		"one text": func(n int) string {
			return "\tdb.Exec(`SELECT id FROM orders WHERE a = 1`" + strings.Repeat(" + more", n) + ")\n"
		},
		"many in one": func(n int) string {
			var set, all strings.Builder
			for i := range n {
				fmt.Fprintf(&set, "\tq%d := `SELECT id FROM orders WHERE shop = ?` + more\n", i)
				fmt.Fprintf(&all, ", q%d", i)
			}
			return set.String() + "\tdb.Exec(fmt.Sprintf(`" + strings.Repeat("%s", 2*n) + "`" + strings.Repeat(", more", n) + all.String() + "))\n"
		},
		"many texts": func(n int) string {
			return strings.Repeat("\tdb.Exec(`SELECT id FROM orders WHERE a = 1` + more)\n", n)
		},
	} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 400, func(n int) func() {
				src := goPage(body(n))
				return func() { ScanFile("shop/page.go", lexctx.LangGo, src) }
			})
		})
	}
}

// What a query gives back is a text if the method only makes one, so its place decides.
func TestWhereTheResultGoesInGo(t *testing.T) {
	for want, places := range map[bool][][2]string{true: {
		{"a field", "\tx.q = s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(x.q + name)\n"},
		{"a field that is added to", "\tx.q = s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tx.q += name\n\tdb.Exec(x.q)\n"},
		{"an entry", "\tx := T{q: s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)}\n"},
		{"an element", "\tnames[0] = s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n"},
		{"a list", "\tx := []string{s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)}\n"},
		{"added to a variable", "\tq := \"\"\n\tq += s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(q)\n"},
		{"added to a variable that no query gets", "\tq := \"\"\n\tq += s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n"},
		{"an argument of another call", "\tkeep(s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name))\n"},
		{"a call on it", "\ts.Query(`SELECT id FROM orders WHERE shop = ?`+more, name).Run()\n"},
		{"a field of it", "\tx := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name).Text\n"},
		{"a channel", "\tc <- s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n"},
		{"the value of a function without a name", "\trun(func() string {\n\t\treturn s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\t})\n"},
		{"its address", "\tx := &T{s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)}\n"},
		{"where a pointer shows", "\t*x = s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n"},
		{"a type of it", "\tx := T(s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name))\n"},
		{"a loop over it", "\tfor x := range s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name) {\n\t\trun(x)\n\t}\n"},
		{"what a switch asks", "\tswitch x := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name); x {\n\t}\n\tswitch s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name) {\n\t}\n"},
		{"added at once", "\tx := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name) + name\n"},
		{"one of two values, and the query gets it", "\tx, q := 1, s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(q)\n"},
		{"go", "\tgo run(s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name))\n"},
	}, false: {
		{"nothing", "\ts.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n"},
		{"return", "\treturn s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n"},
		{"a variable", "\tx := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n"},
		{"one that is there", "\tx = s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n"},
		{"two variables", "\tx, err := (s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name))\n"},
		{"declared", "\tvar x, err = s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n"},
		{"nothing, by name", "\t_ = s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n"},
		{"compared", "\tif s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name) == nil {\n\t\treturn\n\t}\n"},
		{"in an if", "\tif _, err := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name); err != nil {\n\t\treturn\n\t}\n"},
		{"not", "\tif !s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name) {\n\t\treturn\n\t}\n"},
		{"tested", "\tif s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name) {\n\t\treturn\n\t}\n"},
		{"a loop while it is so", "\tfor s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name) {\n\t}\n"},
		{"defer", "\tdefer s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n"},
		{"one of two values, and the query gets the other", "\tq, x := ``, s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(q)\n"},
		{"return after a function without a name", "\trun(func() {})\n\treturn s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n"},
	}} {
		for _, p := range places {
			if got := len(ScanFile("shop/page.go", lexctx.LangGo, goPage(p[1]))) > 0; got != want {
				t.Errorf("the result goes to: %s: reported %v, want %v", p[0], got, want)
			}
		}
	}
}

// What a query gave back may be a text, so its variable may stand nowhere in what a query gets,
// however deep. By another name it is not followed: that is a limit, and the last ones show it.
func TestAResultInAVariableInGo(t *testing.T) {
	for want, places := range map[bool][][2]string{true: {
		{"in a call", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(strings.TrimSpace(r))\n"},
		{"in a call on it", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(r.Text())\n"},
		{"in a call of a call, with text", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(`x` + a(b(c(r))))\n"},
		{"in a list", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(join([]string{r}))\n"},
		{"in an entry", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(T{q: r})\n"},
		{"as a part of it", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(r[1:])\n"},
		{"its address", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(*&r)\n"},
		{"in a function without a name", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(func() string {\n\t\tx := r\n\t\treturn x\n\t}())\n"},
		{"before it is set, in a loop", "\tvar r string\n\tfor {\n\t\tdb.Exec(a(r))\n\t\tr = s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\t}\n"},
		{"as a bound value", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(`SELECT 1`, a(r))\n"},
		{"the second of two", "\t_, r := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tdb.Exec(a(r))\n"},
		{"added to first", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tr += name\n\tdb.Exec(a(r))\n"},
		{"in a function that reads it", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\trun(func() { db.Exec(a(r)) })\n"},
	}, false: {
		{"a second variable", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tt := a(r)\n\tdb.Exec(t)\n"},
		{"a field", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tx.q = r\n\tdb.Exec(x.q)\n"},
		{"a list", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tl := []string{r}\n\tdb.Exec(l[0])\n"},
		{"a loop over it", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tfor _, t := range r {\n\t\tdb.Exec(t)\n\t}\n"},
		{"a function that reads it", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tg := func() string { return r }\n\tdb.Exec(g())\n"},
		{"a function that gets it", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\trun(r)\n"},
		{"a method of it", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tr.Run()\n"},
		{"another field of the same name", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\trun(r)\n\tdb.Exec(x.r)\n"},
		{"a query on it", "\tr := s.Query(`SELECT id FROM orders WHERE shop = ?`+more, name)\n\tr.Exec(name)\n"},
	}} {
		for _, p := range places {
			if got := len(ScanFile("shop/page.go", lexctx.LangGo, goPage(p[1]))) > 0; got != want {
				t.Errorf("%s: reported %v, want %v", p[0], got, want)
			}
		}
	}
}
