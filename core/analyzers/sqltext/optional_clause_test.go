package sqltext

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// A Go variable that only ever gets fixed text is fixed text (#1559).
func TestGoVariableOfFixedText(t *testing.T) {
	const query = "\tdb.Query(`SELECT id FROM orders WHERE shop = ?`+more+` ORDER BY id`, shop)\n"
	for name, tc := range map[string]struct {
		pkg, body string
		want      bool
	}{
		"empty or one clause": {"", "more := ``\nif ok {\nmore = ` AND id < ?`\n}\n" + query, false},
		"declared empty":      {"", "var more string\nif ok {\nmore += ` AND id < ?`\n}\n" + query, false},
		"declared with text":  {"", "var more, dir = ` AND a = 1`, ` DESC`\nmore = more + dir\n" + query, false},
		"by way of another":   {"const c = ` AND a = 1`", "a := c\nmore := a\n" + query, false},
		"formatted":           {"", "more := fmt.Sprintf(` AND %s = ?`, `a`)\n" + query, false},
		"in Sprintf":          {"", "more := `a`\ndb.Query(fmt.Sprintf(\"SELECT id FROM orders WHERE %s = ?\", more), shop)\n", false},
		"in a function value": {"", "more := ``\nf := func() {\nmore = ` AND a = 1`\n}\nf()\n" + query, false},

		"from outside":             {"", "more := ``\nif ok {\nmore = shop\n}\n" + query, true},
		"from outside, added":      {"", "more := ``\nmore += shop\n" + query, true},
		"from outside, joined":     {"", "more := ` AND a = ` + shop\n" + query, true},
		"from outside, by way":     {"", "a := shop\nmore := a\n" + query, true},
		"from outside, in a ring":  {"", "a, more := ``, ``\nfor ok {\nmore = a\na = more\na = shop\n}\n" + query, true},
		"from outside, inside":     {"", "more := ``\nfunc() {\nmore = shop\n}()\n" + query, true},
		"from a call":              {"", "more := ``\nmore, _ = load()\n" + query, true},
		"by its address":           {"", "more := ``\nread(&more)\n" + query, true},
		"a parameter's name":       {"", "func(more string) {\n" + query + "}(shop)\n{\nmore := ``\n_ = more\n}\n", true},
		"set in an inner block":    {"", "more := shop\nfunc() {\nif ok {\nmore := ``\n_ = more\n}\n" + query + "}()\n", true},
		"an outer one of the name": {"var more = os.Args[1]", "if ok {\nmore := ``\n_ = more\n}\n" + query, true},
		"the key of a range":       {"", "more := ``\nfor more = range m {\n}\n" + query, true},
		"the package's, by way":    {"var all = os.Args[1]", "more := all\n" + query, true},
		"behind the if":            {"var more = os.Args[1]", "if more := ``; ok {\n_ = more\n}\n" + query, true},
		"a parameter over it":      {"", "more := ``\nfunc(more string) {\n" + query + "}(shop)\n", true},
		"behind a type switch":     {"var more = os.Args[1]", "switch more := ``; any(shop).(type) {\ndefault:\n_ = more\n}\n" + query, true},
		"a constant of one that prints itself": {"type label string\nconst base label = `a`\nconst c = base + `b`",
			"more := c\ndb.Query(fmt.Sprintf(\"SELECT id FROM orders WHERE %s = ?\", more), shop)\n", true},
		"beside another Sprintf": {"", "more := ``\ndb.Query(`SELECT id FROM orders `+more+p.Sprintf(`x`), shop)\n", true},
		"beside one that prints itself": {"type label string\nfunc (l label) String() string { return os.Args[1] }\nconst c label = `a`",
			"more := `id`\ndb.Query(fmt.Sprintf(\"SELECT %s FROM orders WHERE %s = ?\", more, c), shop)\n", true},
		"behind a switch":        {"var more = os.Args[1]", "switch more := ``; ok {\ndefault:\n_ = more\n}\n" + query, true},
		"behind a for":           {"var more = os.Args[1]", "for more := ``; ok; {\n_ = more\n}\n" + query, true},
		"behind a case":          {"var more = os.Args[1]", "switch {\ncase ok:\nmore := ``\n_ = more\ndefault:\ndb.Query(`SELECT id FROM t `+more, shop)\n}\n", true},
		"behind a select's case": {"var more = os.Args[1]", "select {\ncase <-ch:\nmore := ``\n_ = more\ndefault:\ndb.Query(`SELECT id FROM t `+more, shop)\n}\n", true},
		"a typed constant here": {"type label string\nfunc (l label) String() string { return os.Args[1] }",
			"const c label = `a`\nmore := c\ndb.Query(fmt.Sprintf(\"SELECT id FROM orders WHERE %s = ?\", more), shop)\n", true},
		"a constant of a later one": {"type label string\nconst c = base\nconst base label = `a`",
			"more := c\ndb.Query(fmt.Sprintf(\"SELECT id FROM orders WHERE %s = ?\", more), shop)\n", true},
		"a constant of one of two": {"type label string\nfunc (l label) String() string { return os.Args[1] }\nconst base label = `a`",
			"{\nconst base = `b`\n_ = base\n}\nconst c = base\nmore := c\ndb.Query(fmt.Sprintf(\"SELECT id FROM orders WHERE %s = ?\", more), shop)\n", true},
		"between two blocks":         {"var more = os.Args[1]", "{\nmore := ``\n_ = more\n}\n" + query + "{\nmore := ``\n_ = more\n}\n", true},
		"in a block of a block":      {"", "more := ``\n{\nmore := ``\n_ = more\n}\n" + query, false},
		"a name of a dot import":     {"", "{\nconst UserInput = `a`\n_ = UserInput\n}\nmore := UserInput\n" + query, true},
		"a constant here":            {"", "const c = ` AND a = 1`\nmore := c\n" + query, false},
		"more in another call":       {"", "more := ``\ndb.Query(fmt.Sprint(`SELECT id FROM orders WHERE shop = `+more, shop))\n", true},
		"in a function's query":      {"", "more := ``\nrun(func() {\n" + query + "})\n", false},
		"a query of its own":         {"", "more := ``\nquery(`SELECT id FROM orders `+more, shop)\n", true},
		"a package's query":          {"", "more := ``\nfmt.Query(`SELECT id FROM orders `+more, shop)\n", true},
		"more around its result":     {"", "more := ``\nq := db.Query(`SELECT id FROM orders WHERE shop = `+more) + shop\ndb.Query(q)\n", true},
		"letter by letter":           {"", "more := ``\nfor _, r := range shop {\nswitch r {\ncase 65:\nmore += `a`\ncase 66:\nmore += `b`\n}\n}\n" + query, true},
		"by way of one more":         {"", "more, b := ``, ``\nfor _, r := range shop {\nb = more + `a`\nmore = b\n}\n" + query, true},
		"in a function called again": {"", "more := ``\nadd := func() {\nmore += `a`\n}\nadd()\n" + query, true},
		"after a goto":               {"", "more := ``\nagain:\nmore += `a`\nif ok {\ngoto again\n}\n" + query, true},
		"in the head of a loop":      {"", "for more := ``; ok; more += `a` {\n" + query + "}\n", true},
		"beside one of the name":     {"", "more := ``\nfor _, r := range shop {\n{\nmore := ``\n_ = more\n}\nif r == 65 {\nmore += `a`\n}\n}\n" + query, true},
		"a method of the file":       {"func (w wrapper) Query(q, more string) { w.db.Exec(q + more) }", "more := ``\nw.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"a constant to be filled in": {"const slot = `%s`", "more := slot\ndb.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"another method of its name": {"func (s *Store) Query(q string) { s.db.Exec(q) }", "more := ``\n" + query, false},
		"a function in a field":      {"var w = struct{ Query func(q, value string) }{func(q, value string) { base.Exec(q + value) }}", "more := ``\nw.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"a transaction":              {"", "tx, err := db.Begin()\nmore := ``\ntx.Query(`SELECT id FROM orders `+more, shop)\n", false},
		"opened here":                {"", "conn, err := sql.Open(`x`, dsn)\nmore := ``\nconn.Query(`SELECT id FROM orders `+more, shop)\n", false},
		"a field":                    {"type s struct{ base *sql.DB }", "var x s\nmore := ``\nx.base.Query(`SELECT id FROM orders `+more, shop)\n", false},
		"a field taken over":         {"type store struct{ ext.Client }\n\ntype other struct{ DB *sql.DB }", "var s store\nmore := ``\ns.DB.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"a package of that name":     {"type other struct{ store *sql.DB }", "more := ``\nstore.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"a struct without a name":    {"var a struct{ store *sql.DB }", "more := ``\nstore.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"a variable of that name":    {"type other struct{ db string }", "more := ``\n" + query, false},
		"an embedded wrapper":        {"type store struct{ db }", "var s store\nmore := ``\ns.db.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"an embedded database":       {"type store struct{ *sql.DB }", "var s store\nmore := ``\ns.DB.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", false},
		"a wrapper in a struct":      {"type store struct{ base wrapper }", "var s store\nmore := ``\ns.base.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"another struct, renamed":    {"type store struct{ db *sql.DB }\n\ntype fake struct{ db wrapper }", "type store = fake\nvar s store\nmore := ``\ns.db.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"a type of a package":        {"type own struct{ DB *sql.DB }", "type client = ext.Client\nvar s client\nmore := ``\ns.DB.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"a field called sql":         {"type statement struct{ sql string }", "conn, _ := sql.Open(``, ``)\nmore := ``\nconn.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", false},
		"a field of another's":       {"type store struct{ db *sql.DB }\n\nfunc g(c store) {}", "c := client\nmore := ``\nc.db.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"a field of another type":    {"var DB *sql.DB", "more := ``\nclient.DB.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"the package's name taken":   {"", "sql := factory\nw, _ := sql.Open(``, ``)\nmore := ``\nw.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"another db in a loop":       {"", "more := ``\nfor _, db := range wrappers {\n" + query + "}\n", true},
		"around a call":              {"", "const cols = `id`\ndb.Query(strings.TrimSpace(`SELECT id FROM orders WHERE id = `+cols) + shop)\n", true},
		"another db, too":            {"func g(db wrapper) {}", "more := ``\n" + query, true},
		"another db in a function":   {"", "_ = func(db wrapper) {}\nmore := ``\n" + query, true},
		"what a call returns":        {"", "more := ``\nopen().Query(`SELECT id FROM orders `+more, shop)\n", true},
		"to be filled in by number":  {"", "more := ``\ndb.Query(`SELECT id FROM orders WHERE shop = %[1]s`+more, shop)\n", true},
		"to be filled in":            {"", "more := ``\ndb.Query(`SELECT id FROM orders WHERE shop = %s`+more, shop)\n", true},
		"places in a loop":           {"", "more := ``\nfor _, r := range shop {\nmore += `, ?`\n}\n" + query, false},
		"chosen in a loop":           {"", "more := ``\nfor _, r := range shop {\nmore = ` AND a = 1`\n}\n" + query, false},
		"new in each round":          {"", "for _, r := range shop {\nmore := ``\nif ok {\nmore += ` AND a = 1`\n}\n" + query + "}\n", false},
		"in another's query":         {"", "more := ``\ndb.Query(getQuery(`SELECT id FROM orders WHERE shop = `+more, shop))\n", true},
		"in a query's query":         {"", "more := ``\ndb.Query(query(`SELECT id FROM orders WHERE shop = `+more, shop))\n", true},
		"more around a part":         {"", "more := ``\ndb.Query((`SELECT id FROM orders WHERE shop = `+more)[:]+shop)\n", true},
		"read at once":               {"", "more := ``\ndb.QueryRow(`SELECT id FROM orders WHERE shop = ?`+more, shop).Scan(&ok)\n", false},
		"a query's part":             {"", "more := ``\ndb.Exec(``, execPart(`SELECT id FROM orders WHERE shop = `+more, shop))\n_, _ = db.Exec(``), execPart(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		"more around a call":         {"", "more := ``\ndb.Query(strings.TrimSpace(`SELECT id FROM orders WHERE shop = `+more) + shop)\n", true},
		"a character counted up":     {"", "more, n := ``, 0\nfor _, r := range shop {\nfor n = 0; n < int(r); n++ {\n}\nmore += fmt.Sprintf(`%c`, n)\n}\n" + query, true},
		"a number written out":       {"", "more := fmt.Sprintf(` AND a = %d`, 1)\n" + query, false},
		"only set here":              {"", "if ok {\nmore = ``\n}\n" + query, true},
		"declared further down":      {"", "{\n" + query + "}\nmore := ``\n_ = more\n", true},
		"declared beside it":         {"", "{\nmore := ``\n_ = more\n}\n" + query, true},
		"in the if itself":           {"", "if more := ` AND a = 1`; ok {\n" + query + "}\n", false},
		"another Sprintf's text":     {"", "more := p.Sprintf(`a`)\n" + query, true},
		"a constant that prints itself": {"type label string\nfunc (l label) String() string { return os.Args[1] }\nconst c label = `a`",
			"more := c\ndb.Query(fmt.Sprintf(\"SELECT id FROM orders WHERE %s = ?\", more), shop)\n", true},
		"a constant of such a list": {"type label string\nconst (\nb label = `a`\nc\n)",
			"more := c\ndb.Query(fmt.Sprintf(\"SELECT id FROM orders WHERE %s = ?\", more), shop)\n", true},
		"a type that prints itself": {"type label string\nfunc (l label) String() string { return os.Args[1] }",
			"var more label = `a`\ndb.Query(fmt.Sprintf(\"SELECT id FROM orders WHERE %s = ?\", more), shop)\n", true},
		"another string":      {"type string []byte", "var more string\ncopy(more, shop)\n" + query, true},
		"another Sprintf":     {"", "more := `a`\ndb.Query(p.Sprintf(\"SELECT id FROM orders WHERE %s = ?\", more), shop)\n", true},
		"fmt that is a value": {"", "fmt, more := p, `a`\ndb.Query(fmt.Sprintf(\"SELECT id FROM orders WHERE %s = ?\", more), shop)\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			src := "package shop\n\nimport (\n\t\"database/sql\"\n\t\"fmt\"\n)\n\n" + tc.pkg + "\n\nfunc run(db *sql.DB, ok bool, shop string, m map[string]string, p printer) {\n" + tc.body + "}\n"
			if got := len(ScanFile("a.go", lexctx.LangGo, []byte(src))) > 0; got != tc.want {
				t.Errorf("reported = %v, want %v\n%s", got, tc.want, src)
			}
		})
	}
	for _, c := range []struct {
		imports, body string
		want          bool
	}{
		// The name of a package is a variable in another function.
		{"\t\"example.org/store\"\n", "more := ``\nstore.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		{"\t\"example.org/go-store/v2\"\n", "more := ``\nstore.Query(`SELECT id FROM orders WHERE shop = `+more, shop)\n", true},
		{"", "more := ``\nstore := db\nstore.Query(`SELECT id FROM orders WHERE shop = ?`+more, shop)\n", true}, // not followed
		{"\t\"strings\"\n", "const cols = `id`\ndb.Query(strings.TrimSpace(`SELECT `+cols+` FROM orders`) + ` WHERE id = ?`, shop)\n", false},
		{"\t\"strings\"\n", "const cols = `id`\ndb.Query(strings.TrimSpace(p.Sprintf(\"SELECT %s FROM orders\", cols)) + ` WHERE id = ?`, shop)\n", true},
		{"\t\"fmt\"\n\t\"strings\"\n", "const cols = `id`\ndb.Query(strings.TrimSpace(fmt.Sprintf(\"SELECT %s FROM orders\", cols)) + ` WHERE id = ?`, shop)\n", false},
		{"\t\"os\"\n", "const cols = `id`\ndb.Query(os.Getenv(`SELECT `+cols+` FROM orders`) + ` WHERE id = ?`, shop)\n", true},
	} {
		src := "package shop\n\nimport (\n\t\"database/sql\"\n" + c.imports + ")\n\nfunc other(store *sql.DB) {}\n\nfunc run(db *sql.DB, shop string) {\n" + c.body + "}\n"
		if got := len(ScanFile("a.go", lexctx.LangGo, []byte(src))) > 0; got != c.want {
			t.Errorf("reported = %v, want %v\n%s", got, c.want, src)
		}
	}
	t.Run("a method of Box[string]", func(t *testing.T) {
		src := "package shop\n\nimport (\n\t\"database/sql\"\n\t\"fmt\"\n)\n\nfunc (b Box[string]) run(db *sql.DB, shop int) {\nvar more string\ndb.Query(fmt.Sprintf(\"SELECT id FROM orders WHERE %s = ?\", more), shop)\n}\n"
		if len(ScanFile("a.go", lexctx.LangGo, []byte(src))) == 0 {
			t.Error("not reported")
		}
	})
	t.Run("a line directive", func(t *testing.T) { // it moves the fixed one onto the query's line
		src := "package shop\n\nimport \"database/sql\"\n\nfunc other() {\nmore := ``\n//line a.go:12\n_ = `x` + more\n}\n\n\nfunc run(db *sql.DB, more string) {\n//line a.go:90\ndb.Query(`SELECT id FROM orders `+more, 1)\n}\n"
		if len(ScanFile("a.go", lexctx.LangGo, []byte(src))) == 0 {
			t.Error("not reported")
		}
	})
	t.Run("a deep value", func(t *testing.T) {
		testenv.Linear(t, 1000, func(n int) func() {
			src := "package shop\n\nimport \"database/sql\"\n\nfunc run(db *sql.DB, shop string) {\nmore := ``\nvar c0" + strings.Repeat(", c", n) + " = " + strings.Repeat("``, ", n) + strings.Repeat("- ", n) + "1\n" + query + "}\n"
			return func() { ScanFile("a.go", lexctx.LangGo, []byte(src)) }
		})
	})
	t.Run("another package named fmt", func(t *testing.T) {
		src := "package shop\n\nimport (\n\t\"database/sql\"\n\tfmt \"example.com/x\"\n)\n\nfunc run(db *sql.DB, shop string) {\nmore := `a`\ndb.Query(fmt.Sprintf(\"SELECT id FROM orders WHERE %s = ?\", more), shop)\n}\n"
		if len(ScanFile("a.go", lexctx.LangGo, []byte(src))) == 0 {
			t.Error("not reported")
		}
	})
	t.Run("many queries", func(t *testing.T) { // the variable is read once
		testenv.Linear(t, 1000, func(n int) func() {
			src := "package shop\n\nimport \"database/sql\"\n\nfunc run(db *sql.DB, shop string) {\nmore := ``\n" + strings.Repeat("more = ` AND a = 1`\n", n) + strings.Repeat(query, n) + "}\n"
			return func() {
				c := newGoConstants([]byte(src), func(string) goNames { return nil })
				for i := range n {
					if !c.only([]string{"more"}, 7+n+i, 7+n+i) {
						t.Fatalf("query %d is not fixed", i)
					}
				}
			}
		})
	})
	t.Run("many constants", func(t *testing.T) { // the list is read once
		testenv.Linear(t, 5000, func(n int) func() {
			src := "package shop\n\nconst c0" + strings.Repeat(", c", n) + " = ``" + strings.Repeat(", ``", n) + "\n"
			return func() { newGoConstants([]byte(src), func(string) goNames { return nil }) }
		})
	})
	t.Run("many blocks", func(t *testing.T) { // the place of a name is searched, not walked to
		testenv.Linear(t, 5000, func(n int) func() {
			src := "package shop\n\nimport \"database/sql\"\n\nfunc run(db *sql.DB, shop string) {\nmore := ``\n" + strings.Repeat("{\nx := ``\n_ = x\nmore = x\n}\n", n) + query + "}\n"
			return func() {
				if got := ScanFile("a.go", lexctx.LangGo, []byte(src)); len(got) != 0 {
					t.Errorf("%d findings, want none", len(got))
				}
			}
		})
	})
	t.Run("a long sum", func(t *testing.T) {
		testenv.Linear(t, 10000, func(n int) func() {
			src := "package shop\n\nimport \"database/sql\"\n\nfunc run(db *sql.DB, shop string) {\nmore := ``\nmore = more" + strings.Repeat(" + more", n) + "\n" + query + "}\n"
			return func() {
				if got := ScanFile("a.go", lexctx.LangGo, []byte(src)); len(got) != 0 {
					t.Errorf("%d findings, want none", len(got))
				}
			}
		})
	})
	t.Run("many variables", func(t *testing.T) { // each is read once
		src := "package shop\n\nimport \"database/sql\"\n\nfunc run(db *sql.DB, shop string) {\nmore := ``\n" + strings.Repeat("more = more + more + more\n", 20000) + query + "}\n"
		if got := ScanFile("a.go", lexctx.LangGo, []byte(src)); len(got) != 0 {
			t.Errorf("%d findings, want none", len(got))
		}
	})
}
