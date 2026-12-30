package sqltext

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// A part of a query that only ever is text from the code is no value (#1559). One that can be
// anything else, by whatever way, has to be reported.
func TestFixedPartsInGo(t *testing.T) {
	const run = "\treturn db.QueryContext(ctx, `SELECT id FROM orders WHERE shop = ?`+more+` ORDER BY id`, shop)\n"
	for _, c := range []struct {
		name, body string
		reported   bool
	}{
		{"set in an if", "\tmore := \"\"\n\tif on {\n\t\tmore = ` AND id < 9`\n\t}\n" + run, false},
		{"declared", "\tvar more string\n\tif on {\n\t\tmore = ` AND id < 9`\n\t} else {\n\t\tmore = ` AND id > 9`\n\t}\n" + run, false},
		{"declared with its text", "\tvar more = ` AND id < 9`\n" + run, false},
		{"added to", "\tmore := \"\"\n\tif on {\n\t\tmore += ` AND id < 9`\n\t}\n" + run, false},
		{"put before", "\tmore := \"\"\n\tif on {\n\t\tmore = ` AND id < 9` + more\n\t}\n" + run, false},
		{"in a switch", "\tmore := \"\"\n\tswitch shop {\n\tcase \"a\":\n\t\tmore = ` AND id < 9`\n\tdefault:\n\t\tmore = (` AND id` + ` > 9`)\n\t}\n" + run, false},
		{"two at once", "\tmore, last := \"\", \"\"\n\tif on {\n\t\tmore, last = ` AND id < 9`, name\n\t}\n\t_ = last\n" + run, false},
		{"compared", "\tmore := \"\"\n\tif on {\n\t\tmore = ` AND id < 9`\n\t}\n\tif more == \"\" {\n\t\tlog(more)\n\t}\n" + run, false},
		{"in Sprintf", "\tmore := \"\"\n\tif on {\n\t\tmore = ` AND id < 9`\n\t}\n\treturn db.QueryContext(ctx, fmt.Sprintf(`SELECT id FROM orders WHERE shop = ?%s`, more), shop)\n", false},

		{"beside a value", "\tmore := \"\"\n\treturn db.QueryContext(ctx, `SELECT id FROM orders WHERE shop = ?`+more+` AND a = '`+name+`'`, shop)\n", true},
		{"a value in one branch", "\tmore := \"\"\n\tif on {\n\t\tmore = name\n\t}\n" + run, true},
		{"a value added", "\tmore := \"\"\n\tif on {\n\t\tmore += ` AND a = ` + name\n\t}\n" + run, true},
		{"a value put in", "\tmore := \"\"\n\tif on {\n\t\tmore = fmt.Sprintf(` AND a = '%s'`, name)\n\t}\n" + run, true},
		{"another variable", "\tmore, last := \"\", name\n\tif on {\n\t\tmore = last\n\t}\n" + run, true},
		{"its address given", "\tmore := \"\"\n\tfmt.Sscan(name, &more)\n" + run, true},
		{"by a pointer", "\tmore := \"\"\n\tp := &(more)\n\t*p = name\n" + run, true},
		{"in a function within", "\tmore := \"\"\n\tset := func() { more = name }\n\tset()\n" + run, true},
		{"a parameter within", "\tmore := \"\"\n\t_ = more\n\tf := func(more string) (*sql.Rows, error) {\n\t" + run + "\t}\n\treturn f(name)\n", true},
		{"in a loop", "\tmore := \"\"\n\tfor _, n := range names {\n\t\tmore = n\n\t}\n" + run, true},
		{"by a loop", "\tmore := \"\"\n\tfor _, more = range names {\n\t}\n" + run, true},
		{"by a loop of its own", "\tmore := \"\"\n\t_ = more\n\tfor _, more := range names {\n\t" + run + "\t}\n\treturn nil, nil\n", true},
		{"one of two results", "\tmore := \"\"\n\tmore, err := two(name)\n\tif err != nil {\n\t\tmore = \"\"\n\t}\n" + run, true},
		{"after the query, in a loop", "\tmore := \"\"\n\tfor {\n\t\tdb.QueryContext(ctx, `SELECT id FROM orders WHERE shop = ?`+more, shop)\n\t\tmore = name\n\t}\n", true},
		{"another one within", "\tmore := \"\"\n\t_ = more\n\t{\n\t\tmore := name\n\t" + run + "\t}\n", true},
		{"one from a channel", "\tmore := \"\"\n\tselect {\n\tcase more = <-ch:\n\tdefault:\n\t}\n" + run, true},
		{"of a type of its own", "\tvar more clause\n\tmore.set(name)\n" + run, true},
		{"of a type that prints itself", "\tvar more clause\n\treturn db.QueryContext(ctx, fmt.Sprintf(`SELECT id FROM orders WHERE shop = ?%s`, more), shop)\n", true},
		{"declared as the second result", "\tvar err, more = two(name)\n\tlog(err)\n" + run, true},
		{"by the key of a loop", "\tmore := \"\"\n\tfor more = range set {\n\t}\n" + run, true},
		{"declared without a text", "\tvar more = name\n" + run, true},
		{"a parameter", "\tif more == \"\" {\n\t\tmore = ` AND id < 9`\n\t}\n" + run, true},
		{"not declared there", "\tif on {\n\t\tmore = ` AND id < 9`\n\t}\n" + run, true},
		{"no variable of the function", run, true},
		{"of the package, from another file, beside one of a block", "\tif on {\n\t\tmore := \"\"\n\t\t_ = more\n\t}\n" + run, true},
		{"before one of the function is declared", "\trows, err := db.QueryContext(ctx, `SELECT id FROM orders WHERE shop = ?`+more, shop)\n\tmore := \"\"\n\t_ = more\n\treturn rows, err\n", true},
		{"made from one of the package", "\tmore := more + ` `\n" + run, true},
		{"declared from one of the package", "\tvar more = more + ` `\n" + run, true},
		{"of a string type of its own", "\ttype string clause\n\tvar more string\n\treturn db.QueryContext(ctx, fmt.Sprintf(`SELECT id FROM orders WHERE shop = ?%s`, more), shop)\n", true},
		{"an element of one", "\tall := \"\"\n\t_ = all\n\treturn db.QueryContext(ctx, `SELECT id FROM orders WHERE shop = ?`+all.more, shop)\n", true},
	} {
		params := "on bool, name string, names []string, set map[string]bool, ch chan string"
		if c.name == "a parameter" {
			params += ", more string"
		}
		src := "package shop\n\nimport \"fmt\"\n\nfunc page(ctx context.Context, db *sql.DB, shop string, " + params + ") (*sql.Rows, error) {\n" + c.body + "}\n"
		if got := len(ScanFile("shop/page.go", lexctx.LangGo, []byte(src))) > 0; got != c.reported {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.reported)
		}
	}
	// A variable of the package may be set anywhere.
	src := "package shop\n\nvar more = \"\"\n\nfunc page(ctx context.Context, db *sql.DB, shop string) (*sql.Rows, error) {\n\tmore = ` AND id < 9`\n" + run + "}\n"
	if len(ScanFile("shop/page.go", lexctx.LangGo, []byte(src))) == 0 {
		t.Error("a variable of the package is not reported")
	}
	src = "package shop\n\nvar more string\n\nfunc page(ctx context.Context, db *sql.DB, shop string) (*sql.Rows, error) {\n\tif shop == \"\" {\n\t\tmore := \"\"\n\t\t_ = more\n\t}\n" + run + "}\n"
	if len(ScanFile("shop/page.go", lexctx.LangGo, []byte(src))) == 0 {
		t.Error("a variable of the package beside one of the function is not reported")
	}
}

// The same in Python, with columns that are picked from a list in the code (#1563).
func TestFixedPartsInPython(t *testing.T) {
	const run = "    return conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live} GROUP BY shop\")\n"
	const cols = "    return conn.execute(f\"SELECT {live} FROM orders WHERE id = ?\", (name,))\n"
	for _, c := range []struct {
		name, body string
		reported   bool
	}{
		{"one of two", "    live = 'AND b IS NULL' if on else ''\n" + run, false},
		{"in several lines", "    live = \"AND b IS NULL\" if on else \"\"\n    return conn.execute(\n        \"SELECT shop FROM orders \"\n        f\"WHERE a != 'void' {live} GROUP BY shop\")\n", false},
		{"set in an if", "    live = ''\n    if on:\n        live = 'AND b IS NULL'\n" + run, false},
		{"added to", "    live = ''\n    if on:\n        live += ' AND b' ' IS NULL'\n        live = live + ' AND c = 1'\n" + run, false},
		{"tested and handed on", "    live = ('AND b IS NULL')\n    if live and not live == 'a':\n        log(live, more=live)\n" + run, false},
		{"joined with +", "    live = 'AND b IS NULL' if on else ''\n    return conn.execute(\"SELECT id FROM orders WHERE a = 1 \" + live + \" GROUP BY shop\")\n", false},
		{"with a remark", "    live = 'AND b IS NULL' if on else ''  # live\n" + run, false},
		{"columns of a list", "    live = ', '.join(c for c in ['id', 'shop'] if c in names)\n" + cols, false},
		{"and in brackets", "    live = ', '.join([c for c in ('id', 'shop')])\n" + cols, false},
		{"a list that is joined", "    live = ', '.join(['id', 'shop'])\n" + cols, false},
		{"from another variable", "    first = 'id' if on else 'shop'\n    live = first + ', note'\n" + cols, false},

		{"a value on one side", "    live = name if on else ''\n" + run, true},
		{"and on the other", "    live = '' if on else name\n" + run, true},
		{"a value in the text", "    live = f'AND b = {name}' if on else ''\n" + run, true},
		{"a value put in", "    live = 'AND b = %s' % name\n" + run, true},
		{"a value by format", "    live = 'AND b = {}'.format(name)\n" + run, true},
		{"a value added later", "    live = 'AND b IS NULL' if on else ''\n    live += name\n" + run, true},
		{"beside a value", "    live = 'AND b IS NULL' if on else ''\n    return conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live} AND c = '{name}'\")\n", true},
		{"beside a value behind it", "    live = 'AND b IS NULL' if on else ''\n    return conn.execute(\"SELECT id FROM orders WHERE a = 1 \" + live + name)\n", true},
		{"beside a value by format", "    live = 'AND b IS NULL' if on else ''\n    return conn.execute(\"SELECT id FROM orders WHERE a = 1 {} {}\".format(live, name))\n", true},
		{"beside a value by %", "    live = 'AND b IS NULL' if on else ''\n    return conn.execute(\"SELECT id FROM orders WHERE a = 1 %s %s\" % (live, name))\n", true},
		{"beside a width", "    live = 'AND b IS NULL' if on else ''\n    return conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live:{name}}\")\n", true},
		{"by a loop", "    live = ''\n    for live in names:\n        pass\n" + run, true},
		{"by a loop in brackets", "    live = ''\n    for (live) in names:\n        pass\n" + run, true},
		{"by a list", "    live = ''\n    [run(f\"SELECT id FROM orders WHERE a = 1 {live}\") for live in names]\n" + run, true},
		{"by :=", "    live = ''\n    if (live := name):\n        pass\n" + run, true},
		{"in brackets", "    live = ''\n    (live) = name\n" + run, true},
		{"one of two values", "    live = ''\n    live, b = name, 1\n" + run, true},
		{"the rest of them", "    live = ''\n    a, *live = names\n" + run, true},
		{"two at once", "    live = ''\n    b = live = name\n" + run, true},
		{"by with", "    live = ''\n    with name as live:\n        pass\n" + run, true},
		{"by except", "    live = ''\n    try:\n        pass\n    except OSError as live:\n        pass\n" + run, true},
		{"by an import", "    live = ''\n    from settings import live\n" + run, true},
		{"by an import with as", "    live = ''\n    import settings as live\n" + run, true},
		{"by match", "    live = ''\n    match name:\n        case live:\n            pass\n" + run, true},
		{"in a function within", "    live = ''\n    def g():\n        nonlocal live\n        live = name\n    g()\n" + run, true},
		{"a parameter within", "    live = ''\n    def g(live):\n    " + run + "    return g(name)\n", true},
		{"a parameter of a lambda", "    live = ''\n    g = lambda live: conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live}\")\n    return g(name)\n", true},
		{"set in a class within", "    class A:\n        live = ''\n" + run, true},
		{"set in a function within", "    def g():\n        live = ''\n        return live\n    g()\n" + run, true},
		{"used in a class within", "    live = ''\n    class A:\n        if on:\n            live = 'a'\n        rows = conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live}\")\n    return A\n", true},
		{"set around the function", "    live = ''\n    def g():\n    " + run + "    return g()\n", true},
		{"all in a function within", "    def g():\n        live = 'AND b IS NULL' if on else ''\n    " + run + "    return g()\n", false},
		{"in letters that are the same to Python", "    live = ''\n    ｌive = name\n" + run, true},
		{"used in a default, which is worked out outside", "    def g(rows=conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live}\")):\n        live = ''\n        return live or rows\n    return g()\n", true},
		{"columns by way of an attribute", "    live = ', '.join(on.c for on.c in ['id', 'shop'])\n" + cols, true},
		{"a global one", "    global live\n    live = ''\n" + run, true},
		{"no variable of the function", run, true},
		{"only declared", "    live: str\n" + run, true},
		{"in a circle", "    live = other\n    other = live\n" + run, true},
		{"an attribute", "    live = ''\n    return conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live.b}\")\n", true},
		{"columns of a parameter", "    live = ', '.join(c for c in names if c in ['id'] or on)\n" + cols, true},
		{"a value in the list", "    live = ', '.join(c for c in ['id', name] if c)\n" + cols, true},
		{"columns that are changed", "    live = ', '.join(c + name for c in ['id', 'shop'])\n" + cols, true},
		{"another name", "    live = ', '.join(name for c in ['id', 'shop'])\n" + cols, true},
		{"a value in a list that is joined", "    live = ', '.join(['id', name])\n" + cols, true},
		{"what a function gives, joined", "    live = ', '.join(c(c, ['id']))\n" + cols, true},
		{"nothing joined", "    live = ', '.join()\n" + cols, true},
		{"two loops", "    live = ', '.join(c for c in ['id', 'shop'] for c in names)\n" + cols, true},
		{"joined by a value", "    live = name.join(c for c in ['id', 'shop'])\n" + cols, true},
		{"by another method", "    live = ', '.format(c for c in ['id', 'shop'])\n" + cols, true},
		{"a list in a variable", "    all = ['id']\n    all.append(name)\n    live = ', '.join(c for c in all)\n" + cols, true},
	} {
		src := "import sqlite3\n\n\ndef page(conn, on, name, names):\n" + c.body
		if got := len(ScanFile("shop/page.py", lexctx.LangPython, []byte(src))) > 0; got != c.reported {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.reported)
		}
	}
	// A variable of the file may be set anywhere, and a parameter is what a caller gives.
	for _, head := range []string{"live = ''\nif conn:\n", "live = ''\n\ndef page(conn):\n", "def page(conn, live=''):\n", "def page(conn, *live):\n", "def page(conn, live: str = ''):\n    live = 'a' if live else ''\n"} {
		if len(ScanFile("shop/page.py", lexctx.LangPython, []byte(head+run))) == 0 {
			t.Errorf("not reported: %s", head)
		}
	}
}

// Many queries, names that lean on each other, and one long text.
func TestFixedPartsTime(t *testing.T) {
	for name, src := range map[string]func(n int) string{
		"queries": func(n int) string {
			return strings.Repeat("    conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live}\")\n", n)
		},
		"one text": func(n int) string {
			return "    conn.execute(f\"SELECT id FROM orders WHERE a = 1 " + strings.Repeat("{live}", n) + "\")\n"
		},
		"long sum": func(n int) string {
			return "    b = live" + strings.Repeat(" + live", 30*n) + "\n    conn.execute(f\"SELECT id FROM orders WHERE a = 1 {b}\")\n"
		},
		"one query, run often": func(n int) string {
			return "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n" + strings.Repeat("    conn.execute(q)\n", n)
		},
		"one query, often in a text": func(n int) string {
			return "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    conn.execute(f\"" + strings.Repeat("{q}", 4*n) + "\")\n"
		},
		"many queries in one text": func(n int) string {
			var set, all strings.Builder
			for i := range n {
				fmt.Fprintf(&set, "    q%d = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n", i)
				fmt.Fprintf(&all, "{q%d}", i)
			}
			return set.String() + "    conn.execute(f\"" + all.String() + "\")\n"
		},
		"one chain": func(n int) string {
			return "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    conn" + strings.Repeat(".execute(q)", n) + "\n"
		},
		"names": func(n int) string {
			return strings.Repeat("    live = live + 'a'\n    b = live\n", n) + "    conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live} {b}\")\n"
		},
	} {
		want := 0
		if name == "one chain" {
			want = 1 // what the first gives back is not known to be harmless
		}
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 400, func(n int) func() {
				text := []byte("def page(conn, on):\n    live = 'a' if on else ''\n" + src(n))
				return func() {
					if got := ScanFile("shop/page.py", lexctx.LangPython, text); len(got) != want {
						t.Fatalf("%d findings, want %d", len(got), want)
					}
				}
			})
		})
	}
}
