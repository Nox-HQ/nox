package sqltext

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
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
		src := "package shop\n\nfunc page(ctx context.Context, db *sql.DB, shop string, " + params + ") (*sql.Rows, error) {\n" + c.body + "}\n"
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
