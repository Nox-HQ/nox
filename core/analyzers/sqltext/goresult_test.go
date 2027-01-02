package sqltext

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

const marksHead = "package shop\n\nimport (\n\t\"context\"\n\t\"database/sql\"\n\t\"strings\"\n)\n\n"

const marksOf = "func holders(ids []string, name string) (string, []any) {\n\tparts, args := make([]string, len(ids)), make([]any, len(ids))\n" +
	"\tfor i, id := range ids {\n\t\tparts[i], args[i] = \"?\", id\n\t}\n\treturn strings.Join(parts, \",\"), args\n}\n\n"

const marksPage = "func byIDs(ctx context.Context, db *sql.DB, ids []string, name string) (*sql.Rows, error) {\n\tin, args := holders(ids, name)\n" +
	"\treturn db.QueryContext(ctx, `SELECT id FROM orders WHERE id IN (`+in+`) ORDER BY id`, args...)\n}\n"

// A list that a function of the file joins from texts written out in it is the code's own text,
// whatever the function is given (#1559).
func TestListFromAFunction(t *testing.T) {
	one := func(body string) string {
		return marksHead + "func holders(ids []string, name string) string {\n" + body + "}\n\n"
	}
	onePage := strings.Replace(marksPage, "in, args := holders(ids, name)", "in := holders(ids, name)\n\targs := own(ids)", 1)
	swap := func(from, to string) string {
		whole := marksOf + marksPage
		if !strings.Contains(whole, from) {
			t.Fatalf("no %q", from)
		}
		return marksHead + strings.Replace(whole, from, to, 1)
	}
	for _, c := range []struct {
		name, src string
		reported  bool
	}{
		{"by index", marksHead + marksOf + marksPage, false},
		{"declared after it is used", marksHead + marksPage + "\n" + marksOf, false},
		{"nothing for no values", swap("\tparts, args", "\tif len(ids) == 0 {\n\t\treturn \"\", nil\n\t}\n\tparts, args"), false},
		{"a list of one's own", swap("\"?\", id", "\"(?, ?)\", id"), false},
		{"added to", one("\tvar parts []string\n\tfor range ids {\n\t\tparts = append(parts, \"?\")\n\t}\n\treturn strings.Join(parts, \", \")\n") + onePage, false},
		{"added to, made before", one("\tparts := make([]string, 0, len(ids))\n\tfor range ids {\n\t\tparts = append(parts, \"?\", \"?\")\n\t}\n\treturn strings.Join(parts, \", \")\n") + onePage, false},
		{"gone through by number", one("\tparts := make([]string, len(ids))\n\tfor i := range parts {\n\t\tparts[i] = \"?\"\n\t}\n\treturn strings.Join(parts, \", \")\n") + onePage, false},
		{"written out", one("\tparts := []string{\"?\", \"?\"}\n\treturn strings.Join(parts, \", \")\n") + onePage, false},

		{"an element is a value", swap("\"?\", id", "id, id"), true},
		{"an element holds a value", swap("\"?\", id", "\"?\" + id, id"), true},
		{"a value later", swap("\treturn strings", "\tparts[0] = name\n\treturn strings"), true},
		{"a value added to an element", swap("\treturn strings", "\tparts[0] += name\n\treturn strings"), true},
		{"a value added", one("\tvar parts []string\n\tparts = append(parts, name)\n\treturn strings.Join(parts, \", \")\n") + onePage, true},
		{"values added", one("\tvar parts []string\n\tparts = append(parts, ids...)\n\treturn strings.Join(parts, \", \")\n") + onePage, true},
		{"the values joined", swap("strings.Join(parts", "strings.Join(ids"), true},
		{"the separator is a value", swap("\",\"), args", "name), args"), true},
		{"a value behind the list", swap("\",\"), args", "\",\") + name, args"), true},
		{"a value in another return", swap("\tparts, args", "\tif len(ids) == 1 {\n\t\treturn name, nil\n\t}\n\tparts, args"), true},
		{"what another function gives", swap("\tparts, args", "\tif len(ids) == 1 {\n\t\treturn other(name)\n\t}\n\tparts, args"), true},
		{"the other result", swap("in, args :=", "args, in :="), true},
		{"the list handed on", swap("\treturn strings", "\tfill(parts, name)\n\treturn strings"), true},
		{"under a second name", swap("\treturn strings", "\tb := parts\n\tb[0] = name\n\treturn strings"), true},
		{"a part under a second name", swap("\treturn strings", "\tb := parts[:1]\n\tb[0] = name\n\treturn strings"), true},
		{"under a second name by append", swap("\treturn strings", "\tb := append(parts[:0], name)\n\t_ = b\n\treturn strings"), true},
		{"append kept elsewhere", swap("\treturn strings", "\tb := append(parts, \"?\")\n\tb[0] = name\n\treturn strings"), true},
		{"its address", swap("\treturn strings", "\tp := &parts\n\t(*p)[0] = name\n\treturn strings"), true},
		{"the address of an element", swap("\treturn strings", "\tp := &parts[0]\n\t*p = name\n\treturn strings"), true},
		{"filled by copy", swap("\treturn strings", "\tcopy(parts, ids)\n\treturn strings"), true},
		{"in a function within", swap("\treturn strings", "\tfunc() { parts[0] = name }()\n\treturn strings"), true},
		{"a list within another", swap("\treturn strings", "\tall := [][]string{parts}\n\tall[0][0] = name\n\treturn strings"), true},
		{"set to the values", swap("\treturn strings", "\tparts = ids\n\treturn strings"), true},
		{"set with another", swap("\treturn strings", "\tparts, args = two(name)\n\treturn strings"), true},
		{"set by a loop", swap("\treturn strings", "\tfor _, parts[0] = range ids {\n\t}\n\treturn strings"), true},
		{"a list that holds a value", one("\tparts := []string{\"?\", name}\n\treturn strings.Join(parts, \", \")\n") + onePage, true},
		{"a parameter", one("\treturn strings.Join(ids, \", \")\n") + onePage, true},
		{"a parameter that is set", one("\tids[0] = \"?\"\n\treturn strings.Join(ids, \", \")\n") + onePage, true},
		{"a list of the package", marksHead + "var parts []string\n\nfunc holders(ids []string, name string) string {\n\tparts[0] = \"?\"\n\treturn strings.Join(parts, \", \")\n}\n\n" + onePage, true},
		{"a list of the package that is added to", marksHead + "var parts []string\n\nfunc fill(name string) { parts = append(parts, name) }\n\nfunc holders(ids []string, name string) string {\n\tparts = append(parts, \"?\")\n\treturn strings.Join(parts, \", \")\n}\n\n" + onePage, true},
		{"a list of the package, beside one of the function", marksHead + "var parts []string\n\nfunc fill(name string) { parts = append(parts, name) }\n\nfunc holders(ids []string, name string) string {\n\tif len(ids) == 0 {\n\t\tparts := []string{\"?\"}\n\t\treturn strings.Join(parts, \", \")\n\t}\n\treturn strings.Join(parts, \", \")\n}\n\n" + onePage, true},
		{"a parameter that is added to", one("\tids = append(ids, \"?\")\n\treturn strings.Join(ids, \", \")\n") + onePage, true},
		{"a list of the package that is set", marksHead + "var parts = []string{\"?\"}\n\nfunc fill(name string) { parts[0] = name }\n\nfunc holders(ids []string, name string) string {\n\tif len(ids) == 1 {\n\t\tparts = []string{\"?\"}\n\t}\n\treturn strings.Join(parts, \", \")\n}\n\n" + onePage, true},
		{"a result with a name", marksHead + "func holders(ids []string, name string) (out string, args []any) {\n\tdefer func() { out = name }()\n\tparts := make([]string, len(ids))\n\treturn strings.Join(parts, \",\"), args\n}\n\n" + marksPage, true},
		{"a type that prints itself", marksHead + "type clause string\n\nfunc (clause) String() string { return own }\n\nfunc holders(ids []string, name string) clause {\n\treturn \"?\"\n}\n\n" + onePage, true},
		{"no return", marksHead + "func holders(ids []string, name string) (string, []any) {\n\tpanic(name)\n}\n\n" + marksPage, true},
		{"from another file", marksHead + marksPage, true},
		{"a method", swap("func holders(", "func (r repo) holders("), true},
		{"a method that is called", marksHead + strings.Replace(marksOf, "func holders(", "func (r repo) holders(", 1) + strings.Replace(marksPage, ":= holders(", ":= r.holders(", 1), true},
		{"a variable of that name", swap("\tin, args := ", "\tholders := other(name)\n\tin, args := "), true},
		{"a parameter of that name", swap("db *sql.DB, ids []string", "db *sql.DB, holders func([]string, string) (string, []any), ids []string"), true},
		{"another package called strings", strings.Replace(swap("\treturn strings", "\treturn strings"), "\"strings\"", "\"shop.example/strings\"", 1), true},
		{"a variable called strings", swap("\treturn strings", "\tstrings := other(name)\n\treturn strings"), true},
		{"an append of its own", one("\tvar parts []string\n\tparts = append(parts, \"?\")\n\treturn strings.Join(parts, \", \")\n") + onePage + "\nfunc append(a []string, b string) []string { return own }\n", true},
		{"names from a package", strings.Replace(one("\tvar parts []string\n\tparts = append(parts, \"?\")\n\treturn strings.Join(parts, \", \")\n")+onePage, "\t\"strings\"\n", "\t\"strings\"\n\t. \"shop.example/own\"\n", 1), true},
		{"set again", swap("\treturn db.", "\tin = name\n\treturn db."), true},
		{"a value beside it", swap("`+in+`", "`+in+name+`"), true},
		{"its address given", swap("\treturn db.", "\tfill(&in)\n\treturn db."), true},
	} {
		if got := len(ScanFile("shop/page.go", lexctx.LangGo, []byte(c.src))) > 0; got != c.reported {
			t.Errorf("%s: reported %v, want %v\n%s", c.name, got, c.reported, c.src)
		}
	}
	// append may be a function of the package in another file.
	src := one("\tvar parts []string\n\tparts = append(parts, \"?\")\n\treturn strings.Join(parts, \", \")\n") + onePage
	beside := goNames{}
	beside.addFile(newGoConstants([]byte("package shop\n\nfunc append(a []string, b string) []string { return own }\n"), func(string) goNames { return nil }).file)
	if got, _ := scanFile("shop/page.go", lexctx.LangGo, []byte(src), &goPackages{names: map[string]map[string]goNames{"shop": {"shop": beside}}}); len(got) == 0 {
		t.Error("an append of the package is not reported")
	}
}

// A function is read once, however many queries use it and however often it returns.
func TestListFromAFunctionWork(t *testing.T) {
	for name, src := range map[string]func(n int) string{
		"queries": func(n int) string {
			var b strings.Builder
			for i := range n {
				b.WriteString(strings.Replace(marksPage, "byIDs", fmt.Sprintf("byIDs%d", i), 1))
			}
			return marksHead + marksOf + b.String()
		},
		"returns": func(n int) string {
			return marksHead + strings.Replace(marksOf, "\treturn strings", strings.Repeat("\tif len(ids) == 1 {\n\t\treturn strings.Join(parts, \",\"), args\n\t}\n", n)+"\treturn strings", 1) + marksPage
		},
	} {
		work := func(n int) int64 {
			text := []byte(src(n))
			stop := workcount.Start()
			if got := ScanFile("shop/page.go", lexctx.LangGo, text); len(got) > 0 {
				t.Errorf("%s: %s", name, got[0].Message)
			}
			return stop()[workcount.UseScan]
		}
		if small, large := work(100), work(400); small == 0 || large > 5*small {
			t.Errorf("%s: 100 cost %d, 400 cost %d", name, small, large)
		}
	}
}

// A function may give many results, and a file import much: each is looked at once.
func TestManyResultsWork(t *testing.T) {
	many := func(n int, part, by string) string { return strings.TrimSuffix(strings.Repeat(part+by, n), by) }
	for name, src := range map[string]func(n int) string{
		"results": func(n int) string {
			var names strings.Builder
			for i := range n {
				fmt.Fprintf(&names, "in%d, ", i)
			}
			return marksHead + "func holders(ids []string) (" + many(n, "string", ", ") + ") {\n\tparts := make([]string, len(ids))\n\treturn " +
				many(n, "strings.Join(parts, \",\")", ", ") + "\n}\n\nfunc byIDs(ctx context.Context, db *sql.DB, ids []string) (*sql.Rows, error) {\n\t" +
				strings.TrimSuffix(names.String(), ", ") + " := holders(ids)\n\treturn db.QueryContext(ctx, `SELECT id FROM orders WHERE id IN (`+in0+`) ORDER BY id`)\n}\n"
		},
		"imports": func(n int) string {
			var all strings.Builder
			for i := range n {
				fmt.Fprintf(&all, "import p%d \"shop.example/p%d\"\n", i, i)
			}
			body := strings.Repeat("\tif len(ids) == 1 {\n\t\tparts = append(parts, \"?\")\n\t}\n", n)
			return strings.Replace(marksHead, "import (", all.String()+"import (", 1) + strings.Replace(marksOf, "\treturn strings", body+"\treturn strings", 1) + marksPage
		},
	} {
		work := func(n int) int64 {
			text := []byte(src(n))
			stop := workcount.Start()
			if got := ScanFile("shop/page.go", lexctx.LangGo, text); len(got) > 0 {
				t.Errorf("%s: %s", name, got[0].Message)
			}
			return stop()[workcount.UseScan]
		}
		if small, large := work(100), work(400); small == 0 || large > 5*small {
			t.Errorf("%s: 100 cost %d, 400 cost %d", name, small, large)
		}
	}
}
