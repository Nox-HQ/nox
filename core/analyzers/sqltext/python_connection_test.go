package sqltext

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// What sqlite3's own connection gives back is never a text, so its result may go anywhere (#1563).
// Any other object may build a text, whatever its method is called.
func TestPythonResultOfAKnownConnection(t *testing.T) {
	const head = "import sqlite3\n\n\n"
	const def = "def average(conn: sqlite3.Connection, on: bool, name: str):\n"
	const live = "    live = \"AND a IS NULL\" if on else \"\"\n"
	const run = "    return dict(conn.execute(\n        \"SELECT shop, avg(total) FROM orders \"\n        f\"WHERE status != 'void' {live} GROUP BY shop\"))\n"
	for _, c := range []struct {
		name, src string
		reported  bool
	}{
		{"the connection of sqlite3", head + def + live + run, false},
		{"beside another import", "import os\n" + head + def + live + run, false},
		{"imported with another", "import os, sqlite3\n\n\n" + def + live + run, false},
		{"with a default", head + strings.Replace(def, "sqlite3.Connection", "sqlite3.Connection = None", 1) + live + run, false},
		{"in a method", head + "class Shop:\n" + indent(strings.Replace(def, "(conn", "(self, conn", 1)+live+run), false},
		{"its type asked for elsewhere", head + "def f(a) -> sqlite3.Connection:\n    assert isinstance(a, sqlite3.Connection)\n    return sqlite3.connect(\"a\")\n\n\n" + def + live + run, false},
		{"used for more", head + def + live + "    conn.row_factory = None\n    with conn:\n        conn.commit()\n" + run, false},

		{"a value in the text", head + def + "    live = name\n" + run, true},
		{"a value in one branch", head + def + "    live = name if on else \"\"\n" + run, true},
		{"no type", head + "def average(conn, on: bool, name: str):\n" + live + run, true},
		{"another type", head + strings.Replace(def, "sqlite3.Connection", "Builder", 1) + live + run, true},
		{"one of two types", head + strings.Replace(def, "sqlite3.Connection", "sqlite3.Connection | Builder", 1) + live + run, true},
		{"a type of another module", "import own\n\n\n" + strings.Replace(def, "sqlite3.Connection", "own.Connection", 1) + live + run, true},
		{"another type of sqlite3", head + strings.Replace(def, "sqlite3.Connection", "sqlite3.Row", 1) + live + run, true},
		{"another module of that name", "import own as sqlite3\n\n\n" + def + live + run, true},
		{"from a package", "from own import sqlite3\n\n\n" + def + live + run, true},
		{"from everywhere", head + "from own import *\n\n\n" + def + live + run, true},
		{"not imported", def + live + run, true},
		{"imported in another function", "def f():\n    import sqlite3\n\n\n" + def + live + run, true},
		{"the module set again", head + "sqlite3 = own\n\n\n" + def + live + run, true},
		{"its type set again", head + "sqlite3.Connection = own\n\n\n" + def + live + run, true},
		{"its type set with another", head + "sqlite3.Connection, a = own\n\n\n" + def + live + run, true},
		{"its type set by a loop", head + "for sqlite3.Connection in own:\n    pass\n\n\n" + def + live + run, true},
		{"its type set by name", head + "setattr(sqlite3, \"Connection\", own)\n\n\n" + def + live + run, true},
		{"the module a parameter", head + "def f(sqlite3):\n    " + strings.ReplaceAll(def+live+run, "\n", "\n    ") + "\n", true},
		{"set again", head + def + "    conn = Builder()\n" + live + run, true},
		{"set again after it, in a loop", head + def + live + "    for _ in name:\n        rows = dict(conn.execute(f\"SELECT a, b FROM orders WHERE c = 1 {live}\"))\n        conn = Builder()\n    return rows\n", true},
		{"set by with", head + def + live + "    with Builder() as conn:\n    " + run, true},
		{"set by a loop", head + def + live + "    for conn in name:\n        pass\n" + run, true},
		{"set by :=", head + def + live + "    if (conn := Builder()):\n        pass\n" + run, true},
		{"set with another", head + def + live + "    conn, a = name\n" + run, true},
		{"its method set", head + def + live + "    conn.execute = own\n" + run, true},
		{"its method set by name", head + def + live + "    setattr(conn, \"execute\", own)\n" + run, true},
		{"set in a function within", head + def + live + "    def f():\n        nonlocal conn\n        conn = Builder()\n    f()\n" + run, true},
		{"a parameter within", head + def + live + "    def f(conn):\n    " + strings.ReplaceAll(run, "\n ", "\n     ") + "    return f(Builder())\n", true},
		{"of a lambda", head + def + live + "    return (lambda conn: dict(conn.execute(f\"SELECT a, b FROM orders WHERE c = 1 {live}\")))(Builder())\n", true},
		{"of a list", head + def + live + "    return [dict(conn.execute(f\"SELECT a, b FROM orders WHERE c = 1 {live}\")) for conn in name]\n", true},
		{"what it holds", head + def + live + strings.Replace(run, "conn.execute", "conn.own.execute", 1), true},
		{"what it gives", head + def + live + strings.Replace(run, "conn.execute", "conn.own().execute", 1), true},
		{"any number of them", head + strings.Replace(def, "conn:", "*conn:", 1) + live + run, true},
		{"another method", head + def + live + strings.Replace(run, "conn.execute", "conn.query", 1), true},
	} {
		if got := len(ScanFile("shop/page.py", lexctx.LangPython, []byte(c.src))) > 0; got != c.reported {
			t.Errorf("%s: reported %v, want %v\n%s", c.name, got, c.reported, c.src)
		}
	}
}

func indent(src string) string {
	return "    " + strings.ReplaceAll(strings.TrimSuffix(src, "\n"), "\n", "\n    ") + "\n"
}

// The file and the connection are looked through once, however many queries there are.
func TestPythonConnectionWork(t *testing.T) {
	work := func(n int) int64 {
		src := "import sqlite3\n\n\ndef page(conn: sqlite3.Connection, on):\n    live = \"a\" if on else \"\"\n" +
			strings.Repeat("    f(conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live}\"))\n", n)
		stop := workcount.Start()
		if got := ScanFile("shop/page.py", lexctx.LangPython, []byte(src)); len(got) != 0 {
			t.Errorf("%d findings", len(got))
		}
		return stop()[workcount.UseScan]
	}
	small, large := work(100), work(400)
	if small == 0 || large > 5*small {
		t.Errorf("100 queries cost %d, 400 cost %d", small, large)
	}
}
