package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// Values that are bound are no part of the query's text, also if they are handed over by
// name (#1585), and neither is the connection the query runs on (#1566).
func TestWhatIsNoPartOfTheQuery(t *testing.T) {
	const (
		request = "from flask import request\n\ndef h(cursor, connection, session, rows):\n    v = request.args['v']\n    w = request.args['w']\n    "
		line    = "import argparse, sqlite3\n\ndef average(conn):\n    return conn.execute(\"SELECT 1\").fetchone()\n\ndef named(conn, n):\n    return conn.execute(\"SELECT \" + n)\n\ndef main():\n    p = argparse.ArgumentParser()\n    p.add_argument(\"--db\")\n    args = p.parse_args()\n    conn = sqlite3.connect(args.db)\n    "
		java    = "class A {\n  void a(HttpServletRequest request) throws Exception {\n    String v = request.getParameter(\"v\");\n    Statement st = pool.open(v);\n    "
	)
	for _, c := range []struct {
		lang      lexctx.Lang
		src, call string
		end       string
		want      bool
	}{
		{lexctx.LangPython, request, "cursor.execute('a = %s', params=(v,))", "\n", false},
		{lexctx.LangPython, request, "cursor.execute('a = %(v)s', params={'v': v})", "\n", false},
		{lexctx.LangPython, request, "cursor.execute('a = %s', parameters=(v,))", "\n", false},
		{lexctx.LangPython, request, "cursor.execute(operation='a = %s', parameters=(v,))", "\n", false},
		{lexctx.LangPython, request, "cursor.executemany('a = %s', seq_of_params=[(v,)])", "\n", false},
		{lexctx.LangPython, request, "session.execute('a = :v', params={'v': v})", "\n", false},
		{lexctx.LangPython, request, "cursor.execute(query='a = %s', args=(v,))", "\n", false},
		{lexctx.LangPython, request, "cursor.execute('a = %s', args=(v,))", "\n", false},
		{lexctx.LangPython, request, "db.execute(query='a = :v', values={'v': v})", "\n", false},
		{lexctx.LangPython, request, "cursor.execute(query='a = ' + v, args=(w,))", "\n", true},
		{lexctx.LangPython, request, "db.execute(query=f'a = {v}', values={'w': w})", "\n", true},
		{lexctx.LangPython, request, "cursor.execute('a = ' + v, params=(w,))", "\n", true},
		{lexctx.LangPython, request, "cursor.execute(f'a = {v}', params=(v,))", "\n", true},
		{lexctx.LangPython, request, "cursor.execute(params=(w,), query='a = ' + v)", "\n", true},
		{lexctx.LangPython, request, "cursor.execute(params=(w,), operation=v)", "\n", true},
		{lexctx.LangPython, request, "cursor.execute('a', suffix=v)", "\n", true},           // not known to be bound
		{lexctx.LangPython, request, "cursor.execute(operation='a', suffix=v)", "\n", true}, // nor here
		{lexctx.LangPython, request, "cursor.execute('a = %s' % v, params=None)", "\n", true},

		{lexctx.LangPython, line, "print(average(conn))", "\n", false},
		{lexctx.LangPython, line, "print(average(sqlite3.connect(args.db)))", "\n", false},
		{lexctx.LangPython, line, "print(conn.execute('SELECT 1'))", "\n", false},
		{lexctx.LangPython, line, "print(conn.cursor().execute('SELECT 1'))", "\n", false},
		{lexctx.LangPython, line, "print(conn.execute('SELECT ' + args.db))", "\n", true},
		{lexctx.LangPython, line, "print(named(conn, args.db))", "\n", true},
		{lexctx.LangPython, line, "print(conn.execute(f'SELECT {args.db}'))", "\n", true},
		{lexctx.LangPython, line, "print(conn.execute(('SELECT %s' % args.db)))", "\n", true},
		{lexctx.LangPython, line, "print(conn.execute(*[args.db]))", "\n", true},
		{lexctx.LangJava, java, "st.executeQuery(\"SELECT \" + v);", "\n  }\n}\n", true},
		{lexctx.LangJava, java, "PreparedStatement p = c.prepareStatement(\"SELECT \" + v);\n    p.executeQuery();", "\n  }\n}\n", true},
	} {
		if got := slices.Contains(analyzeRuleIDs(t, "a", c.lang, c.src+c.call+c.end), "TAINT-001"); got != c.want {
			t.Errorf("%s: reported = %v, want %v", c.call, got, c.want)
		}
	}
}
