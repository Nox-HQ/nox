package sqltext

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A text of fixed parts is no finding only if the database gets it as it is.
func TestAPythonQueryThatChangesLater(t *testing.T) {
	const head = "def f(conn, on, name, names):\n    live = \"AND b IS NULL\" if on else \"\"\n"
	for _, c := range []struct{ name, body string }{
		{"added at the call", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(q + name)\n"},
		{"added by a function within", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    def g():\n        nonlocal q\n        q += name\n    g()\n    return conn.execute(q)\n"},
		{"another query filled by format, on the same line", "    conn.execute('SELECT live FROM t WHERE a = {}'.format(name)); return conn.execute(f\"SELECT name FROM orders WHERE a = 1 {live}\")\n"},
		{"another query filled by %, on the same line", "    conn.execute('SELECT live FROM t WHERE a = %s' % name); return conn.execute(f\"SELECT name FROM orders WHERE a = 1 {live}\")\n"},
		{"filled by format later", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(q.format(name))\n"},
		{"put into another text", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(f\"{q} AND c = {name}\")\n"},
		{"given to a function that may add to it", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(add(q, name))\n"},
		{"and set to what that returns", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    q = add(q, name)\n    return conn.execute(q)\n"},
		{"filled at once by format", "    return conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live} AND c = {{}}\".format(name))\n"},
		{"given to a function at once", "    return conn.execute(add(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"joined at once", "    return conn.execute(\" \".join([f\"SELECT id FROM orders WHERE a = 1 {live}\", name]))\n"},
		{"replaced at once", "    return conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live}\".replace(\"a\", name))\n"},
		{"joined with a value", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(\" \".join([q, name]))\n"},
		{"added in a loop", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    for n in names:\n        q += \" AND c = \" + n\n    return conn.execute(q)\n"},
		{"added for many rows", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.executemany(q + name, names)\n"},
		{"filled by % later", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(q % name)\n"},
		{"added in the next statement", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    q += \" AND c = \" + name\n    return conn.execute(q)\n"},
		{"with a part replaced", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(q.replace(\"a\", name))\n"},
		{"added inside text()", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(text(q + name))\n"},
		{"text() made a string again", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    s = text(q)\n    return conn.execute(str(s) + name)\n"},
		{"added by :=", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute((q := q + name))\n"},
		{"given to a call that may give it back", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    r = run(q)\n    return conn.execute(r + name)\n"},
		{"inside text(), which may be any function", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(text(q), {\"a\": name})\n"},
		{"and that at once", "    return conn.execute(sa.text(f\"SELECT id FROM orders WHERE a = 1 {live}\"), {\"a\": name})\n"},
		{"given back by a function called query", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(query(q, name))\n"},
		{"and by a method", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(self.query(q, name) + \" LIMIT 1\")\n"},
		{"by a function that is no method", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return execute(q, name)\n"},
		{"by a method, in a variable", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    r = self.query(q, name)\n    return conn.execute(r + \" LIMIT 1\")\n"},
		{"with another query in the condition", "    return conn.execute(f\"SELECT id FROM orders WHERE a = {'b' if conn.execute(f'SELECT id FROM t WHERE a = {name}') else 'c'}\")\n"},
		{"and one put together", "    return conn.execute(\"SELECT id FROM orders WHERE a = \" + ('b' if conn.execute('SELECT id FROM t WHERE a = ' + name) else 'c'))\n"},
		{"and one that is formatted", "    return conn.execute(\"SELECT id FROM orders WHERE a = \" + ('b' if conn.execute('SELECT id FROM t WHERE a = {}'.format(name)) else 'c'))\n"},
		{"by a method, and added to at once", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(self.query(q).where(name))\n"},
		{"and by a function around it", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(add(self.query(q), name))\n"},
		{"and then kept", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    r = self.query(q).where(name)\n    return conn.execute(r)\n"},
		{"and in brackets", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    r = (self.query(q, name))\n    return conn.execute(r)\n"},
		{"and within a condition", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    if r := self.query(q, name):\n        return conn.execute(r)\n"},
		{"and as one of two", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    r, n = self.query(q, name)\n    return conn.execute(r)\n"},
		{"or another one", "    return conn.execute(f\"SELECT id FROM orders WHERE a = 1 {live}\" and name)\n"},
		{"run by a function of its own", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    run(q, name)\n"},
		{"what a function like a log gives back", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute(log(q, name))\n"},
		{"under a second name beside it", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    r = q\n    r += name\n    conn.execute(q)\n    return conn.execute(r)\n"},
	} {
		if len(ScanFile("shop/page.py", lexctx.LangPython, []byte(head+c.body))) == 0 {
			t.Errorf("%s: not reported", c.name)
		}
	}
	for _, c := range []struct{ name, body string }{
		{"compared and logged", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    if q == \"\":\n        return None\n    log.debug(q)\n    return conn.execute(q)\n"},
		{"with another part added", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    q += \" LIMIT 1\"\n    return conn.execute(q)\n"},
		{"and one at the call", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.execute((q + \" LIMIT 1\"), (name,))\n"},
		{"for many rows", "    q = f\"SELECT id FROM orders WHERE a = 1 {live}\"\n    return conn.executemany(q, names)\n"},
	} {
		if len(ScanFile("shop/page.py", lexctx.LangPython, []byte(head+c.body))) > 0 {
			t.Errorf("%s: reported", c.name)
		}
	}
}

// What a query gives back is a text if the method only makes one, so its place decides.
func TestWhereTheResultGoesInPython(t *testing.T) {
	for want, places := range map[bool][][2]string{true: {
		{"a field", "    self.q = conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n"},
		{"an entry of a dict", "    r = {\"text\": conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)}\n"},
		{"an element", "    names[0] = conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n"},
		{"a list", "    r = [conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)]\n"},
		{"added to a variable", "    q = \"\"\n    q += conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n    conn.execute(q)\n"},
		{"added to a variable that no query gets", "    q = \"\"\n    q += conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n"},
		{"an argument of another call", "    keep(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"an argument by name", "    keep(q=conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"a call on it", "    conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name).run()\n"},
		{"a field of it", "    r = conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name).text\n"},
		{"yield", "    yield conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n"},
		{"the value of a lambda", "    run(lambda: conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"one side of or", "    return on or conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n"},
		{"one side of a choice", "    return conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name) if on else name\n"},
		{"a loop over it", "    for r in conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name):\n        run(r)\n"},
		{"a second variable at once", "    a = b = conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n"},
		{"two values", "    a, b = conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name), name\n"},
		{"with", "    with conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name) as r:\n        run(r)\n"},
		{"set within a call", "    run(r := conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"part of a text", "    r = f\"{conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)} LIMIT 1\"\n"},
		{"added at once", "    r = conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name) + name\n"},
		{"raised", "    raise conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n"},
		{"one of a list", "    r = [conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name) for n in names]\n"},
		{"a method of a cursor that is not called", "    r = conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name).fetchone\n"},
		{"a method like one of a cursor", "    conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name).fetch()\n"},
		{"dict by name", "    return dict(q=conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"dict of a list", "    return dict([conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)])\n"},
		{"a method called dict", "    return on.dict(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"str", "    return str(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"list", "    return list(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"a dict of the function", "    dict = on.dict\n    return dict(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"a dict that is imported", "    from own import dict\n    return dict(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"a dict by another name", "    from own import make as dict\n    return dict(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"a dict that may be imported", "    return dict(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n    \n    from own import *\n"},
		{"a dict of the file", "    def dict(x):\n        return x\n    return dict(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"a class called dict", "    class dict:\n        pass\n    return dict(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"dict as a loop sets it", "    for dict in names:\n        return dict(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"dict as with sets it", "    with on as dict:\n        return dict(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"dict as a parameter", "    return (lambda dict: 1), dict(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
	}, false: {
		{"nothing", "    conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n"},
		{"return", "    return (conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"a variable", "    r = conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n"},
		{"two variables", "    r, s = conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n"},
		{"compared", "    if conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name) == 1:\n        return\n"},
		{"not", "    r = not conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n"},
		{"tested", "    if conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name):\n        return\n"},
		{"tested later", "    if on:\n        return\n    elif conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name):\n        return\n"},
		{"a loop while it is so", "    while conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name):\n        run()\n"},
		{"after await", "    await conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name)\n"},
		{"fetchone", "    return conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name).fetchone()\n"},
		{"fetchall", "    for r in conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name).fetchall():\n        run(r)\n"},
		{"fetchmany", "    run(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name).fetchmany(5))\n"},
		{"dict", "    return dict(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n"},
		{"dict, also as a type", "    r: dict = dict(conn.query(f\"SELECT id FROM orders WHERE a = 1 {live}\", name))\n    s: list[dict[str, int]] = isinstance(r, dict)\n    return r\n"},
	}} {
		for _, p := range places {
			if got := len(ScanFile("a.py", lexctx.LangPython, []byte("def f(conn, on, name, names):\n    live = \"AND b IS NULL\" if on else \"\"\n"+p[1]))) > 0; got != want {
				t.Errorf("the result goes to: %s: reported %v, want %v", p[0], got, want)
			}
		}
	}
}
