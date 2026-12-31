package outbound

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"

	"github.com/nox-hq/nox/internal/testenv"
)

// An address read back from a row counts when the query says that it is one (#1439).
func TestRequestToASavedRow(t *testing.T) {
	java := func(body string) string {
		return "class A {\n  void z(Connection c, long id) throws Exception {\n    " + strings.ReplaceAll(body, "\n", "\n    ") + "\n  }\n}\n"
	}
	const (
		stmt  = "var p = c.prepareStatement(\"SELECT d.id, w.url, d.event_type FROM delivery d JOIN webhook w ON w.id = d.w\");\n"
		rs    = "var r = p.executeQuery();\n"
		read  = "String url = r.getString(2);\n"
		send  = "HttpRequest.newBuilder(URI.create(url)).build();"
		pyRun = "cur.execute(\"SELECT id, target_url FROM hooks WHERE id = %s\", (n,))\n"
	)
	for _, c := range []struct {
		name, path, src string
		want            int
	}{
		{"a key of something else", "a.py", "def f(cur):\n    cur.execute(\"SELECT id, url FROM hooks\")\n    rows = cur.fetchall()\n    seen = {}\n    for id, url in rows:\n        seen[url] = True\n        requests.post(url)\n", 1},
		{"before a comment", "a.py", "def f(cur):\n    cur.execute(\"SELECT id, url FROM hooks\")\n    row = cur.fetchone()\n    url = row[1]  # saved hook\n    requests.post(url)\n", 1},
		{"by position", "A.java", java(stmt + rs + read + send), 1},
		{"in a loop", "A.java", java(stmt + rs + "while (r.next()) {\n  " + read + "  " + send + "\n}"), 1},
		{"in a try", "A.java", java("try (var p = c.prepareStatement(\"SELECT url FROM webhook\"); var r = p.executeQuery()) {\n  String url = r.getString(\"url\");\n  " + send + "\n}"), 1},
		{"taken before it changes", "A.java", java("String to = request.getParameter(\"url\");\nString url = to;\nto = \"https://a.example.com/\";\n" + send), 1},
		{"at once", "A.java", java(stmt + rs + "HttpRequest.newBuilder(URI.create(r.getString(2))).build();"), 1},
		{"by name", "A.java", java(strings.Replace(stmt, "w.url", "w.url AS target_url", 1) + rs + "String url = r.getString(\"target_url\");\n" + send), 1},
		{"text in a variable", "A.java", java("String sql = \"SELECT id, \" +\n    \"url FROM webhook\";\nvar p = c.prepareStatement(sql);\n" + rs + read + send), 1},
		{"a text block", "A.java", java("var p = c.prepareStatement(\"\"\"\n    SELECT id, url\n    FROM webhook\n    \"\"\");\n" + rs + read + send), 1},
		{"a function counted past", "A.java", java(strings.Replace(stmt, "d.id", "coalesce(d.id, 0)", 1) + rs + read + send), 1},
		{"handed to a function value", "A.java", java("jdbc.query(\"SELECT id, url FROM webhook\", (r, n) -> {\n  " + read + "  " + send + "\n  return null;\n});"), 1},
		{"handed, alone", "A.java", java("jdbc.query(\"SELECT id, url FROM webhook\", r -> {\n  " + read + "  " + send + "\n});"), 1},
		{"kotlin", "a.kt", "fun z(c: Connection) {\n  val p = c.prepareStatement(\"SELECT id, url FROM webhook\")\n  val r = p.executeQuery()\n  val url = r.getString(2)\n  HttpRequest.newBuilder(URI.create(url)).build()\n}\n", 1},
		{"kotlin, use", "a.kt", "fun z(c: Connection) {\n  c.prepareStatement(\"SELECT id, url FROM webhook\").use { p ->\n    p.executeQuery().use { r ->\n      val url = r.getString(\"url\")\n      HttpRequest.newBuilder(URI.create(url)).build()\n    }\n  }\n}\n", 1},
		{"kotlin, a template", "a.kt", "fun z() {\n  jdbc.query(\"SELECT id, url FROM webhook\") { r, _ ->\n    val url = r.getString(2)\n    HttpRequest.newBuilder(URI.create(url)).build()\n  }\n}\n", 1},
		{"python, by position", "a.py", "def z(cur, n):\n    " + strings.ReplaceAll(pyRun, "\n", "\n    ") + "row = cur.fetchone()\n    requests.post(row[1])\n", 1},
		{"python, by name", "a.py", "def z(cur, n):\n    " + strings.ReplaceAll(pyRun, "\n", "\n    ") + "row = cur.fetchone()\n    requests.post(row['target_url'])\n", 1},
		{"python, taken apart", "a.py", "def z(db):\n    rows = db.execute(\"SELECT id, url FROM hooks\").fetchall()\n    for id, url in rows:\n        requests.post(url)\n", 1},
		{"python, from the cursor", "a.py", "def z(cur):\n    cur.execute(\"SELECT id, url FROM hooks\")\n    for id, url in cur:\n        requests.post(url)\n", 1},
		{"python, behind a with", "a.py", "def z(db):\n    with db.cursor() as cur:\n        cur.execute(\"\"\"\n            SELECT id, url\n            FROM hooks\n        \"\"\")\n        row = cur.fetchone()\n    requests.post(row[1])\n", 1},
		{"javascript, taken apart", "a.js", "async function z(db) {\n  const { rows } = await db.query('SELECT id, url FROM hooks');\n  const { url } = rows[0];\n  await fetch(url);\n}\n", 1},
		{"javascript, by name", "a.js", "async function z(db) {\n  const row = db.prepare('SELECT id, url FROM hooks WHERE id = ?').get(id);\n  await fetch(row['url']);\n}\n", 1},
		{"javascript, a loop", "a.js", "async function z(db) {\n  const rows = await db.all('SELECT id, url FROM hooks');\n  for (const { url } of rows) {\n    await fetch(url);\n  }\n}\n", 1},
		{"javascript, handed", "a.js", "db.each('SELECT id, url FROM hooks', (err, row) => {\n  fetch(row['url']);\n});\n", 1},

		{"python, a later value", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, url FROM hooks\")\n    row = cur.fetchone()\n    target = value\n    value = row[1]\n    requests.post(target)\n", 0},
		{"python, a quoted name", "a.py", "def z(cur, n):\n    cur.execute('SELECT \"last, first\", url FROM hooks')\n    row = cur.fetchone()\n    requests.post(row[1])\n", 1},
		{"python, a fixed address", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT 'https://example.com/' AS url FROM hooks\")\n    row = cur.fetchone()\n    requests.post(row[0])\n", 0},
		{"python, or a fixed address", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT coalesce(w.url, 'https://example.com/') AS url FROM hooks w\")\n    row = cur.fetchone()\n    requests.post(row[0])\n", 1},
		{"python, an argument of that name", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, url FROM hooks\")\n    row = cur.fetchone()\n    audit(row=n)\n    requests.post(row[1])\n", 1},
		{"python, on the next line", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, url FROM hooks\")\n    row = cur.fetchone()\n    requests.post(\n        row[1])\n", 1},
		{"javascript, a text as the key", "a.js", "async function z(db) {\n  const row = db.prepare('SELECT id, url FROM hooks WHERE id = ?').get('abc');\n  await fetch(row['url']);\n}\n", 1},
		{"javascript, a numbered place", "a.js", "async function z(db, id) {\n  const { rows } = await db.query(`SELECT id, url FROM hooks WHERE id = $1`, [id]);\n  await fetch(rows[0]['url']);\n}\n", 1},
		{"javascript, one of a list", "a.js", "async function z(db) {\n  const rows = await db.all('SELECT url FROM hooks');\n  for (const [url] of rows) {\n    await fetch(url);\n  }\n}\n", 1},

		{"joined by a setting's id", "A.java", java("var p = c.prepareStatement(\"SELECT id, w.url FROM webhook w JOIN delivery d ON d.config_id = w.id\");\n" + rs + read + send), 1},
		{"joined to the settings", "A.java", java("var p = c.prepareStatement(\"SELECT id, w.url FROM webhook d JOIN x ON x.id = d.id LEFT JOIN settings w ON w.id = d.id\");\n" + rs + read + send), 0},
		{"python, a comment behind it", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, url FROM hooks\")  # all\n    row = cur.fetchone()  # the latest\n    # sent\n    requests.post(row[1])\n", 1},
		{"python, cast within a choice", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT CASE WHEN 'true'::boolean THEN url ELSE NULL END AS url FROM hooks\")\n    row = cur.fetchone()\n    requests.post(row['url'])\n", 1},
		{"python, cast again and again", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT CAST(CAST('https://example.com/' AS TEXT) AS TEXT)::text::varchar(9) AS url FROM hooks\")\n    row = cur.fetchone()\n    requests.post(row['url'])\n", 0},
		{"python, replaced", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT target_url FROM hooks\")\n    row = cur.fetchone()\n    row['target_url'] = 'https://example.com/'\n    requests.post(row['target_url'])\n", 0},
		{"python, replaced on one line", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT target_url FROM hooks\")\n    row = cur.fetchone()\n    row['target_url'] = 'https://example.com/'; requests.post(row['target_url'])\n", 0},
		{"python, replaced and put back", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT target_url FROM hooks\")\n    row = cur.fetchone()\n    old = row['target_url']\n    row['target_url'] = 'https://example.com/'; row['target_url'] = old\n    requests.post(row['target_url'])\n", 1},
		{"python, replaced twice", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT target_url FROM hooks\")\n    row = cur.fetchone()\n    row['target_url'] = 'https://example.com/a'\n    if n:\n        row['target_url'] = 'https://example.com/b'\n    requests.post(row['target_url'])\n", 0},
		{"python, put back in other quotes", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    old = row['target_url']\n    row['target_url'] = 'https://example.com/'\n    row[\"target_url\"] = old\n    if n:\n        row['target_url'] = 'https://example.com/b'\n    requests.post(row['target_url'])\n", 1},
		{"python, replaced and updated", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    more = {'target_url': n}\n    row['target_url'] = 'https://example.com/'\n    row.update(more)\n    requests.post(row['target_url'])\n", 1},
		{"python, replaced and added to", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    row['target_url'] = 'https://example.com/'\n    row['target_url'] += n\n    requests.post(row['target_url'])\n", 1},
		{"python, replaced with another", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    row['target_url'] = 'https://example.com/'\n    row['target_url'], b = n, 1\n    requests.post(row['target_url'])\n", 1},
		{"python, replaced and read", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    row['target_url'] = 'https://example.com/'\n    print(row['id'], row['target_url'])\n    row['id'] = 7\n    requests.post(row['target_url'])\n", 0},
		{"python, put back in brackets", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    old = row['target_url']\n    row['target_url'] = 'https://example.com/'\n    (row[\"target_url\"], b) = (old, 1)\n    requests.post(row['target_url'])\n", 1},
		{"python, put back as one of two", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    old = row['target_url']\n    row['target_url'] = 'https://example.com/'\n    b, row['target_url'] = 1, old\n    requests.post(row['target_url'])\n", 1},
		{"python, put back over two lines", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    old = row['target_url']\n    row['target_url'] = 'https://example.com/'\n    (row['target_url'],\n     b) = (old, 1)\n    requests.post(row['target_url'])\n", 1},
		{"python, replaced, logged with a name", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    row['target_url'] = 'https://example.com/'\n    log(row['target_url'], extra=n)\n    requests.post(row['target_url'])\n", 0},
		{"python, replaced and compared", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    row['target_url'] = 'https://example.com/'\n    if row['target_url'] >= n and row['target_url'] != n:\n        n = row['target_url'] == n\n    requests.post(row['target_url'])\n", 0},
		{"python, replaced under a condition on its line", "a.py", "def z(cur, on):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    if on: row['target_url'] = 'https://example.com/'\n    requests.post(row['target_url'])\n", 1},
		{"python, replaced behind another statement", "a.py", "def z(cur, on):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    on = 1; row['target_url'] = 'https://example.com/'\n    requests.post(row['target_url'])\n", 1},
		{"python, replaced twice", "a.py", "def z(cur, on):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    row['target_url'] = 'https://example.com/'\n    if on: row['target_url'] = 'https://example.org/'\n    requests.post(row['target_url'])\n", 0},
		{"python, replaced and asked for", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    row['target_url'] = 'https://example.com/'\n    if row['target_url']: n = True\n    requests.post(row['target_url'])\n", 1}, // a limit
		{"python, put back with a type", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    old = row['target_url']\n    row['target_url'] = 'https://example.com/'\n    row['target_url']: str = old\n    requests.post(row['target_url'])\n", 1},
		{"python, put back behind a condition", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    old = row['target_url']\n    row['target_url'] = 'https://example.com/'\n    if n: row['target_url'] = old\n    requests.post(row['target_url'])\n", 1},
		{"python, only cleaned", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT target_url FROM hooks\")\n    row = cur.fetchone()\n    row['target_url'] = row['target_url'].strip()\n    requests.post(row['target_url'])\n", 1},
		{"python, replaced at times", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT target_url FROM hooks\")\n    row = cur.fetchone()\n    if n:\n        row['target_url'] = 'https://example.com/'\n    requests.post(row['target_url'])\n", 1},
		{"python, another one replaced", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT id, target_url FROM hooks\")\n    row = cur.fetchone()\n    row['id'] = 1\n    requests.post(row['target_url'])\n", 1},
		{"python, a fixed text cast", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT CAST('https://example.com/' AS TEXT) AS url, 'https://example.com/'::varchar(9) AS url FROM hooks\")\n    row = cur.fetchone()\n    requests.post(row[0])\n    requests.post(row[1])\n", 0},
		{"python, a column cast", "a.py", "def z(cur, n):\n    cur.execute(\"SELECT CAST(url AS TEXT) AS url FROM hooks\")\n    row = cur.fetchone()\n    requests.post(row[0])\n", 1},
		{"a query added to", "A.java", java("String sql = \"SELECT id, url FROM \";\nsql += table;\nvar p = c.prepareStatement(sql);\n" + rs + read + send), 0},
		{"javascript, a query as a value", "a.js", "async function z(db) {\n  const row = db.prepare('SELECT url FROM hooks WHERE name = ?').get('SELECT id FROM jobs');\n  await fetch(row['url']);\n}\n", 1},
		{"another column", "A.java", java(stmt + rs + strings.Replace(read, "2", "3", 1) + send), 0},
		{"beyond the columns", "A.java", java(stmt + rs + strings.Replace(read, "2", "4", 1) + send), 0},
		{"every column", "A.java", java("var p = c.prepareStatement(\"SELECT * FROM webhook\");\n" + rs + read + send), 0},
		{"every column, by name", "A.java", java("var p = c.prepareStatement(\"SELECT * FROM webhook\");\n" + rs + "String url = r.getString(\"url\");\n" + send), 0},
		{"a query in it", "A.java", java("var p = c.prepareStatement(\"SELECT (SELECT 1 FROM a), url FROM webhook\");\n" + rs + read + send), 0},
		{"a query of parts", "A.java", java("var p = c.prepareStatement(\"SELECT id, url FROM \" + table);\n" + rs + read + send), 0},
		{"the operator's table", "A.java", java("var p = c.prepareStatement(\"SELECT id, url FROM app_settings\");\n" + rs + read + send), 0},
		{"the operator's column", "A.java", java("var p = c.prepareStatement(\"SELECT id, base_url FROM webhook\");\n" + rs + read + send), 0},
		{"other columns, all of them", "A.java", java("var p = c.prepareStatement(\"SELECT d.*, w.url FROM delivery d, webhook w\");\n" + rs + read + send), 0},
		{"this query at times", "A.java", java("String sql = other;\nif (x) {\n  sql = \"SELECT id, url FROM webhook\";\n}\nvar p = c.prepareStatement(sql);\n" + rs + read + send), 0},
		{"javascript, the first two", "a.js", "async function z(db) {\n  const rows = await db.all('SELECT id, url, name FROM hooks');\n  for (const [id, url] of rows) {\n    await fetch(url);\n  }\n}\n", 1},
		{"a json object", "A.java", java(stmt + "var r = new JSONObject(body);\nString url = r.getString(\"url\");\n" + send), 0},
		{"another row", "A.java", java(stmt + "var r = p.executeQuery();\nif (x) {\n  r = other(c);\n}\n" + read + send), 0},
		{"another query at times", "A.java", java("String sql = \"SELECT id, url FROM webhook\";\nif (x) {\n  sql = other;\n}\nvar p = c.prepareStatement(sql);\n" + rs + read + send), 0},
		{"a row of the method above", "A.java", "class A {\n  void a(Connection c) {\n    " + stmt + "    " + rs + "  }\n  void z(ResultSet r) {\n    " + read + "    " + send + "\n  }\n}\n", 0},
		{"a link", "A.java", java("var p = c.prepareStatement(\"SELECT id, link FROM webhook\");\n" + rs + read + send), 0},
		{"checked", "A.java", java(stmt + rs + read + "if (!ALLOWED_HOSTS.contains(URI.create(url).getHost())) throw new X();\n" + send), 0},
		{"python, another cursor's", "a.py", "def z(cur):\n    cur.execute(\"SELECT id, url FROM hooks\")\n    cur.execute(q)\n    row = cur.fetchone()\n    requests.post(row[1])\n", 0},
		{"python, put together", "a.py", "def z(cur):\n    cur.execute(f\"SELECT id, {col} FROM hooks\")\n    row = cur.fetchone()\n    requests.post(row[1])\n", 0},
		{"python, too many names", "a.py", "def z(cur):\n    cur.execute(\"SELECT id, url FROM hooks\")\n    for a, id, url in cur:\n        requests.post(url)\n", 0},
		{"python, of the function above", "a.py", "def a(cur):\n    cur.execute(\"SELECT id, url FROM hooks\")\n\ndef z(cur):\n    row = cur.fetchone()\n    requests.post(row[1])\n", 0},
		{"python, set in a branch", "a.py", "def z(cur):\n    if x:\n        cur.execute(\"SELECT id, url FROM hooks\")\n    row = cur.fetchone()\n    requests.post(row[1])\n", 0},
		{"javascript, a value in it", "a.js", "async function z(db) {\n  const rows = await db.all(`SELECT id, url FROM ${t}`);\n  for (const { url } of rows) {\n    await fetch(url);\n  }\n}\n", 0},
	} {
		if got := count(c.path, c.src); got != c.want {
			t.Errorf("%s: %d findings, want %d\n%s", c.name, got, c.want, c.src)
		}
	}
}

// Broken code ends the reading, and long lines don't slow it down.
func TestSavedRowOfOddCode(t *testing.T) {
	src := "def z(cur):\n    cur.execute(\"SELECT id, url FROM hooks\")\n    for id, url in cur:\n        requests.post(url)\n"
	for i := range src {
		count("a.py", src[:i])
		count("a.py", src[i:])
		count("a.js", "fetch(row['url']);\n"+src[i:]+"\nfetch(row['url']);\n")
	}
	for name, line := range map[string]func(n int) string{
		"bindings": func(n int) string { return strings.Repeat("r = r; ", n) },
		"brackets": func(n int) string { return strings.Repeat("(", 3*n) },
		"lists":    func(n int) string { return strings.Repeat("a, ", 2*n) },
		"columns":  func(n int) string { return "r = db.all('SELECT " + strings.Repeat("a, ", 2*n) + "url FROM t');" },
		"enclosed": func(n int) string {
			return "r = " + strings.Repeat("(", 3*n) + "db.all('SELECT url FROM t')" + strings.Repeat(")", 3*n) + ";"
		},
		"calls": func(n int) string { return "r = db" + strings.Repeat(".all()", n) + ";" },
	} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 4000, func(n int) func() {
				src := line(n) + "\nfetch(r['url']);\n"
				return func() { count("a.js", src) }
			})
		})
	}
}

// Any assignment behind the column counts, but for the name of a parameter.
func TestSetsLater(t *testing.T) {
	for _, tc := range []struct {
		lang lexctx.Lang
		code string
		want bool
	}{
		{lexctx.LangJavaScript, "log(row[   ] ||= old)", true},
		{lexctx.LangJavaScript, "([row[   ], b] = [old, 1])", true},
		{lexctx.LangJavaScript, "log(row[   ], b)", false},
		{lexctx.LangJavaScript, "if (row[   ] !== b) {", false},
		{lexctx.LangJavaScript, "if (row[   ] >= b) {", false},
		{lexctx.LangPython, "log(row[   ], b=c)", false},
		{lexctx.LangPython, "row[   ] <<= c", true},
		{lexctx.LangJavaScript, "log(row[   ], cached = c)", true},
		{lexctx.LangJavaScript, "if (row[   ]) cached = c", true},
		{lexctx.LangJavaScript, "const a = row[   ], b = c", true},
		{lexctx.LangPython, "row[   ], b = c, d", true},
		{lexctx.LangPython, "(row[   ], b) = c, d", true},
		{lexctx.LangPython, "(row[   ]), b = c, d", true},
		{lexctx.LangJavaScript, "({url: row[   ], id} = c)", true},
		{lexctx.LangJavaScript, "const a = b(row[   ]), d = [row[   ]]", true},
		{lexctx.LangPython, "a = b(row[   ])", false},
		{lexctx.LangPython, "if n: row[   ]: str = c", true},
		{lexctx.LangPython, "if row[   ]: n = c", true},
		{lexctx.LangPython, "if a[1:2] == row[   ]: n = c", true},
	} {
		r := &rowReader{lang: tc.lang, text: tc.code, code: tc.code}
		from := strings.Index(tc.code, "row")
		if got := r.setsLater(from, from+len("row[   ]")); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.code, got, tc.want)
		}
	}
}

// Whether a column is replaced in any case, or only under a condition in front of it.
func TestAlways(t *testing.T) {
	js, kt, py := lexctx.LangJavaScript, lexctx.LangKotlin, lexctx.LangPython
	for _, c := range []struct {
		lang   lexctx.Lang
		before string
		want   bool
	}{
		{js, "const row = db.prepare(q).get(id)\n", true},
		{kt, "val row = rows.first(id)\n  ", true},
		{js, "f();\n", true},
		{js, "f(); ", true},
		{js, "{ ", true},
		{js, "", true},
		{js, "if (on)\n  ", false},
		{js, "if (on(a, (b))) ", false},
		{js, "} else if (on)\n", false},
		{js, "for await (const a of b)\n", false},
		{lexctx.LangPHP, "} elseif ($on)\n", false},
		{lexctx.LangPHP, "$row = $rows->first($id)\n", true},
		{js, "unknown (on)\n", false},
		{js, "else\n", false},
		{js, "on && ", false},
		{js, "x.if(on)\n", true},
		{js, "f(" + strings.Repeat("a, ", 200) + "b)\n", false}, // too long to tell
		{js, "if (on)" + strings.Repeat(" ", 2*maxStatement) + "\f", false},
		{js, "if (on)" + strings.Repeat(" ", 2*maxStatement) + "\n", false},
		{lexctx.LangRuby, "if n\n  ", false},
		{lexctx.LangGo, "f()\n", true},
		{py, "f()\n    ", true},
		{py, "if on: ", false},
		{py, strings.Repeat(" ", 2*maxStatement), false},
	} {
		r := &rowReader{lang: c.lang, code: c.before + "row['url'] = 'x'"}
		if got := r.always(len(c.before)); got != c.want {
			t.Errorf("%.60q: %v, want %v", c.before, got, c.want)
		}
	}
}

// A text with a value in it isn't fixed, however the language writes that.
func TestFixedText(t *testing.T) {
	for text, want := range map[string]bool{` "https://a.example/"`: true, ` 'https://a.example/#{x}'`: true, ` "https://#{x}/"`: false, ` "https://#@x/"`: false, ` "https://##{x}/"`: false, ` "https://a.example/##top"`: true, ` "https://$x/"`: false, ` "https://a.example/#top"`: true, ` "a" + b`: false} {
		if got := fixedText.MatchString(text); got != want {
			t.Errorf("%s is fixed: %v, want %v", text, got, want)
		}
	}
}
