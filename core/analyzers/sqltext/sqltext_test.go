package sqltext

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/lexctx"
)

func lines(path, src string) []int {
	var out []int
	for _, f := range ScanFile(path, lexctx.LangFromPath(path), []byte(src)) {
		out = append(out, f.Location.StartLine)
	}
	return out
}

func TestSplicedSQLRunAsAQuery(t *testing.T) {
	cases := []struct {
		name, path, src string
		want            []int
	}{
		{"python f-string execute", "app/db.py",
			"cursor.execute(f\"SELECT * FROM users WHERE username = '{username}'\")\n", []int{1}},
		{"python f-string assigned then run", "app/views.py",
			"query = f\"SELECT * FROM users WHERE id = {user_id}\"\nrows = conn.execute(query).fetchall()\n", []int{2}},
		{"python percent", "app/db.py",
			"c.execute(\"INSERT INTO users (user, password) VALUES ('%s', '%s')\" % (u, p))\n", []int{1}},
		{"python format", "app/db.py",
			"cursor.execute(\"SELECT a FROM users WHERE name = '{}'\".format(username))\n", []int{1}},
		{"python concat", "app/db.py",
			"conn.execute('SELECT * FROM posts WHERE id = ' + post_id).fetchone()\n", []int{1}},
		{"js template on the line after the call", "server/src/documents.service.ts",
			"return this.repo.query(\n  `SELECT * FROM documents WHERE \"organizationId\" = '${orgId}'`,\n);\n", []int{2}},
		{"js concat assigned then run", "server/models/users.js",
			"var query = \"SELECT name FROM Users WHERE login='\" + login + \"'\";\ndb.sequelize.query(query);\n", []int{2}},
		{"java concat createNativeQuery", "src/main/java/Svc.java",
			"List<?> r = em.createNativeQuery(\"select id from patients where phone = '\" + contact + \"'\").getResultList();\n", []int{1}},
		{"java statement over lines", "src/main/java/Svc.java",
			"ResultSet rs = st.executeQuery(\"SELECT * FROM t WHERE a = '\"\n        + name + \"'\");\n", []int{1}},
		{"go sprintf", "internal/store/store.go",
			"rows, err := db.Query(fmt.Sprintf(\"SELECT * FROM t WHERE name = '%s'\", name))\n", []int{1}},
		{"php concat", "src/repo.php",
			"$r = $pdo->query(\"SELECT * FROM users WHERE id = \" . $id);\n", []int{1}},
		{"ruby interpolation", "app/models/user.rb",
			"User.find_by_sql(\"SELECT * FROM users WHERE name = '#{name}'\").where(x)\n", []int{1}},
		{"sql.raw template", "src/lib/data.ts",
			"const c = entries.map(([f, v]) => sql.raw(`enrollments.${f} = '${v}'`));\n", []int{1}},
		{"typeorm andWhere template", "server/src/routes/apps.ts",
			"qb.andWhere(`app.${field} = '${value}'`);\n", []int{1}},
		{"sql.raw template without quotes", "src/lib/filters.ts",
			"const c = sql.raw(`${field} ${op} ${value}`);\n", []int{1}},
		{"sql on the line after an open call", "src/main/java/Svc.java",
			"return st.executeQuery(\n    \"SELECT * FROM t WHERE a = '\" + name + \"'\");\n", []int{2}},
		{"assignment with the sql on the next line", "app/db.py",
			"query = (\n    f\"SELECT * FROM t WHERE id = {i}\"\n)\ncursor.execute(query)\n", []int{4}},
		{"open bracket carries the statement", "app/db.py",
			"args = {\"q\": f\"SELECT * FROM t WHERE a = {a}\"\n        , \"r\": conn.execute(y)}\n", []int{1}},
		{"str() keeps the value", "app/db.py",
			"cursor.execute(\"SELECT * FROM t WHERE a = '\" + str(user) + \"'\")\n", []int{1}},
		{"value in a concatenated template", "server/src/apps.ts",
			"return this.ds.query(\n  `SELECT id FROM loans ` +\n  `WHERE purpose = ${purpose}`,\n  [],\n);\n", []int{2}},
		{"value joined after a template", "server/src/apps.ts",
			"const rows = await this.ds.query(`SELECT id FROM loans WHERE purpose = ` + purpose);\n", []int{1}},
		{"quoted compare in a raw-query file", "api/src/tickets.service.ts",
			"const teamClause = teamId ? `AND \"teamId\" = '${teamId}'` : '';\nconst rows = await this.prisma.$queryRawUnsafe(q);\n", []int{1}},
	}
	for _, c := range cases {
		if got := lines(c.path, c.src); !equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

func TestNotSplicedOrNotRun(t *testing.T) {
	cases := []struct{ name, path, src string }{
		{"bind parameter", "app/db.py", "cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))\n"},
		{"constant", "app/db.py", "cursor.execute(\"SELECT * FROM users WHERE name = '\" + DEFAULT_NAME + \"'\")\n"},
		{"placeholders", "app/db.py", "cursor.execute(f\"SELECT * FROM t WHERE id IN ({placeholders})\", ids)\n"},
		{"where fragment", "src/main/java/Svc.java", "TypedQuery<Long> q = em.createQuery(\"select count(u) from User u\" + where, Long.class);\n"},
		{"order column", "src/main/java/Svc.java", "String jpql = \"select o from Org o order by \" + column;\nem.createQuery(jpql).getResultList();\n"},
		{"tagged template", "server/jobs.ts", "const rows = await db.execute(sql`SELECT id FROM jobs WHERE status = ${status}`);\n"},
		{"never run", "app/report.py", "title = f\"SELECT report for {user}\"\nprint(title)\nlog(title)\n"},
		{"run far below", "app/db.py", "q = f\"SELECT * FROM t WHERE id = {i}\"\n" + strings.Repeat("x = 1\n", 30) + "cursor.execute(q)\n"},
		{"run with another name", "app/db.py", "q = f\"SELECT * FROM t WHERE id = {i}\"\ncursor.execute(other)\n"},
		{"class name", "src/main/java/Dao.java", "Query q = em.createQuery(\"SELECT c FROM \" + type.getName() + \" c\");\n"},
		{"xpath predicate", "server/api.ts", "const r = await db.query(x);\nconst m = index.find(`//document[@label='${label}']`);\n"},
		{"quoted compare, no raw query in file", "server/view.ts", "const s = `name = '${name}'`;\n"},
		{"comment", "app/db.py", "# cursor.execute(f\"SELECT * FROM t WHERE id = {i}\")\n"},
		{"query annotation", "src/main/java/Repo.java", "@Query(customerQuery + \"where rc.id = ?1\")\n"},
		{"test code", "tests/test_db.py", "cursor.execute(f\"SELECT * FROM t WHERE id = {i}\")\n"},
		{"seed script", "src/seed.ts", "await qr.query(`DELETE FROM \"${t}\" WHERE id = '${id}'`);\n"},
		{"migration", "db/migrations/0001.py", "op.execute(f\"UPDATE t SET a = 1 WHERE b = '{v}'\")\n"},
		{"minified", "public/x.min.js", "db.query(\"SELECT a FROM b WHERE c = '\" + d + \"'\")\n"},
		{"generic tagged template", "src/app/page.tsx", "const r = await db.execute(sql<number>`SELECT count(*) FROM c WHERE c.t = ${threadId}`);\n"},
		{"template value in the bind array", "src/contacts.service.ts", "return this.ds.query(\n  `SELECT * FROM contacts WHERE org = $1 AND email ILIKE $2`,\n  [orgId, `%${term}%`],\n);\n"},
		{"builder chain, not sql text", "src/actions/courses.ts", "return db.select().from(courses).where(like(courses.title, `%${search}%`));\n"},
		{"unsupported language", "x.scala", "conn.execute(\"SELECT * FROM t WHERE a = '\" + a + \"'\")\n"},
		{"test file by name", "app/test_db.py", "cursor.execute(f\"SELECT * FROM t WHERE id = {i}\")\n"},
		{"template shapes outside JS and Kotlin", "app/render.py", "t = \"name = '${name}'\"\ncursor.execute(q)\n"},
		{"commented builder call", "server/q.ts", "// qb.andWhere(`a.${f} = '${v}'`);\n"},
		{"constant in a raw template", "server/q.ts", "const r = sql.raw(`SELECT * FROM ${TABLE_NAME}`);\n"},
		{"closed call above", "server/q.ts", "db.query(x);\nconst s = \"SELECT a FROM b WHERE c = '\" + d + \"'\";\n"},
		{"used by a call that is not a query", "app/db.py", "msg = f\"SELECT * FROM t WHERE a = {x}\"\nlogger.info(msg)\n"},
		{"query call past the statement cap", "app/db.py", "q = build(f\"SELECT * FROM t WHERE a = {a}\",\n" + strings.Repeat("    1,\n", 10) + "    conn.execute(z))\n"},
		{"value after the statement's semicolon", "src/main/java/Svc.java", "String a = \"SELECT x FROM t WHERE id = 1\"; String b = c + \"x\"; db.query(a);\n"},
		{"int() of the value", "app/db.py", "cursor.execute(\"SELECT * FROM t WHERE a = \" + int(n))\n"},
		{"constant attribute", "app/db.py", "cursor.execute(\"SELECT * FROM \" + self.TABLE + \" WHERE a = 1\")\n"},
	}
	for _, c := range cases {
		if got := lines(c.path, c.src); len(got) != 0 {
			t.Errorf("%s: lines %v, want none", c.name, got)
		}
	}
}

func TestMessageNamesTheValue(t *testing.T) {
	fs := ScanFile("app/db.py", lexctx.LangPython, []byte("cursor.execute(f\"SELECT * FROM t WHERE a = '{username}'\")\n"))
	if len(fs) != 1 || !strings.Contains(fs[0].Message, "username") || fs[0].Metadata["cwe"] != "CWE-89" {
		t.Fatalf("got %+v", fs)
	}
}

func equal(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// SQL put together from constants only is a constant (#1467). Go's declarations say which
// names are.
func TestGoConstants(t *testing.T) {
	const head = "package a\n\nimport (\n\t\"context\"\n\t\"database/sql\"\n\t\"fmt\"\n)\n\n"
	const cols = "const cols = `SELECT id, name FROM projects`\n\n"
	get := func(params, before, text string) string {
		return "func get(ctx context.Context, db *sql.DB, id string" + params + ") *sql.Row {\n" + before + "\treturn db.QueryRowContext(ctx, " + text + ", id)\n}\n"
	}
	plain := get("", "", "cols+` WHERE id = ?`")
	for name, tc := range map[string]struct {
		files    []string // a.go, then others of its directory
		reported bool
	}{
		"above":                      {[]string{head + cols + plain}, false},
		"below":                      {[]string{head + plain + "\n" + cols}, false},
		"in another file":            {[]string{head + plain, "package a\n\n" + cols}, false},
		"with a type":                {[]string{head + "const cols string = \"x\"\n\n" + plain}, false},
		"from constants":             {[]string{head + "const (\n\ttable = \"projects\"\n\tcols = `SELECT id FROM ` + table\n)\n\n" + plain}, false},
		"in the function":            {[]string{head + get("", "\tconst cols = `SELECT id FROM t`\n", "cols+` WHERE id = ?`")}, false},
		"in Sprintf":                 {[]string{head + cols + get("", "", "fmt.Sprintf(\"SELECT %s FROM t WHERE id = ?\", cols)")}, false},
		"kept in a variable first":   {[]string{head + cols + get("", "\tq := cols + ` WHERE id = ?`\n", "q")}, false},
		"in a method":                {[]string{head + "type s struct{ db *sql.DB }\n\n" + cols + "func (r *s) get(id string) {\n\trow := r.db.QueryRow(cols+` WHERE id = ?`, id)\n\t_ = row\n}\n"}, false},
		"var":                        {[]string{head + "var cols = `x`\n\n" + plain}, true},
		"var that is assigned":       {[]string{head + "var cols = `x`\n\nfunc Set(s string) { cols = s }\n\n" + plain}, true},
		"var in another file":        {[]string{head + plain, "package a\n\nvar cols = `x`\n"}, true},
		"constant and variable":      {[]string{head + plain, "package a\n\n" + cols, "package a\n\nvar cols = `x`\n"}, true},
		"of another package":         {[]string{head + plain, "package b\n\n" + cols}, true},
		"nowhere":                    {[]string{head + plain}, true},
		"local variable":             {[]string{head + cols + get("", "\tcols := id\n", "cols+` WHERE id = ?`")}, true},
		"local var":                  {[]string{head + cols + get("", "\tvar cols = id\n", "cols+` WHERE id = ?`")}, true},
		"parameter":                  {[]string{head + cols + get(", cols string", "", "cols+` WHERE id = ?`")}, true},
		"range":                      {[]string{head + cols + "func all(db *sql.DB, cs []string) {\n\tfor _, cols := range cs {\n\t\tdb.Exec(cols + ` WHERE id = 1`)\n\t}\n}\n"}, true},
		"in a function value":        {[]string{head + cols + "var get = func(db *sql.DB, id string) {\n\tdb.QueryRow(cols+` WHERE id = ?`, id)\n}\n"}, false},
		"local in a function value":  {[]string{head + cols + "var get = func(db *sql.DB, id string) {\n\tcols := id\n\tdb.QueryRow(cols + ` WHERE id = 1`)\n}\n"}, true},
		"parameter of a value":       {[]string{head + cols + "var get = func(db *sql.DB, cols string) {\n\tdb.QueryRow(cols + ` WHERE id = 1`)\n}\n"}, true},
		"function in a value":        {[]string{head + cols + "var get = func(db *sql.DB, cols string) func() {\n\treturn func() { db.QueryRow(cols + ` WHERE id = 1`) }\n}\n"}, true},
		"function value in a map":    {[]string{head + cols + "var all = map[string]func(*sql.DB, string){\n\t\"a\": func(db *sql.DB, cols string) { db.QueryRow(cols + ` WHERE id = 1`) },\n}\n"}, true},
		"function value in a method": {[]string{head + cols + "func run(db *sql.DB) {\n\tf := func(cols string) { db.QueryRow(cols + ` WHERE id = 1`) }\n\tf(``)\n}\n"}, true},
		"type switch":                {[]string{head + cols + "func run(db *sql.DB, v any) {\n\tswitch cols := v.(type) {\n\tcase string:\n\t\tdb.QueryRow(cols + ` WHERE id = 1`)\n\t}\n}\n"}, true},
		"local constant, global var": {[]string{head + "var cols = `x`\n\n" + get("", "\t{\n\t\tconst cols = `y`\n\t\t_ = cols\n\t}\n", "cols+` WHERE id = ?`")}, true},
		// The rule names the value beside the quote only. The others count as well.
		"a value behind the constant": {[]string{head + cols + get("", "", "`SELECT x WHERE a = `+cols+id")}, true},
		"a value before the constant": {[]string{head + cols + get("", "", "id+cols+` WHERE id = ?`")}, true},
		"a call behind the constant":  {[]string{head + cols + get("", "", "cols+` WHERE id = `+quote(id)")}, true},
		"a value in Sprintf":          {[]string{head + cols + get("", "", "fmt.Sprintf(\"SELECT %s FROM t WHERE id = %s\", cols, id)")}, true},
		"Sprintf with a format value": {[]string{head + cols + get("", "", "fmt.Sprintf(id, cols)+cols+` WHERE id = ?`")}, true},
		"a file that does not parse":  {[]string{head + cols + plain + "func {\n"}, true},
		"a value on the next line":    {[]string{head + cols + get("", "", "cols+` WHERE id = ?`,\n\t\tid+cols")}, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			var artifacts []discovery.Artifact
			for i, content := range tc.files {
				file := string(rune('a'+i)) + ".go"
				abs := filepath.Join(dir, file)
				if err := os.WriteFile(abs, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				artifacts = append(artifacts, discovery.Artifact{Path: "store/" + file, AbsPath: abs})
			}
			fs, err := NewAnalyzer().ScanArtifacts(context.Background(), artifacts)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(fs.Findings()) > 0; got != tc.reported {
				t.Errorf("reported = %v, want %v", got, tc.reported)
			}
		})
	}
}

// The other languages say the same thing as Go's declarations: a name the file gives text
// and never anything else is a constant (#1467).
func TestConstantsOfOtherLanguages(t *testing.T) {
	const js = "src/repo.ts"
	const java = "src/main/java/Repo.java"
	const py = "app/db.py"
	cases := []struct {
		name, path, src string
		want            []int
	}{
		{"ts const above", js, "const cols = `SELECT id, name FROM projects`;\nconst rows = await db.query(cols + ` WHERE id = ?`, [id]);\n", nil},
		{"ts const below", js, "const rows = await db.query(cols + ` WHERE id = ?`, [id]);\nconst cols = `SELECT id, name FROM projects`;\n", nil},
		{"ts const with a type", js, "const cols: string = `SELECT id FROM projects`;\nconst rows = await db.query(cols + ` WHERE id = ?`, [id]);\n", nil},
		{"ts const from constants", js, "const table = `projects`;\nconst cols = `SELECT id FROM ` + table;\nconst rows = await db.query(cols + ` WHERE id = ?`, [id]);\n", nil},
		{"ts const in a template value", js, "const cols = `SELECT id FROM projects`;\nconst rows = await db.query(`${cols} WHERE id = ?`, [id]);\n", nil},
		{"java final", java, "static final String cols = \"SELECT id FROM projects\";\nResultSet rs = st.executeQuery(cols + \" WHERE id = ?\");\n", nil},
		{"kotlin const val", "src/Repo.kt", "const val projectColumns = \"SELECT id, name FROM projects\"\nval rows = conn.query(projectColumns + \" WHERE id = ?\")\n", nil},
		{"csharp const", "src/Repo.cs", "private const string Cols = \"SELECT id FROM projects\";\nvar rows = db.Query(Cols + \" WHERE id = ?\");\n", nil},
		{"csharp not const", "src/Repo.cs", "private string Cols = \"SELECT id FROM projects\";\nvar rows = db.Query(Cols + \" WHERE id = ?\");\n", []int{2}},
		{"python module constant", py, "project_columns = \"SELECT id, name FROM projects\"\nq = project_columns + \" WHERE id = %s\"\ncursor.execute(q, (i,))\n", nil},
		{"ruby constant", "app/models/user.rb", "Cols = \"SELECT id FROM projects\"\nUser.find_by_sql(\"#{Cols} WHERE id = 1\").where(x)\n", nil},
		{"ts let", js, "let cols = `SELECT id FROM projects`;\nconst rows = await db.query(cols + ` WHERE id = ?`, [id]);\n", []int{2}},
		{"ts let shadowing the const", js, "const cols = `SELECT id FROM projects`;\nfunction get(req) {\n  let cols = req.query.cols;\n  return db.query(cols + ` WHERE id = ?`, [req.id]);\n}\n", []int{4}},
		{"ts destructured shadow", js, "const cols = `SELECT id FROM projects`;\nconst { cols } = req.query;\nconst rows = await db.query(cols + ` WHERE id = ?`, [id]);\n", []int{3}},
		{"ts constant from a call", js, "const cols = build();\nconst rows = await db.query(cols + ` WHERE id = ?`, [id]);\n", []int{2}},
		{"ts value beside the constant", js, "const cols = `SELECT id FROM projects`;\nconst rows = await db.query(cols + ` WHERE id = ` + id, [id]);\n", []int{2}},
		{"java not final", java, "String cols = \"SELECT id FROM projects\";\nResultSet rs = st.executeQuery(cols + \" WHERE id = ?\");\n", []int{2}},
		{"java parameter", java, "static final String cols = \"SELECT id FROM projects\";\nvoid get(String cols) {\n\tst.executeQuery(cols + \" WHERE id = ?\");\n}\n", []int{3}},
		{"python constant reassigned", py, "project_columns = \"SELECT id FROM projects\"\nproject_columns = os.environ[\"COLS\"]\nq = project_columns + \" WHERE id = %s\"\ncursor.execute(q, (i,))\n", []int{4}},
		{"python parameter", py, "project_columns = \"SELECT id FROM projects\"\ndef get(project_columns):\n    q = project_columns + \" WHERE id = %s\"\n    cursor.execute(q, (i,))\n", []int{4}},
		{"ts const from constants below", js, "const cols = `SELECT id FROM ` + table;\nconst table = `projects`;\nconst rows = await db.query(cols + ` WHERE id = ?`, [id]);\n", nil},
		{"ts parameter shadows", js, "const cols = `SELECT id FROM projects`;\nfunction get(cols) { return db.query(cols + ` WHERE id = ?`, [id]); }\n", []int{2}},
		{"ts arrow parameter shadows", js, "const cols = `SELECT id FROM projects`;\nconst get = (cols) => { return db.query(cols + ` WHERE id = ?`, [id]); };\n", []int{2}},
		{"ts reassigned", js, "const cols = `SELECT id FROM projects`;\ncols = `SELECT id FROM other`;\nconst rows = await db.query(cols + ` WHERE id = ?`, [id]);\n", []int{3}},
		{"ts dynamic still reported", js, "const rows = await db.query(`SELECT id FROM projects WHERE id = '` + id + `'`);\n", []int{1}},
		{"java final below", java, "ResultSet rs = st.executeQuery(cols + \" WHERE id = ?\");\nstatic final String cols = \"SELECT id FROM projects\";\n", nil},
		{"java final from final", java, "static final String table = \"projects\";\nstatic final String cols = \"SELECT id FROM \" + table;\nResultSet rs = st.executeQuery(cols + \" WHERE id = ?\");\n", nil},
		{"java final from final below", java, "static final String cols = \"SELECT id FROM \" + table;\nstatic final String table = \"projects\";\nResultSet rs = st.executeQuery(cols + \" WHERE id = ?\");\n", nil},
		{"java local shadows", java, "static final String cols = \"SELECT id FROM projects\";\nvoid get() {\n\tString cols = \"SELECT id FROM other\";\n\tst.executeQuery(cols + \" WHERE id = ?\");\n}\n", []int{4}},
		{"java final from a call", java, "static final String cols = build(\"SELECT id FROM projects\");\nResultSet rs = st.executeQuery(cols + \" WHERE id = ?\");\n", []int{2}},
		{"java dynamic still reported", java, "void get() { st.executeQuery(\"SELECT id FROM projects WHERE id = '\" + id + \"'\"); }\n", []int{1}},
		{"kotlin val below", "src/Repo.kt", "val rows = conn.query(queryText + \" WHERE id = ?\")\nval queryText = \"SELECT id FROM projects\"\n", nil},
		{"kotlin val from val", "src/Repo.kt", "val baseText = \"SELECT id FROM projects\"\nval queryText = baseText\nval rows = conn.query(queryText + \" WHERE id = ?\")\n", nil},
		{"kotlin var", "src/Repo.kt", "var queryText = \"SELECT id FROM projects\"\nval rows = conn.query(queryText + \" WHERE id = ?\")\n", []int{2}},
		{"kotlin parameter shadows", "src/Repo.kt", "val queryText = \"SELECT id FROM projects\"\nfun get(queryText: String) { conn.query(queryText + \" WHERE id = ?\") }\n", []int{2}},
		{"kotlin local var shadows", "src/Repo.kt", "val queryText = \"SELECT id FROM projects\"\nfun get() {\n  var queryText = \"SELECT id FROM other\"\n  conn.query(queryText + \" WHERE id = ?\")\n}\n", []int{4}},
		{"kotlin val from a call", "src/Repo.kt", "val queryText = build(\"SELECT id FROM projects\")\nval rows = conn.query(queryText + \" WHERE id = ?\")\n", []int{2}},
		{"kotlin dynamic still reported", "src/Repo.kt", "fun get() { conn.query(\"SELECT id FROM projects WHERE id = '\" + id + \"'\") }\n", []int{1}},
		{"csharp const below", "src/Repo.cs", "var rows = db.Query(queryText + \" WHERE id = ?\");\nconst string queryText = \"SELECT id FROM projects\";\n", nil},
		{"csharp const from const", "src/Repo.cs", "const string baseText = \"SELECT id FROM projects\";\nconst string queryText = baseText;\nvar rows = db.Query(queryText + \" WHERE id = ?\");\n", nil},
		{"csharp parameter shadows", "src/Repo.cs", "const string queryText = \"SELECT id FROM projects\";\nvoid Get(string queryText) { db.Query(queryText + \" WHERE id = ?\"); }\n", []int{2}},
		{"csharp local shadows", "src/Repo.cs", "const string queryText = \"SELECT id FROM projects\";\nvoid Get() {\n  string queryText = \"SELECT id FROM other\";\n  db.Query(queryText + \" WHERE id = ?\");\n}\n", []int{4}},
		{"csharp const from a call", "src/Repo.cs", "const string queryText = Build(\"SELECT id FROM projects\");\nvar rows = db.Query(queryText + \" WHERE id = ?\");\n", []int{2}},
		{"csharp dynamic still reported", "src/Repo.cs", "void Get() { db.Query(\"SELECT id FROM projects WHERE id = '\" + id + \"'\"); }\n", []int{1}},
		{"python constant below", py, "cursor.execute(queryText + \" WHERE id = ?\")\nqueryText = \"SELECT id FROM projects\"\n", nil},
		{"python constant from constant", py, "baseText = \"SELECT id FROM projects\"\nqueryText = baseText\ncursor.execute(queryText + \" WHERE id = ?\")\n", nil},
		{"python constant from constant below", py, "queryText = baseText\nbaseText = \"SELECT id FROM projects\"\ncursor.execute(queryText + \" WHERE id = ?\")\n", nil},
		{"python local reassignment", py, "queryText = \"SELECT id FROM projects\"\ndef get():\n    queryText = \"SELECT id FROM other\"\n    cursor.execute(queryText + \" WHERE id = ?\")\n", []int{4}},
		{"python constant from a call", py, "queryText = build(\"SELECT id FROM projects\")\ncursor.execute(queryText + \" WHERE id = ?\")\n", []int{2}},
		{"python dynamic still reported", py, "cursor.execute(\"SELECT id FROM projects WHERE id = '\" + user_id + \"'\")\n", []int{1}},
		{"php const above", "src/repo.php", "const queryText = \"SELECT id FROM projects\";\n$r = $pdo->query(queryText . \" WHERE id = ?\");\n", nil},
		{"php const below", "src/repo.php", "$r = $pdo->query(queryText . \" WHERE id = ?\");\nconst queryText = \"SELECT id FROM projects\";\n", nil},
		{"php const from const", "src/repo.php", "const baseText = \"SELECT id FROM projects\";\nconst queryText = baseText;\n$r = $pdo->query(queryText . \" WHERE id = ?\");\n", nil},
		{"php const from const below", "src/repo.php", "const queryText = baseText;\nconst baseText = \"SELECT id FROM projects\";\n$r = $pdo->query(queryText . \" WHERE id = ?\");\n", nil},
		{"php const from a call", "src/repo.php", "const queryText = build(\"SELECT id FROM projects\");\n$r = $pdo->query(queryText . \" WHERE id = ?\");\n", []int{2}},
		{"php dynamic still reported", "src/repo.php", "$r = $pdo->query(\"SELECT id FROM projects WHERE id = '\" . $id . \"'\");\n", []int{1}},
		{"ruby constant below", "app/models/user.rb", "User.find_by_sql(QUERY_TEXT + \" WHERE id = ?\").where(x)\nQUERY_TEXT = \"SELECT id FROM projects\"\n", nil},
		{"ruby constant from constant", "app/models/user.rb", "BASE_TEXT = \"SELECT id FROM projects\"\nQUERY_TEXT = BASE_TEXT\nUser.find_by_sql(QUERY_TEXT + \" WHERE id = ?\").where(x)\n", nil},
		{"ruby dynamic still reported", "app/models/user.rb", "User.find_by_sql(\"SELECT id FROM projects WHERE id = '\" + id.to_s + \"'\").where(x)\n", []int{1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := lines(c.path, c.src); !equal(got, c.want) {
				t.Errorf("lines %v, want %v", got, c.want)
			}
		})
	}
}

// A constant of a test file is not there when the program runs.
func TestGoConstantsOfTestFiles(t *testing.T) {
	var p goPackages
	abs := filepath.Join(t.TempDir(), "x.go")
	if err := os.WriteFile(abs, []byte("package a\n\nconst cols = `x`\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.add("store/a_test.go", abs)
	if got := p.of("store/a.go", "a"); len(got) != 0 {
		t.Errorf("names %v, want none", got)
	}
	p.add("other/gone.go", abs+".gone")
	p.add("other/b.go", abs)
	if got := p.of("store/c.go", "a"); len(got) != 0 {
		t.Errorf("names of another directory: %v", got)
	}
	if got := p.of("other/c.go", "a"); !got["cols"] {
		t.Errorf("names %v, want cols", got)
	}
}

// A name the parser doesn't see joined on these lines has no answer, wherever else it is.
func TestGoConstantsWithoutAnAnswer(t *testing.T) {
	c := newGoConstants([]byte("package a\n\nconst cols = `x`\n\nvar q = cols + `y`\n"), func(string) goNames { return nil })
	for lines, want := range map[[2]int]bool{{5, 5}: true, {1, 9}: true, {1, 4}: false, {6, 9}: false} {
		if got := c.only([]string{"cols"}, lines[0], lines[1]); got != want {
			t.Errorf("lines %v: %v, want %v", lines, got, want)
		}
	}
	if c.only([]string{"cols", "other"}, 5, 5) {
		t.Error("an unknown name counts as constant")
	}
}
