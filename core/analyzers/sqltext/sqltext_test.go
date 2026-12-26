package sqltext

import (
	"strings"
	"testing"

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
		{"go const plus literal", "internal/store/store.go",
			"package store\n\nconst projectColumns = \"id, name\"\n\nfunc (s *Store) Get(ctx context.Context, id int) error {\n\treturn s.db.QueryRowContext(ctx, projectColumns+` WHERE id = ?`, id).Scan()\n}\n", []int{}},
		{"go const plus literal, const in another file", "internal/store/store.go",
			"package store\n\nfunc (s *Store) Get(ctx context.Context, id int) error {\n\treturn s.db.QueryRowContext(ctx, projectColumns+` WHERE id = ?`, id).Scan()\n}\n", []int{4}},
		{"go var plus literal", "internal/store/store.go",
			"package store\n\nfunc (s *Store) Get(ctx context.Context, id int) error {\n\tqueryText := \"SELECT id, name FROM t\"\n\treturn s.db.QueryRowContext(ctx, queryText+` WHERE id = ?`, id).Scan()\n}\n", []int{5}},
		{"go param plus literal", "internal/store/store.go",
			"package store\n\nfunc (s *Store) Get(ctx context.Context, queryText string, id int) error {\n\treturn s.db.QueryRowContext(ctx, queryText+` WHERE id = ?`, id).Scan()\n}\n", []int{4}},
		{"python psycopg percent tuple", "app/db.py",
			"cursor.execute(\"SELECT * FROM users WHERE id = %s\" % (user_id,))\n", []int{1}},
		{"python psycopg parameterized tuple", "app/db.py",
			"cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))\n", []int{}},
		{"python percent with a single value", "app/db.py",
			"cursor.execute(\"SELECT * FROM users WHERE id = %s\" % user_id)\n", []int{1}},
		{"python format placeholder", "app/db.py",
			"cursor.execute(\"SELECT * FROM users WHERE id = %s\".format(user_id))\n", []int{1}},
		{"python concat of a str() value", "app/db.py",
			"cursor.execute(\"SELECT * FROM users WHERE id = \" + str(user_id))\n", []int{1}},
		{"python const plus literal", "app/db.py",
			"BASE = \"SELECT * FROM users\"\ncursor.execute(BASE + \" WHERE id = %s\", (user_id,))\n", []int{}},
		{"python var plus literal", "app/db.py",
			"queryText = \"SELECT * FROM users\"\ncursor.execute(queryText + \" WHERE id = %s\", (user_id,))\n", []int{2}},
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
