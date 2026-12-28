package sqltext

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/internal/testenv"
)

// A call that runs a query binds what follows the SQL text (#1562).
func TestBoundValues(t *testing.T) {
	for _, tc := range []struct {
		path, src string
		reported  bool
	}{
		{"a.py", `conn.execute("INSERT INTO t (id, s) " "VALUES (?,?)", (f"order_{n}", s))`, false},
		{"a.py", `conn.execute("SELECT a FROM t WHERE b LIKE ?", ["%" + b + "%"])`, false},
		{"a.py", "conn.execute(\"\"\"SELECT a, b\n FROM t WHERE x = ?\"\"\", (f\"o_{n}\",))", false},
		{"a.py", `conn.execute(f"INSERT INTO t (id, {n}) " "VALUES (?,?)", (n, s))`, true},
		{"a.py", `conn.execute("INSERT INTO t (id) " f"VALUES ({n})", (s,))`, true},
		{"a.py", `conn.execute("SELECT %s FROM t WHERE a = ?" % n, (s,))`, true},
		// What the text holds here is not for this file to say, so nothing is left out.
		{"a.py", `conn.execute(f"SELECT {'a' if c else n} FROM t WHERE b = ?", (f"{s}",))`, true},
		{"a.js", "db.query(`SELECT ${c ? n : 'b'} FROM t WHERE d = ?`, [`${s}`]);", true},
		{"a.py", `conn.execute(f"SELECT {(FIXED)}, {n} FROM t", (s,))`, true},
		{"a.py", `conn.execute(f"SELECT {TABLE}.a FROM t WHERE b = ?", (f"{s}",))`, false},
		{"a.py", `conn.execute("SELECT '{x if c else n}' FROM t")`, false},
		// The text goes on behind the call, or around it.
		{"a.py", `conn.execute(queries.get("SELECT a FROM t", fallback) + " ORDER BY " + n)`, true},
		{"a.py", `conn.execute(fill(queries.get("SELECT a FROM t", fallback), "x" + n))`, true},
		{"a.py", `q = queries.get("SELECT a FROM t", fallback) + " ORDER BY " + n`, true},
		{"a.py", `q = queries.get("SELECT a FROM t", base + " ORDER BY " + n)`, true},
		{"a.py", `q = queries.get("SELECT a FROM t", fallback).strip() + " ORDER BY " + n`, true},
		{"a.js", `db.whereRaw("id IN (SELECT id FROM t WHERE b = ?)", [b]).orderByRaw("name " + other);`, true},
		{"a.js", `q = (db.query("SELECT a FROM t WHERE b = ?", [b])) + " ORDER BY " + n;`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE b = ?", [build("SELECT c FROM u WHERE d = " + n)]);`, true},
		{"a.js", "db.query(`INSERT INTO logs (message) VALUES (?)`, [\"SELECT a FROM t WHERE b = \" + n]);", false},
		{"a.js", `db.query("INSERT INTO logs (message) VALUES (?)", ["SELECT a FROM t WHERE b = " + n]);`, true}, // as good as run
		{"a.py", `conn.execute("SELECT a FROM t WHERE b LIKE ?", ("%" + b.lower() + "%",))`, false},
		{"a.py", `conn.execute(query_db.get("SELECT a FROM t", base + " ORDER BY " + n))`, true},
		{"a.py", `conn.execute(db.get("SELECT a FROM t", base + " ORDER BY " + n))`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE b LIKE :b", {b: "%" + b});`, false},
		{"a.py", `conn.execute(text("SELECT a FROM t WHERE b LIKE :b"), {"b": "%" + b + "%"})`, false},
		{"a.go", "package a\n\nfunc f(db *sql.DB, n string) {\n\tdb.QueryContext(context.WithValue(ctx, key, \"SELECT a FROM t WHERE b = ?\"), \"SELECT a FROM t WHERE id = \"+n)\n}\n", true},
		{"a.kt", `db.query("(SELECT a FROM t WHERE b = ?)", columns, "id = " + n, args, null, null, null)`, true},
		{"a.py", `conn.execute(queries.get("SELECT a FROM t WHERE b = ?", ["x " + n])[0])`, true},
		{"a.py", `conn.execute("INSERT INTO logs VALUES (?)", (conn.execute(base + " ORDER BY " + n).fetchone()[0],))`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE b LIKE ?", ["%" + b], (err, rows) => done(rows));`, false},
		{"a.js", `db.query("SELECT a FROM t WHERE b LIKE ?", ["%" + b], "x" + n);`, true},
		{"A.java", `jdbc.queryForList("SELECT a FROM t WHERE b LIKE ? AND c = ?", "%" + b + "%", c);`, false},
		{"A.java", `jdbc.queryForList("SELECT a FROM t WHERE b LIKE ?", new Object[]{"%" + b + "%"});`, false},
		{"a.go", "package a\n\nfunc f(db *sql.DB, b string) {\n\tdb.Query(\"SELECT a FROM t WHERE b LIKE $1 OR c LIKE $1\", \"%\"+b+\"%\")\n}\n", false},
		{"a.py", `conn.execute(fill("SELECT a FROM t WHERE b = ?"), "x" + n)`, true},
		{"a.js", `db.query("SELECT a FROM t", [base + " " + n]);`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE c = ? AND b = " + M.query(A, ["x" + n]));`, true},
		{"a.py", "conn.execute(\"SELECT a FROM t WHERE b = ?\"  # one, two\n + \" \" + n)", true},
		{"a.js", `db.query("SELECT a FROM t WHERE b = ?" /* a, b */ + " " + n);`, true},
		{"a.kt", `db.query("(SELECT a FROM t WHERE b IN (?,?,?,?,?,?))", null, "id = " + n, args, null, null, null)`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE b = ? AND c = ?", params, () => db.run(base + " ORDER BY " + n));`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE b = ?", rows => go(base + " ORDER BY " + n));`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE b = ?", [db.run(base + " ORDER BY " + n)]);`, true},
		{"a.go", "package a\n\nfunc f(db *sql.DB, n string) {\n\tdb.QueryContext(context.WithValue(ctx, key, \"SELECT a FROM t WHERE b = ?\"), (base + \" ORDER BY \" + n), b)\n}\n", true},
		{"a.kt", `db.query("(SELECT a FROM t WHERE b IN (?,?,?,?,?,?))", columns, "id = " + n, args, groupBy, having, orderBy)`, true},
		{"a.py", `conn.execute("INSERT INTO logs VALUES (?)", (conn.executescript(base + " ORDER BY " + n).rowcount,))`, true},
		{"a.py", `conn.execute("SELECT a FROM t WHERE b = ?", (build(base + " ORDER BY " + n),))`, true},
		{"a.py", `conn.execute("""
			SELECT a FROM t WHERE b LIKE ?""", ("%" + str(b).lower() + "%",))`, false},
		{"a.kt", `db.query("t", null, "id IN (SELECT id FROM u WHERE b IN (?,?,?,?))", args, null, null, "name " + other)`, true},
		{"a.kt", `db.query(t, cols, "id IN (SELECT id FROM u WHERE b IN (?,?,?,?))", args, null, null, "name " + other)`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE b = ?", [db.run?.(base + " ORDER BY " + n)]);`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE b = ?", [db["run"](base + " ORDER BY " + n)]);`, true},
		{"a.js", "db.query(\"SELECT a FROM t WHERE b = ?\", [db.run`${base + \" ORDER BY \" + n}`]);", true},
		{"a.js", "db.query(\"SELECT a FROM t WHERE b = ?\", [`a${db.run`${base + \" ORDER BY \" + n}`}`]);", true},
		{"a.js", "db.query(\"SELECT a FROM t WHERE b = ? AND c = ?\", [`%${n + \"a\"}%`, `${m + \"b\"}-c`]);", false},
		{"a.rb", `db.execute("SELECT a FROM t WHERE b = ?", [db.run base + " ORDER BY " + n])`, true},
		{"a.rb", `db.execute("SELECT a FROM t WHERE b = ?", [if c then 1 else db.run base + " ORDER BY " + n end])`, true},
		{"a.rb", `db.execute("SELECT a FROM t WHERE b = ?", [db.run "a ORDER BY " + n])`, true},
		{"a.py", `cur.execute("SELECT a FROM t WHERE b = %s", ("x" + n if n else "a" + m,))`, false},
		{"a.kt", `db.query("t JOIN (SELECT id FROM u WHERE b IN (?,?,?,?,?,?)) AS x ON t.id=x.id", null, "id = " + n, args, null, null, null)`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE b = ?", [db.run/* c */(base + " ORDER BY " + n)]);`, true},
		{"a.js", "db.query(\"SELECT a FROM t WHERE b = ?\", [db.run // c\n(base + \" ORDER BY \" + n)]);", true},
		{"a.py", `cur.execute("SELECT a FROM t WHERE b LIKE %s", ("https://" + n + "#a",))`, false},
		{"a.rb", `db.execute("SELECT a FROM t WHERE b = ?", ["#{db.run base + ' ORDER BY ' + n}"])`, true},
		{"a.rb", `db.execute("SELECT a FROM t WHERE b = ?", ["#{db.run "#{base} ORDER BY " + n}"])`, true},
		{"a.rb", `db.execute("SELECT a FROM t WHERE b = ?", ["%#{n + "a"}%"])`, false},
		{"a.ts", `db.query("SELECT a FROM t WHERE b = ?", [db.query<Array<Row>>(base + " ORDER BY " + n).length]);`, true},
		{"a.rb", `db.execute("SELECT a FROM t WHERE b = ?", [db.run"a ORDER BY " + n])`, true},
		{"a.py", `cur.execute("SELECT a FROM t WHERE b = %s", [f"{n}" + "a"])`, false},
		{"a.py", `conn.execute(queries.get("SELECT a FROM t WHERE b = ?", fallback), [base + " ORDER BY " + n][0])`, true},
		{"a.go", "package a\n\nfunc f(db *sql.DB, n string) {\n\tdb.QueryContext(context.WithValue(ctx, key, \"SELECT a FROM t WHERE b = ?\"), []string{base + \" ORDER BY \" + n}[0], b)\n}\n", true},
		{"a.ts", `db.query("SELECT a FROM t WHERE b = ?", [db.run!(base + " ORDER BY " + n)])`, true},
		{"a.py", `conn.execute(query("SELECT a FROM t ORDER BY %s", "col_" + n))`, true},
		{"a.py", `conn.execute(builder.query("SELECT a FROM t ORDER BY %s", "col_" + n))`, true},
		{"a.py", `conn.executescript(builder.query("SELECT a FROM t ORDER BY %s", "col_" + n))`, true},
		{"a.js", `conn.run(() => { return b.query("SELECT a FROM t ORDER BY ?", "col_" + n); });`, true},
		{"a.js", `conn.run({ q: b.query("SELECT a FROM t ORDER BY ?", "col_" + n) });`, true},
		{"a.py", `run[0](b.query("SELECT a FROM t ORDER BY %s", "col_" + n))`, true},
		{"a.py", `rows = list(db.execute("SELECT a FROM t WHERE b = %s", ("x_" + n,)))`, false},
		{"a.py", `rows = my.list(db.execute("SELECT a FROM t WHERE b = %s", ("x_" + n,)))`, true},
		{"a.py", `rows = f(x), (db.execute("SELECT a FROM t WHERE b = %s", ("x_" + n,)))`, false},
		{"a.js", `const [a] = await Promise.all([db.query("SELECT a FROM t WHERE b = ?", ["x_" + n])])`, false},
		{"a.js", `if ((await db.query("SELECT a FROM t WHERE b = ?", ["x_" + n])).length) {}`, false},
		{"a.js", `db.query("SELECT a FROM t ORDER BY ?", [{toSqlString: () => "col_" + n}])`, true},
		{"a.rb", `db.query("SELECT a FROM t WHERE b = :b", {"b" => "%" + n})`, false},
		{"a.kt", `db.query("(SELECT a FROM t)", null, "id = " + n, null, null, null, null)`, true},
		{"a.kt", `db.query("(SELECT a FROM t WHERE b = ?)", null, "id = " + n, null, null, null, null)`, true},
		{"a.py", `conn.execute(queries.get("SELECT a FROM t", ["SELECT a FROM t WHERE id = " + n])[0])`, true},
		{"a.js", `db.query("SELECT a FROM t", () => db.query(base + " " + n));`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE b = ?", [b], () => db.query(base + " " + n));`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE b = ?", [b], function () { db.query(base + " " + n); });`, true},
		{"a.py", `conn.execute("SELECT a FROM t WHERE b LIKE %s", ("%" + b,))`, false},
		{"a.py", `conn.execute("SELECT a FROM t WHERE b LIKE %(b)s", {"b": "%" + b})`, false},
		{"a.js", `db.query("?", "SELECT a FROM t", "x" + n);`, true},
		{"a.js", `Promise.all([db.query("SELECT a FROM t WHERE b LIKE ?", ["%" + b])]).then(done);`, false},
		{"a.go", "package a\n\nfunc f(db *sql.DB, b string) {\n\tif err := db.QueryRow(\"SELECT a FROM t WHERE b LIKE ?\", \"%\"+b).Scan(&x); err != nil {\n\t}\n}\n", false},
		{"a.py", `rows = list(conn.execute("SELECT a FROM t WHERE b LIKE ?", ("%" + b,)).fetchall())`, false},
		{"a.js", `app.use(() => { db.query("SELECT a FROM t WHERE b LIKE ?", ["%" + b]); });`, false},
		{"a.js", `db.query("SELECT a FROM t WHERE b = " + M.query(A, "x" + n));`, true},
		{"a.js", `db.query("SELECT a FROM t WHERE c = " + /* a, b */ "x" + n, [s]);`, true},
		{"a.py", `x = [conn.execute("SELECT a FROM t", (f"{y}",)), conn.execute(f"SELECT {z} FROM u")]`, true},
		{"a.py", `conn.execute(" ".join(["SELECT a FROM t WHERE b =", f"{n}"]))`, true},
		{"a.py", "conn.execute(\"SELECT a FROM t \"  # one, two\n f\"WHERE b = {n}\", (s,))", true},
		{"a.js", `db.query("SELECT a FROM t WHERE b LIKE ?", ["%" + b + "%"]);`, false},
		{"a.js", `db.query("SELECT a FROM t WHERE b = ?" + c, [b]);`, true},
		{"a.py", `conn.execute(f"SELECT {d["a, b"]}, {n} FROM t", (s,))`, true}, // Python 3.12
		{"a.js", `db.query("SELECT a FROM t", () => db.query("SELECT b FROM u WHERE id = " + n));`, true},
		{"a.go", "package a\n\nfunc f(db *sql.DB, b string) {\n\tdb.Query(ctx, \"SELECT a FROM t WHERE b LIKE $1\", \"%\"+b+\"%\")\n}\n", false},
		{"a.go", "package a\n\nfunc f(db *sql.DB, b string) {\n\tdb.Query(fmt.Sprintf(\"SELECT a, %s FROM t WHERE b = ?\", b), b)\n}\n", true},
		{"A.java", `jdbc.queryForList("SELECT a FROM t WHERE b LIKE ?", "%" + b + "%");`, false},
		{"A.java", `jdbc.queryForList(String.format("SELECT %s FROM t WHERE b = ?", c), "%" + b);`, true},
		{"a.js", `db.run("SELECT a FROM t WHERE b = " + M.get(A, 1) + "x" + n);`, true},
		// Far back in the call the text is a part of a query, and what follows may be too.
		{"A.kt", `db.query("t", null, "WHERE a = 1", null, null, "name " + other)`, true},
		{"a.php", `$db->query("SELECT a FROM t WHERE b = ?", ["%" . $b]);`, false},
		{"a.rb", `db.execute("SELECT a FROM t WHERE b = ?", "%" + b)`, false},
		{"a.rb", `rows = db.execute("SELECT a FROM t WHERE b = ?", "%" + b) if b`, false},
		{"a.rb", `return db.execute("SELECT a FROM t WHERE b = ?", "%" + b)`, false},
		{"a.py", `conn.execute("SELECT a FROM t WHERE b = ?", (执行(base + " ORDER BY " + n),))`, true},
		{"a.py", `conn.execute("SELECT a FROM t WHERE b = ?", ("größe" + b,))`, false},
		{"a.rb", `conn.execute("SELECT a FROM t WHERE b = ?", 执行 + " " + b)`, true},
		{"a.rb", `db.执行 builder.query("SELECT a FROM t ORDER BY %s", "col_" + n)`, true},
		{"a.rb", `db.execute builder.query("SELECT a FROM t ORDER BY %s", "col_" + n)`, true},
		{"a.js", `const rows = await db.query("SELECT a FROM t WHERE b = ?", "%" + b);`, false},
		{"A.cs", `db.Query("SELECT a FROM t WHERE b = @b", "%" + b);`, false},
	} {
		if got := len(lines(tc.path, tc.src+"\n")) > 0; got != tc.reported {
			t.Errorf("%s: %s\nreported = %v, want %v", tc.path, tc.src, got, tc.reported)
		}
	}
}

// A text full of places is read once.
func TestManyPlaces(t *testing.T) {
	testenv.Linear(t, 20000, func(n int) func() {
		stmt := `db.query("SELECT a FROM t WHERE b IN (` + strings.Repeat("?,", n) + `?)", x + "a");`
		return func() { sqlArgument(stmt) }
	})
}

// Without its end, a call says nothing about what comes after the text.
func TestCallWithoutAnEnd(t *testing.T) {
	for _, stmt := range []string{`db.query("SELECT a FROM t WHERE b = ?", b +`, `db.query("SELECT a FROM t WHERE b = ?", [b +`} {
		if got := sqlArgument(stmt); got != stmt {
			t.Errorf("cut to %q", got)
		}
	}
}
