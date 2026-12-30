package sqltext

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// A choice between texts that stand in the code is no value (#1633), if the database gets the
// text as it is.
func TestFixedPartsInJavaScript(t *testing.T) {
	const zone = "const zone = (type) => {\n  if (type === 'timestamp') {\n    return \" AT TIME ZONE 'UTC'\";\n  }\n  return '';\n};\n"
	for _, c := range []struct {
		name, body string
		reported   bool
	}{
		{"a choice", "  await knex.raw(`CREATE ${on ? 'UNIQUE ' : ''}INDEX ON ?? (??)`, [name]);", false},
		{"by a property", "  await knex.raw(`CREATE ${on.unique === name ? 'UNIQUE ' : ''}INDEX ON ?? (??)`, [name]);", false},
		{"in brackets and one in the other", "  await knex.raw(`CREATE ${on ? ('UNIQUE ') : name ? 'B ' : ''}INDEX ON ??`, [name]);", false},
		{"with texts put together", "  await knex.raw(`CREATE ${on ? 'UNI' + 'QUE ' : `a`}INDEX ON ??`, [name]);", false},
		{"in a const", "  const table = on ? 'old_orders' : 'orders';\n  return db.all(`SELECT id FROM ${table} WHERE shop = ?`, [name]);", false},
		{"in a const of two functions", "  const table = on ? 'old_orders' : 'orders';\n  return db.all(`SELECT id FROM ${table} WHERE shop = ?`, [name]);\n}\nfunction g() {\n  const table = 'a';\n  return table;", false},
		{"joined with +", "  const table = on ? 'old_orders' : 'orders';\n  return db.all('SELECT id FROM ' + table + ' WHERE shop = ?', [name]);", false},
		{"behind a condition", "  return on && name !== '' && db.all(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = ?`, [name]);", true},
		{"by a small function", "  return knex.raw(`EXTRACT(YEAR FROM ??.??${zone(name)})`, [name]);\n}\n" + zone + "{", false},
		{"by a function of one line", "  return knex.raw(`EXTRACT(YEAR FROM ??.??${dir(name)})`, [name]);\n}\nconst dir = (a) => (a ? 'x' : 'y');\n{", false},

		{"a value on one side", "  await knex.raw(`CREATE ${on ? name : ''}INDEX ON ?? (??)`, [name]);", true},
		{"and on the other", "  await knex.raw(`CREATE ${on ? 'UNIQUE ' : name}INDEX ON ?? (??)`, [name]);", true},
		{"a value in one of the texts", "  await knex.raw(`CREATE ${on ? `UNIQUE ${name}` : ''}INDEX ON ?? (??)`, [name]);", true},
		{"a value beside it", "  await knex.raw(`CREATE ${on ? 'UNIQUE ' : ''}INDEX ON ${name}`);", true},
		{"or another one", "  await knex.raw(`CREATE ${on || name}INDEX ON ?? ${on ? 'a' : 'b'}`);", true},
		{"a let", "  let table = on ? 'old_orders' : 'orders';\n  table = name;\n  return db.all(`SELECT id FROM ${table} WHERE shop = ?`);", true},
		{"a var", "  var table = 'orders';\n  return db.all(`SELECT id FROM ${table} WHERE shop = ?`);", true},
		{"a parameter", "  return db.all(`SELECT id FROM ${name} WHERE shop = ?`);", true},
		{"a parameter of the same name", "  const table = 'a';\n  return rows.map((table) => db.all(`SELECT id FROM ${table} WHERE shop = ?`));", true},
		{"spelled another way", "  const table = 'a';\n  return rows.map((t\\u0061ble) => db.all(`SELECT id FROM ${table} WHERE shop = ?`));", true},
		{"and in brackets of its own", "  const table = 'a';\n  return rows.map(({ table }) => db.all(`SELECT id FROM ${table} WHERE shop = ?`));", true},
		{"of a loop", "  const table = 'a';\n  for (const table of rows) {\n    db.all(`SELECT id FROM ${table} WHERE shop = ?`);\n  }", true},
		{"taken apart", "  const { table } = on;\n  return db.all(`SELECT id FROM ${table} WHERE shop = ?`);", true},
		{"a const with a value", "  const table = on ? name : 'orders';\n  return db.all(`SELECT id FROM ${table} WHERE shop = ?`);", true},
		{"a const of another function", "  return db.all(`SELECT id FROM ${table} WHERE shop = ?`);\n}\nfunction g() {\n  const table = 'a';\n  return table;", true},
		{"a const of a block", "  if (on) {\n    const table = 'a';\n    log(table);\n  }\n  return db.all(`SELECT id FROM ${table} WHERE shop = ?`);", true},
		{"a function that gives its argument back", "  return knex.raw(`EXTRACT(YEAR FROM ??.??${zone(name)})`);\n}\nconst zone = (a) => {\n  if (!a) {\n    return '';\n  }\n  return a;\n};\n{", true},
		{"what a with may hide", "  const table = 'a';\n  with (on) {\n    return db.all(`SELECT id FROM ${table} WHERE shop = ?`);\n  }", true},
		{"a function that is not known", "  return knex.raw(`EXTRACT(YEAR FROM ??.??${zone(name)})`);", true},
		{"a function set again", "  return knex.raw(`EXTRACT(YEAR FROM ??.??${zone(name)})`);\n}\nlet zone = () => 'a';\nzone = (a) => a;\n{", true},
		{"a method of the same name", "  return knex.raw(`EXTRACT(YEAR FROM ??.??${on.zone(name)})`);\n}\n" + zone + "{", true},

		{"in a text that begins further up", "  await db.query(`SELECT id\n    FROM t WHERE a = '${name}'`); await db.query(`SELECT name FROM t WHERE ${on ? 'a' : 'b'} = 1`);", true},
		{"in quotes, filled by something else", "  await db.query(\"SELECT id FROM t WHERE a = '${name}'\");", true},
		{"a function that is no method", "  await query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`, name);", true},
		{"a method that may do anything", "  await on.run(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`, name);", true},
		{"beside another query that holds the word", "  await db.query(on || `SELECT id FROM t WHERE a = '${name}'`); await db.query(`SELECT name FROM t WHERE ${on ? 'a' : 'b'} = 1`);", true},
		{"and behind it, in quotes", "  await db.query(`SELECT name FROM t WHERE ${on ? 'a' : 'b'} = 1`); await db.query(\"SELECT id FROM t WHERE a = '${name}'\");", true},
		{"within a text that begins further up", "  log('rows ' +\n    await db.query('SELECT id FROM t WHERE a = ' + name)); await db.query(`SELECT name FROM t WHERE ${on ? 'a' : 'b'} = 1`);", true},
		{"and alone", "  log('rows ' +\n    await db.query('SELECT id FROM t WHERE a = ' + name));", true},
		{"in a line that is not finished", "  await db.query('SELECT id FROM t WHERE a = ' + name + );", true},
		{"and in one with a slip", "  await db.query('SELECT id FROM t WHERE a = ' + name name);", true},
		{"in the condition of a choice", "  await db.query(`SELECT id FROM t WHERE ${(await db.get(`SELECT id FROM t WHERE a = '${name}'`)) ? 'a' : 'b'} = 1`);", true},
		{"and put together with +", "  await db.query(`SELECT id FROM t WHERE ${(await db.get('SELECT id FROM t WHERE a = ' + name)) ? 'a' : 'b'} = 1`);", true},
		{"and in quotes there", "  await db.query(`SELECT id FROM t WHERE ${(await db.get(\"SELECT id FROM t WHERE a = '${name}'\")) ? 'a' : 'b'} = 1`);", true},
		{"given to a small function", "  await db.query(`SELECT id FROM t WHERE ${dir(await db.get(`SELECT id FROM t WHERE a = '${name}'`))} = 1`);\n}\nconst dir = (a) => (a ? 'x' : 'y');\n{", true},
		{"filled by format, beside a text with its letters", "  const id = name;\n  await db.query('SELECT a FROM t WHERE a = {}'.format(id)); await db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`);", true},
		{"behind it", "  const id = name;\n  await db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`); await db.query('SELECT a FROM t WHERE a = {}'.format(id));", true},
		{"another query from a variable", "  await db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`); await db.query(name);", true},
		{"another query of the code", "  await db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`); await db.query('SELECT 1');", false},
		{"put into a part of a query", "  const id = name;\n  t.whereRaw('SELECT a FROM t WHERE a = {}'.format(id)); await db.query(`SELECT a FROM t WHERE ${id ? 'a' : 'b'} = 1`);", true},
		{"beside another field of the same thing", "  log(on.kind); await db.query(`SELECT id FROM t WHERE ${on.unique ? 'a' : 'b'} = 1`);", false},
		{"in the condition, by a method", "  await db.query(`SELECT id FROM t WHERE ${await db.get('SELECT a FROM t WHERE a = X'.replace('X', name)) ? 'a' : 'b'} = 1`);", true},
		{"behind it, by another method", "  await db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`); await db.run('SELECT a FROM t WHERE a = {}'.format(name));", true},
		{"before it, by another method", "  await db.run('SELECT a FROM t WHERE a = {}'.format(name)); await db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`);", true},
		{"a part in quotes before it", "  t.where(\"a = '${on}'\"); await db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`);", true},
		{"a part in quotes behind it", "  await db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`); t.where(\"a = '${on}'\");", true},
		{"a part put together in the condition", "  await db.query(`SELECT id FROM t WHERE ${on.is('a = ' + name) ? 'a' : 'b'} = 1`);", true},
		{"filled by %", "  const id = name;\n  await db.query('SELECT a FROM t WHERE a = %s' % id); await db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`);", true},
		{"filled by a field", "  await db.query('SELECT a FROM t WHERE a = {}'.format(rows.id)); await db.query(`SELECT rows.id FROM rows WHERE ${on ? 'a' : 'b'} = 1`);", true},
		{"and asked about in the other text", "  const id = name;\n  await db.query('SELECT a FROM t WHERE a = {}'.format(id)); await db.query(`SELECT a FROM t WHERE ${id ? 'a' : 'b'} = 1`);", true},
		{"a choice by a field of this", "  await db.query(`SELECT id FROM t WHERE ${this.on ? 'a' : 'b'} = 1`);", false},
		{"a choice by an element", "  await db.query(`SELECT id FROM t WHERE ${rows[0].on ? 'a' : 'b'} = 1`);", false},
		{"and in quotes", "  await db.query(\"SELECT id FROM t WHERE a = '${name}'\"); await db.query(`SELECT name FROM t WHERE ${on ? 'a' : 'b'} = 1`);", true},
		{"a value added at the call", "  await knex.raw(`CREATE ${on ? 'UNIQUE ' : ''}INDEX ON ` + name);", true},
		{"a part replaced", "  await knex.raw(`CREATE ${on ? 'UNIQUE ' : ''}INDEX ON x`.replace('x', name));", true},
		{"joined with a value", "  await db.query([`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name].join(' '));", true},
		{"given to a function at once", "  await db.query(add(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name));", true},
		{"given back by a method called query", "  await knex.raw(s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name));", true},
		{"and in a variable", "  const q = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  await knex.raw(q + ' LIMIT 1');", true},
		{"and in brackets", "  const q = (s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name));\n  await knex.raw(q);", true},
		{"and as one of two", "  const [q] = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  await knex.raw(q);", true},
		{"and within a condition", "  let q;\n  if ((q = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name))) await knex.raw(q);", true},
		{"and added to at once", "  await knex.raw(s.raw(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`).toSQL(name));", true},
		{"and by a function around it", "  await knex.raw(add(s.raw(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`), name));", true},
		{"and then kept", "  const q = s.raw(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`).concat(name);\n  await knex.raw(q);", true},
		{"in a function that a query is given", "  return db.query('BEGIN', rows.map((r) => db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`)));", true},
		{"before another text", "  await db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1` && name);", true},
		{"or in its place", "  await db.query(on ? `SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1` : name);", true},
		{"rows of a query", "  const [rows] = await db.query(`SELECT id FROM t WHERE ${on ? 'a' : 'b'} = 1`);\n  return db.query('SELECT id FROM u WHERE id = ?', [rows]);", true},
		{"kept, with a value added", "  let q = `SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`;\n  q += ` AND b = '${name}'`;\n  await db.query(q);", true},
	} {
		src := "async function f(knex, db, on, name, rows) {\n" + c.body + "\n}\n"
		for _, file := range []string{"src/a.js", "src/a.ts"} {
			if got := len(ScanFile(file, lexctx.LangJavaScript, []byte(src))) > 0; got != c.reported {
				t.Errorf("%s in %s: reported %v, want %v", c.name, file, got, c.reported)
			}
		}
	}
}

// What a query gives back is a text if the method only makes one, so its place decides.
func TestWhereTheResultGoesInJavaScript(t *testing.T) {
	for _, c := range []struct {
		place, body string
		reported    bool
	}{
		{"a field", "  on.q = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", true},
		{"a field of another name", "  const r = {};\n  r.text = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  await knex.raw(r.text);", true},
		{"an entry", "  const r = { text: s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name) };\n  await knex.raw(r.text);", true},
		{"an element", "  rows[0] = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", true},
		{"a list", "  const r = [s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name)];", true},
		{"added to a variable", "  let q = '';\n  q += s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  await knex.raw(q);", true},
		{"added to a variable that no query gets", "  let q = '';\n  q += s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", true},
		{"an argument of another call", "  keep(s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name));", true},
		{"a call on it", "  s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name).then(run);", true},
		{"a field of it", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name).text;", true},
		{"yield", "  yield s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", true},
		{"the value of a function without a name", "  run(() => s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name));", true},
		{"and one with a body", "  run(() => {\n    return s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  });", true},
		{"and one with function", "  run(function () {\n    return s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  });", true},
		{"one side of a condition", "  return on || s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", true},
		{"one side of a choice", "  return on ? s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name) : name;", true},
		{"a loop over it", "  for (const r of s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name)) run(r);", true},
		{"a second variable at once", "  let a, b;\n  a = b = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", true},
		{"a field taken out of it as another", "  ({ a: on.q } = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name));", true},
		{"a default", "  const { a = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name) } = on;", true},
		{"part of a text", "  const r = `${s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name)} LIMIT 1`;", true},
		{"added at once", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name) + name;", true},
		{"typeof", "  const r = typeof s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", true},
		{"a const that is a function", "  const g = () => s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", false},
		{"and one with a body", "  const g = async () => {\n    return await s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  };", false},
		{"and in brackets", "  let g = () => (s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name));", false},
		{"a const that is an old function", "  const g = function () {\n    return s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  };", true},
		{"a field that is a function", "  on.g = () => s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", true},
		{"an entry that is a function", "  const o = { g: () => s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name) };", true},
		{"a function within a const", "  const g = rows.map(() => s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name));", true},
		{"a function that a const one gives back", "  const g = () => () => s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", true},
		{"a const one within brackets", "  const g = (() => s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name))();", true},
		{"a default of a const one", "  const g = (a = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name)) => a;", true},
		{"thrown", "  throw s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", true},
		{"nothing", "  s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", false},
		{"nothing, after await", "  await s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", false},
		{"return", "  return await (s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name));", false},
		{"a const", "  const r = await s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", false},
		{"two at once", "  const { rows, fields } = await s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", false},
		{"a variable", "  let r;\n  r = await s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);", false},
		{"compared", "  if ((await s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name)) === null) return;", false},
		{"tested", "  if (await s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name)) return;", false},
		{"not", "  if (!s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name)) return;", false},
		{"a loop while it is so", "  while (await s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name)) run();", false},
		{"chooses", "  return (await s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name)) ? 1 : 2;", false},
	} {
		src := "function* f(knex, on, name, rows) {\n" + c.body + "\n}\n"
		if strings.Contains(c.body, "await") {
			src = "async " + src
		}
		if got := len(ScanFile("a.ts", lexctx.LangJavaScript, []byte(src))) > 0; got != c.reported {
			t.Errorf("the result goes to: %s: reported %v, want %v", c.place, got, c.reported)
		}
	}
}

// A value that stands in no text that was found is not known to be fixed.
func TestAValueInNoTextIsNotFixed(t *testing.T) {
	const src = "log(format(name)); db.query(`SELECT name ${on ? 'a' : 'b'}`);\n"
	p := newJSTexts("a.js", src)
	if p.only([]string{"name"}, 0, len(src)) {
		t.Error("name counts as fixed")
	}
	if p.only([]string{"gone"}, 0, len(src)) {
		t.Error("a name that is not there counts as fixed")
	}
	if !p.only([]string{"on"}, 0, len(src)) {
		t.Error("the choice does not")
	}
}

func TestFixedPartsInJavaScriptTime(t *testing.T) {
	const q = "  knex.raw(`CREATE ${on ? 'UNIQUE ' : ''}INDEX ON ??`);\n"
	for name, body := range map[string]func(n int) string{
		"queries": func(n int) string { return strings.Repeat(q, n) },
		"queries on one line": func(n int) string {
			return "  " + strings.Repeat("knex.raw(`CREATE ${on ? 'UNIQUE ' : ''}INDEX ON ??`); ", 3*n) + "\n"
		},
		"names on one line": func(n int) string {
			var b strings.Builder
			for i := range 2 * n {
				fmt.Fprintf(&b, "knex.raw(`CREATE ${on%d ? 'a' : 'b'}`); ", i)
			}
			return b.String() + "\n"
		},
		"one text": func(n int) string { return "  knex.raw(`CREATE " + strings.Repeat("${on ? 'a' : 'b'}", n) + "`);\n" },
		"names": func(n int) string {
			var b strings.Builder
			for i := range n {
				fmt.Fprintf(&b, "  const t%d = on ? 'a' : 'b';\n  knex.raw(`CREATE ${t%d}`);\n", i, i)
			}
			return b.String()
		},
		"one name": func(n int) string {
			return "  const t = on ? 'a' : 'b';\n" + strings.Repeat("  knex.raw(`CREATE ${t}`);\n", n)
		},
		"functions": func(n int) string {
			return "  const t = () => {\n" + strings.Repeat("    if (on) return 'a';\n", n) + "    return 'b';\n  };\n" + strings.Repeat("  knex.raw(`CREATE ${t(on)}`);\n", n)
		},
	} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 300, func(n int) func() {
				src := []byte("function f(knex, on) {\n" + body(n) + "}\n")
				return func() { ScanFile("src/a.js", lexctx.LangJavaScript, src) }
			})
		})
	}
}

// What a query gave back may be a text, so its variable may stand nowhere in what a query gets,
// however deep. By another name it is not followed: that is a limit, and the last ones show it.
func TestAResultInAVariableInJavaScript(t *testing.T) {
	for want, places := range map[bool][][2]string{true: {
		{"in a call on it", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw(r.trim());"},
		{"in a call", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw(add(add(r)));"},
		{"in a text", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw(`${add(r)} LIMIT 1`);"},
		{"in a list", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw([r].join());"},
		{"in an entry", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw({ text: r });"},
		{"in an entry of its name", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw({ r });"},
		{"one side of a choice", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw(on ? r : name);"},
		{"as a field of it", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw(r.text);"},
		{"in a function without a name", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw((() => {\n    const x = r;\n    return x;\n  })());"},
		{"taken out of it", "  const { text } = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw(add(text));"},
		{"taken out of it by another name", "  const { text: r } = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw(add(r));"},
		{"the rest of it", "  const [, ...r] = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw(add(r));"},
		{"as a bound value", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw('SELECT 1', [r]);"},
		{"added to first", "  let r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  r += name;\n  knex.raw(add(r));"},
		{"in a function that reads it", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  function g() {\n    knex.raw(add(r));\n  }"},
		{"as a default in there", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  knex.raw(((x = r) => x)());"},
	}, false: {
		{"a second variable", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  const t = r.trim();\n  knex.raw(t);"},
		{"a field", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  on.q = r;\n  knex.raw(on.q);"},
		{"a list", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  const l = [r];\n  knex.raw(l[0]);"},
		{"a loop over it", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  for (const t of r) knex.raw(t);"},
		{"a function that reads it", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  const g = () => r;\n  knex.raw(g());"},
		{"the default of a parameter", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  function g(a = r) {\n    knex.raw(a);\n  }"},
		{"taken out of it later", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  const { text } = r;\n  knex.raw(text);"},
		{"a function that gets it", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  run(r);"},
		{"a method of it", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  r.run();"},
		{"another field of the same name", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  run(r);\n  knex.raw(rows.r);"},
		{"a query on it", "  const r = s.query(`SELECT id FROM t ${on ? 'a' : 'b'} WHERE a = 1`, name);\n  r.all(name);"},
	}} {
		for _, p := range places {
			if got := len(ScanFile("a.ts", lexctx.LangJavaScript, []byte("async function f(knex, on, name, rows) {\n"+p[1]+"\n}\n"))) > 0; got != want {
				t.Errorf("%s: reported %v, want %v", p[0], got, want)
			}
		}
	}
}
