package sqltext

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// A marker is replaced by the corresponding query.
func TestConstantSQL(t *testing.T) {
	languages := []struct {
		path, run     string
		safe, dynamic []string
	}{
		{"store.ts", "db.query('SELECT price FROM ' + table + ' WHERE id = ?', [id]);",
			[]string{
				"const table = 'catalog';\n@",
				"const table: string = ('catalog');\n@",
				"const prefix = 'store_';\nconst table = prefix + 'items';\n@",
				"const table = `catalog`;\n// }}}\nconst note = '{';\n@",
			}, []string{
				"let table = 'catalog';\n@", "const table = fromConfig();\n@",
				"const table = 'catalog';\nfunction list(table: string = 'stock') { @ }",
				"const table = 'catalog';\nconst list = table => { @ };",
				"const table = 'catalog';\nfunction list() { @ var table = request.table; }",
				"const table = 'catalog';\nfunction list() { eval(settings); @ }",
				"const table = 'catalog';\ndb.query('SELECT price FROM ' + cfg.columns);",
				"const table = 'catalog';\ndb.query('SELECT price FROM ' + this.cols);",
				"const table = 'catalog';\ndb.query(builder.query('SELECT price FROM ' + table) + requested);",
				"const table = 'catalog';\nconst result = builder.query('SELECT price FROM ' + table);\ndb.query(result + requested);",
				"const fromHelper = () => 'catalog';\nconst table = fromHelper();\n@",
				"const table = 'catalog';\ntry {} catch ({ table }) { @ }",
				"const table = 'catalog';\nfor (const {table} of entries) { @ }",
				"const table = 'catalog';\nconst list = ({name: table}) => { @ };",
				"const table = 'catalog';\ntable += incoming;\n@",
				"const table = 'catalog';\nobj.table = incoming;\n@",
				"const table = 'catalog';\nimport {table} from 'pkg';\n@",
				"const table = 'catalog';\nlet queryText = 'SELECT price FROM ' + table;\nqueryText += incoming;\ndb.query(queryText);",
				"const table = 'catalog';\ndb.query('SELECT price FROM ' + table)\n  .add(incoming);",
				"const table = other + 's';\nconst other = table + 'a';\n@",
				"const table = ['catalog'];\n" + "db.query('SELECT price FROM ' + table[0] + ' WHERE id = ?');",
				"const table = 'catalog';\ndb.query('SELECT price FROM ' + table + incoming + ' WHERE id = ?');",
				"const table = 'catalog';\ndb.query(`SELECT price FROM ${table}${pick()} WHERE id = ?`);",
			}},
		{"Store.java", `db.executeQuery("SELECT price FROM " + table + " WHERE id = ?");`,
			[]string{
				`class Store { static final String table = "catalog"; void list() { @ } }`,
				`class Store { static final String prefix = "store_"; static final String table = prefix + "items"; void list() { @ } }`,
				"class Store { static final String table = \"catalog\"; /* } */\nvoid list() { String note = \"{\"; @ } }",
			}, []string{
				`class Store { String table = "catalog"; void list() { @ } }`,
				`class Store { String table = request(); void list() { @ final String table = "catalog"; } }`,
				`class Store { static final String table = config(); void list() { @ } }`,
				`class Store { static final String table = "catalog"; Store(String table) { @ } }`,
				`class Store { static final String table = "catalog"; void list() { String table = request(); @ } }`,
				`class Store { static final String table = "catalog"; void list() { run(table -> { @ }); } }`,
				`class Store { static final String table = "catalog"; void list() { for (String table : names) { @ } } }`,
				`class Store { static final String table = "catalog"; void list() { db.executeQuery("SELECT price FROM " + table + source()); } }`,
			}},
		{"Store.kt", `db.query("SELECT price FROM " + table + " WHERE id = ?")`,
			[]string{
				"const val table = \"catalog\"\nfun list() { @ }",
				"val table: String = \"catalog\"\nfun list() { @ }",
				"val prefix = \"store_\"\nval table = prefix + \"items\"\nfun list() { @ }",
				"val table = \"catalog\"\nfun list() { db.query(\"SELECT price FROM ${table} WHERE id = ?\") }",
			}, []string{
				`fun list() { var table = "catalog"; @ }`,
				`fun list() { val table = configuration(); @ }`,
				`val table = "catalog"; fun list(table: String = "stock") { @ }`,
				`val table = "catalog"; fun list() { entries.forEach { table -> @ } }`,
				`val table = "catalog"; fun list() { val (table, id) = item; @ }`,
				`val table = "catalog"; fun Store.list() { @ }`,
				`val table = "catalog"; fun list() { db.query("SELECT price FROM ${table}$extra WHERE id = ?") }`,
				`val table = "catalog"; fun list() { for (table in entries) { @ } }`,
				`val table = "catalog"; class Store(val table: String) { fun list() { @ } }`,
				`val table = "catalog"; class Store(@Ann val table: String) { fun list() { @ } }`,
				`val table = "catalog"; fun list() { db.query("SELECT price FROM ${table}${source()} WHERE id = ?") }`,
			}},
		{"Store.cs", `db.Query("SELECT price FROM " + table + " WHERE id = ?");`,
			[]string{
				`class Store { private const string table = "catalog"; void List() { @ } }`,
				`class Store { void List() { const string table = "catalog"; @ } }`,
				`class Store { const string prefix = "store_"; const string table = prefix + "items"; void List() { @ } }`,
				`class Store { const string table = ("catalog"); Store() { @ } }`,
				`class Store { const string table = "catalog"; void List() { /* } */ @ } }`,
			}, []string{
				`class Store { static string table = "catalog"; void List() { @ } }`,
				`class Store { const string table = ReadConfig(); void List() { @ } }`,
				`class Store { const string table = "catalog"; Store(string table) { @ } }`,
				`class Store { const string table = "catalog"; void List() { var table = requested; @ } }`,
				`class Store { const string table = "catalog"; void List() { Run(table => { @ }); } }`,
				`class Store { const string table = "catalog"; void List() { foreach (var table in entries) { @ } } }`,
				`class Store { const string table = "catalog"; void List() { var (table, other) = GetFilters(); @ } }`,
				`class Store { const string table = "catalog"; void List() { db.Query($"SELECT price FROM {table}{Source()} WHERE id = ?"); } }`,
			}},
		{"store.rb", `db.query("SELECT price FROM #{Table} WHERE id = ?")`,
			[]string{"Table = 'catalog'\n@", "Prefix = 'store_'\nTable = Prefix + 'items'\n@"}, []string{
				"Table = config()\n@", "Table = 'catalog'\nTable += requested\n@",
				"Table = 'catalog'\nObject.const_set(:Table, requested)\n@",
				"Table = 'catalog'\nOther::Table = requested\n@",
				"Table = 'catalog'\nchange(Table)\n@",
				"Table = 'catalog'\ndb.query(\"SELECT price FROM #{Table}#{requested()} WHERE id = ?\")",
			}},
	}
	js := languages[0]
	js.path = "store.js"
	js.safe = withoutTypeAnnotations(js.safe)
	js.dynamic = withoutTypeAnnotations(js.dynamic)
	for _, lang := range append(languages, js) {
		t.Run(lang.path, func(t *testing.T) {
			for _, group := range []struct {
				report bool
				cases  []string
			}{{false, lang.safe}, {true, lang.dynamic}} {
				for _, snippet := range group.cases {
					src := strings.ReplaceAll(snippet, "@", lang.run)
					kind := lexctx.LangFromPath(lang.path)
					before, _ := scanWithTextProof(lang.path, kind, []byte(src), nil, false)
					after, _ := scanWithTextProof(lang.path, kind, []byte(src), nil, true)
					if group.report && !reflect.DeepEqual(before, after) {
						t.Errorf("a value without proof changed the findings:\n%s", src)
					}
					if !group.report && len(after) != 0 {
						t.Errorf("fixed query was reported:\n%s", src)
					}
				}
			}
		})
	}
}

func withoutTypeAnnotations(snippets []string) []string {
	out := make([]string, len(snippets))
	for i, snippet := range snippets {
		out[i] = strings.ReplaceAll(snippet, ": string", "")
	}
	return out
}

func TestCutOffConstantSQL(t *testing.T) {
	for _, c := range []struct{ file, src string }{
		{"store.js", "const table = 'catalog'; db.query(`SELECT price FROM ${table}`);"},
		{"store.ts", "const table: string = 'catalog'; db.query(`SELECT price FROM ${table}`);"},
		{"Store.java", `class Store { void list() { final String table = "catalog"; db.executeQuery("SELECT price FROM " + table); } }`},
		{"Store.kt", `val table = "catalog"; fun list() { db.query("SELECT price FROM ${table}") }`},
		{"Store.cs", `class Store { const string table = "catalog"; void List() { db.Query($"SELECT price FROM {table}"); } }`},
		{"store.rb", "TABLE = 'catalog'\ndb.query(\"SELECT price FROM #{TABLE}\")"},
	} {
		t.Run(c.file, func(t *testing.T) {
			for i := range len(c.src) {
				ScanFile(c.file, lexctx.LangFromPath(c.file), []byte(c.src[:i]))
			}
		})
	}
}

func TestTypeScriptConstantQueryPrefix(t *testing.T) {
	const prefix = "const table = `projects`;\nconst cols = `SELECT id FROM ` + table;\n"
	const run = "const rows = await db.query(cols + ` WHERE id = ?`, [id]);"
	for _, c := range []struct {
		src    string
		remove bool
	}{
		{prefix + run, true},
		{strings.Replace(prefix, "+ table", "+ table + fromRequest()", 1) + run, false},
		{strings.Replace(prefix, "const cols", "let cols", 1) + "cols += incoming;\n" + run, false},
		{prefix + "db.query(cols, [id]);", false},
	} {
		before, _ := scanWithTextProof("store.ts", lexctx.LangJavaScript, []byte(c.src), nil, false)
		after := ScanFile("store.ts", lexctx.LangJavaScript, []byte(c.src))
		if len(before) != 1 || c.remove && len(after) != 0 || !c.remove && !reflect.DeepEqual(before, after) {
			t.Errorf("unexpected findings before and after the proof (%d, %d):\n%s", len(before), len(after), c.src)
		}
	}
}

// Code as projects write it: the query in a method, its result used afterwards.
func TestConstantSQLInOrdinaryCode(t *testing.T) {
	const (
		ts     = "import { db } from './db';\nconst table = 'items';\nconst cols = 'SELECT id, name FROM ' + table;\nexport class Store extends Base {\n  async find(id: string) {\n    @\n  }\n}\n"
		csharp = "using Dapper;\nnamespace Shop;\npublic class Store : IStore {\n  private const string Cols = \"SELECT id, name FROM items\";\n  public async Task<Item> Find(int id) {\n    @\n  }\n}\n"
		java   = "package shop;\nclass Store extends Base implements Finder {\n  private static final String cols = \"SELECT id, name FROM items\";\n  Item find(Connection c, long id) throws SQLException {\n    @\n  }\n}\n"
		ruby   = "Table = 'items'\ndef find(db, id)\n  @\nend\n"
		kotlin = "package shop\nprivate const val itemColumns = \"SELECT id, name FROM items\"\nclass Store(private val db: Db) {\n  fun find(id: Long): Item {\n    @\n  }\n}\n"
	)
	for _, c := range []struct {
		path, file, code string
		reported         bool
	}{
		{"store.ts", ts, "const rows = await db.query(cols + ' WHERE id = ?', [id]);\n    return rows.map(toItem);", false},
		{"store.ts", ts, "return (await db.query(cols + ' WHERE id = ?', [id])).rows;", false},
		{"store.ts", ts, "const { rows } = await db.query(cols + ' WHERE id = ?', [id]);\n    return toItem(rows[0]);", false},
		{"store.ts", ts, "const rows = await db.query(cols + ' WHERE id = ' + id);\n    return rows;", true},
		{"store.ts", ts, "const part = db.raw(cols + ' WHERE ' + cols);\n    return db.query(part + id);", true},
		{"store.ts", ts, "const part = db.raw(cols + ' WHERE ' + cols);\n    return db.query(`${part} ORDER BY ${id}`);", true},
		{"store.ts", ts, "return db.query(cols + ' WHERE a = 1').where(id);", true},
		{"store.ts", ts, "const cols = id;\n    return db.query(cols + ' WHERE a = 1');", true},
		{"Store.cs", csharp, "var rows = db.Query<Item>(Cols + \" WHERE id = @id\", new { id });\n    return rows.First();", false},
		{"Store.cs", csharp, "return db.Query<Item>(Cols + \" WHERE id = @id\", new { id }).ToList();", false},
		{"Store.cs", csharp, "foreach (var row in db.Query(Cols + \" WHERE id = @id\", new { id })) { Use(row); }\n    return null;", false},
		{"Store.cs", csharp, "var rows = db.Query<Item>(Cols + \" WHERE id = \" + id);\n    return rows.First();", true},
		{"Store.cs", csharp, "string Cols = Request(id); return db.Query<Item>(Cols + \" WHERE a = 1\").First();", true},
		{"Store.cs", csharp, "string @Cols = Request(id); return db.Query<Item>(Cols + \" WHERE a = 1\").First();", true},
		{"Store.java", java, "try (ResultSet rs = c.createStatement().executeQuery(cols + \" WHERE a = 1\")) { rs.next(); return read(rs); }", false},
		{"Store.java", java, "ResultSet rs = c.createStatement().executeQuery(cols + \" WHERE a = 1\");\n    rs.next(); return read(rs);", false},
		{"Store.java", java, "ResultSet rs = c.createStatement().executeQuery(cols + \" WHERE id = \" + id);\n    return read(rs);", true},
		{"Store.java", java, "return new Parent() { Item f() { return read(st.executeQuery(cols + \" WHERE a = 1\")); } }.f();", true},
		{"store.rb", ruby, "db.query(\"SELECT id FROM #{Table}\")", false},
		{"store.rb", ruby, "rows = db.query(\"SELECT id FROM #{Table}\")\n  rows.first", false},
		{"store.rb", ruby, "db.query(\"SELECT id FROM #{Table} WHERE id = #{id}\")", true},
		{"Store.kt", kotlin, "val rs = db.query(itemColumns + \" WHERE id = ?\", id)\n    return read(rs)", false},
		{"Store.kt", kotlin, "return read(db.query(itemColumns + \" WHERE id = ?\", id))", false},
		{"Store.kt", kotlin, "return db.query(db.raw(itemColumns + \" WHERE a = 1\"))", true},
		{"Store.kt", kotlin, "return db.query(itemColumns + \" WHERE id = ?\", id)", false},
		{"Store.kt", kotlin, "val rs = db.query(itemColumns + \" WHERE id = \" + id)\n    return read(rs)", true},
	} {
		src := []byte(strings.Replace(c.file, "@", c.code, 1))
		lang := lexctx.LangFromPath(c.path)
		if before, _ := scanWithTextProof(c.path, lang, src, nil, false); len(before) == 0 {
			t.Errorf("%s: not reported without the proof either: %s", c.path, c.code)
		}
		if got := len(ScanFile(c.path, lang, src)) > 0; got != c.reported {
			t.Errorf("%s: reported %v, want %v: %s", c.path, got, c.reported, c.code)
		}
	}
}

// Neither one very long text nor many results of one name take more than their share.
func TestConstantsTime(t *testing.T) {
	many := func(n int) string {
		var b strings.Builder
		for i := range 20 * n {
			fmt.Fprintf(&b, "a%d, ", i)
		}
		return "const a = 'x'; let " + b.String() + "z; db.query('SELECT id FROM ' + a);"
	}
	t.Run("many names in one declaration", func(t *testing.T) {
		testenv.Linear(t, 400, func(n int) func() {
			text := []byte(many(n))
			return func() { ScanFile("store.js", lexctx.LangJavaScript, text) }
		})
	})
	for name, src := range map[string]func(n int) string{
		"one long text": func(n int) string {
			return "class Store { static final String a = \"x\"; String s = " + strings.Repeat("a + ", n) + "a;\n" +
				"void f() { db.executeQuery(\"SELECT id FROM \" + a); } }"
		},
		"one long sum of a result": func(n int) string {
			return "class Store { static final String a = \"x\";\nvoid f() { ResultSet rs = db.executeQuery(\"SELECT id FROM \" + a);\n" +
				"int s = " + strings.Repeat("rs - ", n) + "rs; } }"
		},
		"many results of one name": func(n int) string {
			return "class Store { static final String a = \"x\";\n" +
				strings.Repeat("void f() { ResultSet rs = db.executeQuery(\"SELECT id FROM \" + a); }\n", n) + "}"
		},
	} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 400, func(n int) func() {
				text := []byte(src(n))
				return func() { ScanFile("Store.java", lexctx.LangJava, text) }
			})
		})
	}
}
