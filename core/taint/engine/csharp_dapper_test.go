package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A query built from what the caller hands over counts, as it does for SqlCommand. The
// connection is handed over as well, and is no text: what it reads is not the caller's.
func TestCSharpDapperParameter(t *testing.T) {
	const fixed = "IDbConnection conn, string table"
	for _, c := range []struct {
		name, params, body string
		want               int
	}{
		{"a text named db", "SqlConnection c, string db", `var cmd = new SqlCommand("DELETE FROM " + db, c);`, 1},
		{"a text named connection", "SqlConnection c, string connection", `var cmd = new SqlCommand("DELETE FROM t WHERE c = " + connection, c);`, 1},
		{"a table's name", fixed, `var rows = conn.Query<Row>($"SELECT id FROM {table}");`, 1},
		{"what the connection reads", fixed, `var id = conn.Query<int>("SELECT id FROM t").First(); conn.Execute($"UPDATE t SET p = {id} WHERE p IS NULL");`, 0},
	} {
		src := "using Dapper;\nclass A {\n  void Fix(" + c.params + ") {\n    " + strings.ReplaceAll(c.body, "; ", ";\n    ") + "\n  }\n}\n"
		if got := NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("A.cs", lexctx.LangCSharp, []byte(src))); len(got) != c.want {
			t.Errorf("%s: got %v, want %d", c.name, got, c.want)
		}
	}
}

// Dapper adds Query and Execute to a database connection. The names are common, so the
// receiver has to be one: by its type, or by its name in a file that uses Dapper (#1598).
func TestCSharpDapper(t *testing.T) {
	const (
		text = `var sql = "SELECT * FROM t WHERE a = '" + Request.Query["a"] + "'"; `
		val  = `var a = Request.Query["a"]; `
		use  = "using Dapper;\n"
	)
	for _, c := range []struct {
		name, using, body string
		want              bool
	}{
		{"Query", use, text + `connection.Query(sql);`, true},
		{"Query with a type", use, text + `var o = connection.Query<Order>(sql).ToList();`, true},
		{"QueryAsync", use, text + `await conn.QueryAsync<Order>(sql, new { b });`, true},
		{"QueryFirstOrDefaultAsync", use, text + `return await _db.QueryFirstOrDefaultAsync<Order>(sql);`, true},
		{"Execute", use, text + `_connection.Execute(sql);`, true},
		{"Execute of a field", use, text + `this.connection.Execute(sql);`, true},
		{"ExecuteScalarAsync", use, text + `await sqlConnection.ExecuteScalarAsync<int>(sql);`, true},
		{"text by its name", use, text + `connection.Query<Order>(param: p, sql: sql);`, true},
		{"the type before the text", use, text + `connection.Query(typeof(Order), sql);`, true},
		{"the type before the text, with values", use, text + `await connection.QueryFirstAsync(typeof(Order), sql, new { b });`, true},
		{"a kept type before the text", use, text + `connection.Query(rowType, sql);`, true},
		{"the type of an object before the text", use, text + `connection.Query(o.GetType(), sql, new { b });`, true},
		{"a text named like a type", use, `var sqlByType = "SELECT * FROM t WHERE a = " + Request.Query["a"]; connection.Query<Order>(sqlByType, new { b });`, true},
		{"a text named like a type, alone", use, `var sqlByType = "SELECT * FROM t WHERE a = " + Request.Query["a"]; connection.Execute(sqlByType);`, true},
		{"interpolated", use, val + `connection.Query<Order>($"SELECT * FROM t WHERE a = '{a}'");`, true},
		{"a connection by its type", "", text + `using var c = new SqlConnection(s); c.Execute(sql);`, true},
		{"a connection by its declared type", "", text + `IDbConnection c = factory.Create(); c.Query<Order>(sql);`, true},
		{"a connection to PostgreSQL", "", text + `using var c = new NpgsqlConnection(s); c.Execute(sql);`, true},
		{"a connection to MySQL by its declared type", "", text + `MySqlConnection c = Open(); c.Query<Order>(sql);`, true},
		{"a connection to SQLite", "", text + `var c = new Microsoft.Data.Sqlite.SqliteConnection(s); c.Execute(sql);`, true},
		{"the connection of a context", "", text + `await ctx.Database.GetDbConnection().QueryAsync<Order>(sql);`, true},
		{"a command definition", use, text + `await connection.QueryAsync<Order>(new CommandDefinition(sql, new { b }));`, true},
		{"a kept command definition", use, text + `var cmd = new CommandDefinition(sql, new { b }); await connection.QueryAsync<Order>(cmd);`, true},

		{"a bound value", use, val + `connection.Query<Order>("SELECT * FROM t WHERE a = @a", new { a });`, false},
		{"a bound value at the call", use, `connection.Execute("DELETE FROM t WHERE a = @a", new { a = Request.Query["a"] });`, false},
		{"a bound value behind a kept text", use, val + `var sql = "SELECT 1 FROM t WHERE a = @a"; connection.Query<int>(sql, new { a });`, false},
		{"kept parameters", use, val + `var p = new DynamicParameters(); p.Add("a", a); connection.Query<Order>("SELECT * FROM t WHERE a = @a", p);`, false},
		{"a bound value of a command definition", use, val + `await connection.QueryAsync<Order>(new CommandDefinition("SELECT * FROM t WHERE a = @a", new { a }));`, false},
		{"a bound value of a kept one", use, val + `var cmd = new CommandDefinition("SELECT * FROM t WHERE a = @a", new { a }); await connection.QueryAsync<Order>(cmd);`, false},
		{"a bound value behind the type and the text", use, val + `connection.Query(typeof(Order), "SELECT * FROM t WHERE a = @a", new { a });`, false},
		{"a bound value behind a kept type", use, val + `connection.Query(type, "SELECT * FROM t WHERE a = @a", new { a });`, false},
		{"another object's Execute", use, val + `runner.Execute(a);`, false},
		{"another object's Query", use, val + `search.Query<Order>(a);`, false},
		{"such a name without Dapper", "", val + `db.Query(a);`, false},
		{"a connection of another kind", "", val + `HubConnection c = Hub(); c.Execute(a);`, false},
		{"another method of a connection", use, val + `connection.ChangeDatabase(a);`, false},
	} {
		src := c.using + "public class A : Controller {\n  public async Task Show() {\n    " + strings.ReplaceAll(c.body, "; ", ";\n    ") + "\n  }\n}\n"
		got := strings.Join(ruleIDs(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("A.cs", lexctx.LangCSharp, []byte(src)))), ",")
		if c.want && got != "TAINT-001" || !c.want && got != "" {
			t.Errorf("%s: got %q, reported should be %v", c.name, got, c.want)
		}
	}
}

// A text may be called selectByType. What stands behind it is bound, and no text (#1599).
// The type of the rows comes first only in Query without a type of its own.
func TestCSharpDapperTextNamedType(t *testing.T) {
	const (
		text = `var sql = "SELECT * FROM t WHERE a = '" + Request.Query["a"] + "'"; `
		val  = `var a = Request.Query["a"]; `
	)
	for _, c := range []struct {
		name, member, body string
		want               bool
	}{
		{"a kept text", "", val + `var selectByType = "SELECT * FROM t WHERE a = @a"; connection.Query<Order>(selectByType, new { a });`, false},
		{"without a type", "", val + `var selectByType = "SELECT * FROM t WHERE a = @a"; connection.Query(selectByType, new { a });`, false},
		{"values kept", "", val + `var selectByType = "SELECT * FROM t WHERE a = @a"; var args = new { a }; connection.Query(selectByType, args);`, false},
		{"a text over lines", "", val + `var selectByType = @"SELECT * FROM t WHERE a = @a"; connection.Query(selectByType, a);`, false},
		{"a declared text", "", val + `string selectByType = Texts.Get("a"); connection.Query(selectByType, a);`, false},
		{"a constant", `private const string SelectByType = "SELECT * FROM t WHERE a = @a";`, val + `connection.Query(SelectByType, a);`, false},
		{"a constant of another class", "", val + `connection.Query<Order>(Texts.SelectByType, a);`, false},
		{"the same, values at the call", "", val + `connection.Query(Texts.SelectByType, new { a });`, false},
		{"the same, parameters", "", val + `connection.Query(Texts.SelectByType, new DynamicParameters(a));`, false},
		{"a constant of another class, by another name", "", val + `connection.Query(Texts.Orders, a);`, false},
		{"Execute", "", val + `connection.Execute(Texts.DeleteByType, a);`, false},
		{"ExecuteScalarAsync", "", val + `await connection.ExecuteScalarAsync(Texts.CountByType, a);`, false},
		{"two types", "", val + `connection.Query<Order, Line, Order>(Texts.SelectByType, Join, a);`, false},

		{"its text is of the request", "", `var sqlByType = "SELECT * FROM t WHERE a = " + Request.Query["a"]; connection.Query(sqlByType, new { b });`, true},
		{"the same, typed", "", `string sqlByType = "SELECT * FROM t WHERE a = " + Request.Query["a"]; connection.Query<Order>(sqlByType, args);`, true},
		{"the same, in Execute", "", `string sqlByType = "DELETE FROM t WHERE a = " + Request.Query["a"]; connection.Execute(sqlByType, args);`, true},
		{"typeof", "", text + `connection.Query(typeof(Order), sql, new { b });`, true},
		{"GetType", "", text + `connection.Query(o.GetType(), sql);`, true},
		{"a kept type", "", text + `var rowType = typeof(Order); connection.Query(rowType, sql);`, true},
		{"a kept type of an object", "", text + `var rowType = o.GetType(); connection.Query(rowType, sql);`, true},
		{"the type of a text", "", text + `var rowType = "a".GetType(); connection.Query(rowType, sql);`, true},
		{"a type from elsewhere", "", text + `var rowType = Types.Of("a"); connection.Query(rowType, sql);`, true},
		{"a declared type", "private Type rowType;", text + `connection.Query(rowType, sql);`, true},
		{"a type of another object", "", text + `connection.Query(map.RowType, sql, new { b });`, true},
		{"a type, and a text of that name", `void Other(string rowType) { }`, text + `Type rowType = Pick(); connection.Query(rowType, sql);`, true},
		{"a type, and a kept text of that name", `void Other() { var rowType = "a"; }`, text + `var rowType = Pick(); connection.Query(rowType, sql);`, true},
		{"a type, and Query with a type elsewhere", `void Other(Type rowType) { connection.Query<Order>(rowType); }`, text + `connection.Query(rowType, sql);`, true},
		{"a type, and a text of that name in Query with a type", `void Other(string rowType) { connection.Query<Order>(rowType); }`, text + `var rowType = Pick(); connection.Query(rowType, sql);`, true},
		{"a text behind the type at the call", "", val + `connection.Query(rowType, "SELECT * FROM t WHERE a = " + a);`, true},
	} {
		src := "using Dapper;\npublic class A : Controller {\n  " + c.member + "\n  public async Task Show() {\n    " + strings.ReplaceAll(c.body, "; ", ";\n    ") + "\n  }\n}\n"
		got := strings.Join(ruleIDs(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("A.cs", lexctx.LangCSharp, []byte(src)))), ",")
		if c.want && got != "TAINT-001" || !c.want && got != "" {
			t.Errorf("%s: got %q, reported should be %v", c.name, got, c.want)
		}
	}
}
