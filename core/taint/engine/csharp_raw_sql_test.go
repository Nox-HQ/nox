package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// The raw calls of Entity Framework Core run their text as it is, and bind what is
// handed over behind it. The others bind every value of an interpolated string (#1589).
func TestCSharpRawSQLOfEntityFramework(t *testing.T) {
	const text = `var sql = "SELECT * FROM t WHERE a = " + Request.Query["a"]; `
	for _, c := range []struct {
		name, body string
		want       bool
	}{
		{"ExecuteSqlRaw", text + `ctx.Database.ExecuteSqlRaw(sql);`, true},
		{"ExecuteSqlRawAsync", text + `await ctx.Database.ExecuteSqlRawAsync(sql, token);`, true},
		{"FromSqlRaw", text + `ctx.Users.FromSqlRaw(sql);`, true},
		{"FromSqlRaw in a chain", text + "var u = ctx.Users\n .FromSqlRaw(sql)\n .ToList();", true},
		{"SqlQueryRaw with a type", text + `var n = ctx.Database.SqlQueryRaw<int>(sql).ToList();`, true},
		{"interpolated into the text", `var a = Request.Query["a"]; ctx.Users.FromSqlRaw($"SELECT * FROM t WHERE a = '{a}'");`, true},
		{"joined at the call", `ctx.Database.ExecuteSqlRaw("DELETE FROM t WHERE a = " + Request.Query["a"]);`, true},
		{"text by its name, behind the values", text + `ctx.Database.ExecuteSqlRaw(parameters: list, sql: sql);`, true},
		{"called by its class", text + `RelationalDatabaseFacadeExtensions.ExecuteSqlRaw(ctx.Database, sql);`, true},
		{"called by its class, a query", text + `RelationalQueryableExtensions.FromSqlRaw(ctx.Users, sql);`, true},
		// Other calls with their arguments by name, which have no slot of their own.
		{"SqlCommand by name", text + `var cmd = new SqlCommand(cmdText: sql, connection: c);`, true},
		{"SqlCommand by name, text last", text + `var cmd = new SqlCommand(connection: c, cmdText: sql);`, true},
		{"ExecuteScalar by name, text last", text + `connection.ExecuteScalar(param: p, sql: sql);`, true},
		{"ExecuteReader by name, text last", text + `SqlHelper.ExecuteReader(connectionString: c, commandText: sql);`, true},

		{"a bound value", `var a = Request.Query["a"]; ctx.Database.ExecuteSqlRaw("DELETE FROM t WHERE a = {0}", a);`, false},
		{"a bound value at the call", `ctx.Users.FromSqlRaw("SELECT * FROM t WHERE a = {0}", Request.Query["a"]);`, false},
		{"a bound value behind a kept text", `var sql = "DELETE FROM t WHERE a = {0}"; var a = Request.Query["a"]; ctx.Database.ExecuteSqlRaw(sql, a);`, false},
		{"a bound value, called by its class", `var a = Request.Query["a"]; RelationalDatabaseFacadeExtensions.ExecuteSqlRaw(ctx.Database, "DELETE FROM t WHERE a = {0}", a);`, false},
		{"a parameter object", `var p = new SqlParameter("a", Request.Query["a"]); ctx.Users.FromSqlRaw("SELECT * FROM t WHERE a = @a", p);`, false},
		{"a number", `var id = int.Parse(Request.Query["id"]); ctx.Database.ExecuteSqlRaw("DELETE FROM t WHERE id = " + id);`, false},
		{"FromSql", `var a = Request.Query["a"]; ctx.Users.FromSql($"SELECT * FROM t WHERE a = {a}");`, false},
		{"FromSqlInterpolated", `var a = Request.Query["a"]; ctx.Users.FromSqlInterpolated($"SELECT * FROM t WHERE a = {a}");`, false},
		{"ExecuteSql", `ctx.Database.ExecuteSql($"DELETE FROM t WHERE a = {Request.Query["a"]}");`, false},
		{"ExecuteSqlInterpolatedAsync", `var a = Request.Query["a"]; await ctx.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM t WHERE a = {a}");`, false},
		{"SqlQuery", `var a = Request.Query["a"]; ctx.Database.SqlQuery<int>($"SELECT b FROM t WHERE a = {a}");`, false},
	} {
		src := "public class A : Controller {\n  public void Show() {\n    " + strings.ReplaceAll(c.body, "; ", ";\n    ") + "\n  }\n}\n"
		got := ruleIDs(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("A.cs", lexctx.LangCSharp, []byte(src))))
		if want := []string{"TAINT-001"}; c.want && strings.Join(got, ",") != want[0] || !c.want && len(got) != 0 {
			t.Errorf("%s: got %v, reported should be %v", c.name, got, c.want)
		}
	}
}
