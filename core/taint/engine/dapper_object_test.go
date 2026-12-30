package engine

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// What stands in new { … } behind the text of a query is bound to it, and no text (#1600).
func TestCSharpValuesOfAnObject(t *testing.T) {
	for _, c := range []struct {
		name, call string
		reported   bool
	}{
		{"by its name", `connection.ExecuteScalar<int>(sql, new { name })`, false},
		{"by another name", `connection.ExecuteScalar<int>("SELECT 1 FROM t WHERE a = @a", new { a = name })`, false},
		{"beside others", `connection.ExecuteReader(sql, new { b = 1, a = name }, tx)`, false},
		{"over lines", "connection.ExecuteScalar<int>(sql, new\n    {\n      a = name\n    })", false},
		{"at the call", `connection.ExecuteScalar<int>(sql, new { a = Request.Query["b"] })`, false},

		{"in the text", `connection.ExecuteScalar<int>("SELECT 1 FROM t WHERE a = " + name)`, true},
		{"in the text, with values", `connection.ExecuteScalar<int>("SELECT 1 FROM t WHERE a = " + name, new { b = 1 })`, true},
		{"in both", `connection.ExecuteScalar<int>("SELECT 1 FROM t WHERE a = " + name, new { name })`, true},
		{"in both, at the call", `connection.ExecuteScalar<int>("SELECT 1 FROM t WHERE a = " + Request.Query["b"], new { a = Request.Query["b"] })`, true},
		{"the text by its name", `connection.ExecuteScalar<int>(param: new { name }, sql: "SELECT 1 FROM t WHERE a = " + name)`, true},
		{"a helper", `SqlHelper.ExecuteScalar(connection, name)`, true},
		{"a helper that takes the kind first", `SqlHelper.ExecuteReader(connection, CommandType.Text, "SELECT 1 FROM t WHERE a = " + name)`, true},
		{"an object with a type", `helper.ExecuteScalar(connection, new Command { Text = "SELECT 1 FROM t WHERE a = " + name })`, true},
		{"a helper that takes the text in an object", `helper.ExecuteScalar(connection, new { Text = "SELECT 1 FROM t WHERE a = " + name })`, true},
		{"and beside a connection", `helper.ExecuteScalar(connection.ExecuteScalar<int>(sql), new { Text = "SELECT 1 FROM t WHERE a = " + name })`, true},
		{"the only argument", `helper.ExecuteScalar(new { Text = "SELECT 1 FROM t WHERE a = " + name })`, true},
		{"a part of an object", `helper.ExecuteScalar(connection, new { Text = "SELECT 1 FROM t WHERE a = " + name }.Text)`, true},
	} {
		src := "using Dapper;\npublic class A : Controller {\n  public IActionResult Show() {\n    var name = Request.Query[\"name\"];\n    var sql = \"SELECT 1 FROM t WHERE a = @name\";\n    var n = " + c.call + ";\n    return Ok(n);\n  }\n}\n"
		if got := reportsRule(t, "A.cs", lexctx.LangCSharp, src, "TAINT-001"); got != c.reported {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.reported)
		}
	}
	info := taint.SinkArgInfo{PositionalArgs: []string{"a", "new { name }"}}
	if !boundInObject([]string{"c.ExecuteScalar", "DbConnection.ExecuteScalar"}, &taint.Sink{Call: "ExecuteScalar"}, info, "name") ||
		boundInObject([]string{"c.Start", "DbConnection.Start"}, &taint.Sink{Call: "Start"}, info, "name") {
		t.Error("only the calls that take the text of a query may leave out an object")
	}
	info.PositionalArgs[1] = "new { name }.name + name"
	if boundInObject([]string{"c.ExecuteScalar", "DbConnection.ExecuteScalar"}, &taint.Sink{Call: "ExecuteScalar"}, info, "name") {
		t.Error("what goes on behind an object is no object")
	}
}
