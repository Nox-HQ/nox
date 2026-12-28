package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
	"github.com/nox-hq/nox/internal/testenv"
)

// Nobody but the calls in its block can call a local function (#1541).
func TestLocalFunctionWithLiterals(t *testing.T) {
	const (
		call  = `Has(c, "Items", "Size");`
		head  = `static void Has(SqliteConnection c, string table, string column) {`
		query = `cmd.CommandText = $"SELECT COUNT(1) FROM pragma_table_xinfo('{table}') WHERE name = '{column}'";`
	)
	with := func(call, head, query string) string {
		return "class A {\n static void Check(SqliteConnection c, string from) {\n " + call + "\n " + head +
			"\n using var cmd = c.CreateCommand();\n " + query + "\n cmd.ExecuteScalar();\n }\n }\n}\n"
	}
	for name, c := range map[string]struct {
		src  string
		want bool
	}{
		"literals":                 {with(call+"\n"+`Has(c, @"Items", "Name");`, head, query), false},
		"in a variable":            {with(call, head, strings.Replace(query, "cmd.CommandText", "var sql", 1)+"\n cmd.CommandText = sql;"), false},
		"joined":                   {with(call, head, `cmd.CommandText = "SELECT a FROM " + table + " WHERE b = 1";`), false},
		"in a new command":         {with(call, head, `using var d = new SqliteCommand("SELECT a FROM " + table, c); d.ExecuteScalar();`), false},
		"one bound":                {with(call, head, `cmd.CommandText = "SELECT a FROM " + table + " WHERE b = @b"; cmd.Parameters.AddWithValue("@b", column);`), false},
		"one from outside":         {with(call+` Has(c, from, "Name");`, head, query), true},
		"by its name":              {with(call+` Has(c, column: from, table: "Items");`, head, query), true},
		"put together":             {with(`Has(c, "a" + from, "Name");`, head, query), true},
		"filled in":                {with(`Has(c, $"{from}", "Name");`, head, query), true},
		"never called":             {with("", head, query), true},
		"never called, on a field": {with("", `static void Has(string table) {`, `cmd.CommandText = "SELECT a FROM " + table;`), true},
		"declared before":          {with(call, head, "string sql;\n sql = from;\n var e = c.CreateCommand();\n e.CommandText = sql;\n "+query), true},
		"added to it":              {with(call, head, "cmd.CommandText = \"SELECT a FROM t\";\n cmd.CommandText += \" WHERE b = \" + table;"), true},
		"in another object":        {with(call, head, `cmd.CommandText = new Text("SELECT a FROM " + table).With(from);`), true},
		"kept by an object":        {with(call, head, "var b = new Text(\"SELECT a FROM \" + table);\n var d = new SqliteCommand(b.Sql, c);\n d.ExecuteScalar();"), true},
		"called as @Has":           {with(call+` @Has(c, from, "Name");`, head, query), true},
		"called by escape":         {with(call+` \u0048as(c, from, "Name");`, head, query), true},
		"handed on":                {with(call+" run(Has);", head, query), true},
		"one of an object":         {with(call+` this.Has(c, from, "Name");`, head, query), true},
		"calls itself":             {with(call, head, query+` Has(c, table + column, "a");`), true},
		"bound, and set there":     {with(call, head, "helper.AddWithValue(ref table); "+query), true},
		"of a type of its own":     {with(call, strings.Replace(head, "string table", "Table table", 1), query), true},
		"set by a constructor":     {with(call, head, "var r = new ReadCommand(out table); "+query), true},
		"a command of the project": {with(call, head, "var r = new ShopCommand(\"SELECT 1 FROM \" + table); "+query), true},
		"a text of that name":      {with(call, head, "var r = new SqliteCommand(\"SELECT 1 FROM \" + c.CreateCommand, c); "+query), true},
		"in a type of its own":     {with(call, head, "SqlText sql = \"SELECT 1 FROM \" + table; var r = new SqliteCommand(sql, c); "+query), true},
		"another command":          {with(call, head, "var r = new SqliteCommand(\"SELECT 1 FROM \" + from, c); "+query), true},
		"may be null":              {with(call, strings.Replace(head, "string table", "string? table", 1), query), false},
		"given another":            {with(call, head, "table = from; "+query), true},
		"more in it":               {with(call, head, strings.Replace(query, "{column}", "{column}{from}", 1)), true},
		"in a format":              {with(call, head, strings.Replace(query, "{column}", "{column:from}", 1)), true},
		"more behind it":           {with(call, head, query+` cmd.CommandText += from;`), true},
		"more in between":          {with(call, head, strings.Replace(query, "cmd.CommandText", "var sql", 1)+" sql += from; cmd.CommandText = sql;"), true},
		"one more command":         {with(call, head, query+` cmd.CommandText = "SELECT a FROM " + from + table;`), true},
		"another type left out":    {with(call, head, "TimeSpan d = new(DateTime.Now.Ticks); "+query), false},
		"a type left out":          {with(call, head, query+` SqliteCommand d = new("SELECT 1 FROM " + from, c);`), true},
		"a field in a branch":      {with(call, head, "if (from == \"\")\n {\n var sql = \"SELECT 1 FROM \" + table;\n cmd.CommandText = sql;\n }\n else\n {\n sql = from;\n cmd.CommandText = sql;\n }"), true},
		"a field beside a block":   {with(call, head, "{\n var sql = \"SELECT 1 FROM \" + table;\n cmd.CommandText = sql;\n }\n cmd.CommandText = sql;"), true},
		"a sign nobody sees":       {with(call+" H\u200cas(c, from, \"a\");", head, query), true},
		"another function":         {with(call, head, `cmd.CommandText = string.Format("SELECT a FROM {0} {1}", table, from);`), true},
		"another's text":           {with(call, head, `cmd.CommandText = Add("SELECT a FROM " + table, from);`), true},
		"a list of them":           {with(call, strings.Replace(head, "string column", "params string[] column", 1), `cmd.CommandText = "SELECT a FROM " + table;`), true},
		"changed elsewhere":        {with(call, strings.Replace(head, "string table", "ref string table", 1), query), true},
		"by the connection":        {with(call, head, query+` Log(c);`), true},
		"a method":                 {"class A {\n void Check(SqliteConnection c) {\n " + call + "\n }\n " + head + "\n using var cmd = c.CreateCommand();\n " + query + "\n cmd.ExecuteScalar();\n }\n}\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			got := false
			for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("A.cs", lexctx.LangCSharp, []byte(c.src))) {
				got = got || f.Sink.RuleID == "TAINT-001"
			}
			if got != c.want {
				t.Errorf("reported = %v, want %v\n%s", got, c.want, c.src)
			}
		})
	}
}

// One text for many commands is judged once.
func TestLocalFunctionWithManyCommands(t *testing.T) {
	testenv.Linear(t, 4000, func(n int) func() {
		src := []byte("class A {\n static void Check(SqliteConnection c) {\n Has(c, \"a\");\n static void Has(SqliteConnection c, string table) {\n using var cmd = c.CreateCommand();\n var sql = \"SELECT a FROM \" + table;\n" +
			strings.Repeat(" cmd.CommandText = sql;\n", n) + " cmd.ExecuteScalar();\n }\n }\n}\n")
		return func() {
			units := []taint.Unit{{FuncName: "Has", Line: 4}}
			attachFixedCallers(lexctx.LangCSharp, units, src)
			if !units[0].FixedCallers {
				t.Error("not recognised")
			}
		}
	})
}

// Only the function itself is judged, not another one on its line.
func TestLocalFunctionBesideOthers(t *testing.T) {
	for name, want := range map[string]bool{"Has": true, "@Has": true, "F": false, "": false} {
		units := []taint.Unit{{FuncName: name, Line: 2}}
		attachFixedCallers(lexctx.LangCSharp, units, []byte("class A {\n public void F(SqliteConnection c) { Has(\"a\"); static void Has(string t) { using var d = new SqliteCommand(\"SELECT a FROM \" + t, c); d.ExecuteScalar(); }\n }\n}\n"))
		if units[0].FixedCallers != want {
			t.Errorf("%q: %v, want %v", name, units[0].FixedCallers, want)
		}
	}
	units := []taint.Unit{{FuncName: "Has", Line: 2}}
	attachFixedCallers(lexctx.LangCSharp, units, []byte("class A {\n public void Has(SqliteConnection c, string from) { Has(\"a\"); static void Has(string t) { using var d = new SqliteCommand(\"SELECT a FROM \" + t, c); d.ExecuteScalar(); }\n }\n}\n"))
	if units[0].FixedCallers {
		t.Error("a method of the same name on the line: fixed")
	}
}
