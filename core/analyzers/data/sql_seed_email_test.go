package data

import "testing"

// TestAnEmailInASQLInsertIsSeedData: a .sql script's INSERT rows are the
// records the script creates -- the demo admin, the sample users a schema
// ships with -- and the scan already treats e-mail in seed data as made up
// (core.IsSeedDataPath). Those scripts are named after the project
// (ry_20260417.sql, mall.sql, moduleSchemas.sql), so their path does not say
// so; the statement does. RealVuln development split: 198 DATA-001 findings,
// every one on an INSERT line of a bootstrap script, none matching a label.
func TestAnEmailInASQLInsertIsSeedData(t *testing.T) {
	for name, body := range map[string]string{
		"one-line insert": "INSERT INTO `sys_user` (`user_id`, `email`) VALUES (1, 'ry@company.com');\n",
		"lower case, multi-row": "create table users (id int, email varchar(64));\n" +
			"insert into users (id, email) values\n" +
			"  (1, 'alice@company.com'),\n" +
			"  (2, 'bob@company.com');\n",
		"replace into":                     "REPLACE INTO users VALUES (3, 'carol@company.com');\n",
		"T-SQL batch":                      "SET IDENTITY_INSERT [dbo].[def_user] ON\nGO\nINSERT INTO [dbo].[def_user] VALUES (N'1', N'erin@company.com')\nGO\n",
		"after a comment and a blank line": "-- default users\n\nINSERT INTO users VALUES (4, 'dave@company.com');\n",
	} {
		if dataFired(t, "sql/app.sql", body) {
			t.Errorf("%s: DATA-001 reported a seed row", name)
		}
	}

	for name, c := range map[string]struct{ path, body string }{
		// The statement ended; what follows is not a row.
		"after the insert": {"sql/app.sql", "INSERT INTO users VALUES (1, 'a@company.com');\n" +
			"-- owner: dba@company.com\n"},
		"update":                      {"sql/app.sql", "UPDATE users SET email = 'dba@company.com' WHERE id = 1;\n"},
		"not a sql script":            {"src/Users.java", "String q = \"INSERT INTO users VALUES (1, 'dba@company.com')\";\n"},
		"insert outside a sql script": {"docs/setup.md", "INSERT INTO users VALUES (1, 'dba@company.com');\n"},
	} {
		if !dataFired(t, c.path, c.body) {
			t.Errorf("%s: DATA-001 not reported", name)
		}
	}
}
