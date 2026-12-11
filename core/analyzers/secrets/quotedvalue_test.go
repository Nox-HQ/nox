package secrets

import "testing"

// SEC-080 read `"Password: " + encode(pw) + "..."` as a password assignment:
// the keyword and colon sit inside the first literal, so the quote it took as
// opening the value closed that literal, and the "password" was the code
// between two strings. Nox's own AUTHN-007 message tripped it, and on the
// RealVuln dev split all 5 matches of this shape were code, never a literal.
func TestSEC080IgnoresCodeBetweenTwoLiterals(t *testing.T) {
	joined := []struct{ path, line string }{
		{"Login.java", `String f = "(&(uid=" + u + ")(userPassword=" + encodeForLDAP(pw.trim()) + "))";`},
		{"User.java", `return "User{name=" + name + ", password=" + password + "}";`},
		{"msg.go", `return "Hard-coded password: " + hasherName(name) + " hashes a literal"`},
		{"auth.php", `$q = "user=" . $u . "&password=" . $pw . "&x=1";`},
		{"log.py", `print("password: ", generated_pw, "\n")`},
		{"init.lua", `local s = "password: " .. pw .. "\n"`},
	}
	for _, c := range joined {
		if reports(t, c.path, c.line+"\n", "SEC-080") {
			t.Errorf("%s: code joining two literals is reported as a password: %s", c.path, c.line)
		}
	}

	value := "q7v" + "k2m9x4p1"
	literals := []struct{ path, line string }{
		{"Config.java", `String password = "` + value + `";`},
		{"settings.py", `PASSWORD = "` + value + `"`},
		{"app.yaml", `password: "` + value + `"`},
		{"conn.go", `dsn := "host=db password='` + value + `' sslmode=disable"`},
		// An operator inside a value is still a value: only whitespace and an
		// operator at BOTH ends mark the code between two literals.
		{"a.js", `const pwd = "` + value + `+x"`},
		{"b.js", `const pwd = " + ` + value + `"`},
	}
	for _, c := range literals {
		if !reports(t, c.path, c.line+"\n", "SEC-080") {
			t.Errorf("%s: a hard-coded password literal is not reported: %s", c.path, c.line)
		}
	}
}
