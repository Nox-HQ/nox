package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// What a JavaScript function returns of the request is followed to where it is called (#1587).
func TestJavaScriptReturnedValues(t *testing.T) {
	const direct, set = "db.query(q(req));", "const x = q(req);\n  db.query(x);"
	for name, c := range map[string]struct {
		function, use string
		want          bool
	}{
		"a text":                 {"function q(req) {\n  return 'a ' + req.query.c;\n}\n", set, true},
		"right in the call":      {"function q(req) {\n  return 'a ' + req.query.c;\n}\n", direct, true},
		"a variable":             {"function q(req) {\n  const a = req.query.c;\n  return 'a ' + a;\n}\n", set, true},
		"in brackets":            {"function q(req) {\n  return(req.query.c);\n}\n", set, true},
		"on both ways":           {"function q(req) {\n  if (w) return req.query.c;\n  return req.query.d;\n}\n", set, true},
		"arrow with a body":      {"const q = (req) => {\n  return 'a ' + req.query.c;\n};\n", set, true},
		"in a block of one line": {"function q(req) {\n  if (w) { return req.query.c; }\n  return req.query.d;\n}\n", set, true},
		"at the end of a line":   {"function q(req) {\n  if (w) return 'a ' + req.query.c;\n  else return req.query.d;\n}\n", set, true},
		"typed":                  {"function q(req: Request): string {\n  return 'a ' + req.query.c;\n}\n", set, true},
		"arrow without braces":   {"const q = (req) => 'a ' + req.query.c;\n", set, true},
		"one name, no braces":    {"export const q = req => req.query.c;\n", direct, true},
		"async, no braces":       {"const q = async (req) => 'a ' + req.query.c;\n", "const x = await q(req);\n  db.query(x);", true},
		"typed, no braces":       {"const q = (req: Request): string => 'a ' + req.query.c;\n", set, true},
		"text of a parameter":    {"const q = (a) => 'a ' + a;\n", "const x = q(req.query.c);\n  db.query(x);", true},
		"number, no braces":      {"const q = (req) => Number(req.query.c);\n", set, false},
		"fixed, no braces":       {"const q = (req) => 'a';\n", set, false},
		"list of an arrow":       {"const q = xs.map((x) => req.query.c);\n", set, false},
		"arrow of an arrow":      {"const q = (req) => () => log(req.query.c);\n", set, false},
		"function expression":    {"const q = function (req) {\n  return 'a ' + req.query.c;\n};\n", set, true},
		"method":                 {"class A {\n  q(req) {\n    return 'a ' + req.query.c;\n  }\n}\n", "const x = a.q(req);\n  db.query(x);", true},
		"async":                  {"async function q(req) {\n  return 'a ' + req.query.c;\n}\n", "const x = await q(req);\n  db.query(x);", true},
		"below its use":          {"", set + "\n}\nfunction q(req) {\n  return 'a ' + req.query.c;", true},
		"on one way only":        {"function q(req) {\n  if (w) return 'a';\n  return req.query.c;\n}\n", set, false},
		"on one way, in a block": {"function q(req) {\n  if (w) { return 'a'; }\n  return req.query.c;\n}\n", set, false},
		"on one way, below":      {"function q(req) {\n  if (w) return req.query.c;\n  else return 'a';\n}\n", set, false},
		"a function on a line":   {"function q(req) {\n  log(function () { return req.query.c; });\n  return 'a';\n}\n", set, false},
		"what a condition reads": {"function q(req) {\n  if (req.query.c) return y;\n  return 'a';\n}\n", set, false},
		"in a case":              {"function q(req) {\n  switch (w) {\n    case 'a': return 'a';\n    default: return 1;\n  }\n  return req.query.c;\n}\n", set, false},
		"in a catch":             {"function q(req) {\n  try {\n    f();\n  } catch (e) { return 'a'; }\n  return req.query.c;\n}\n", set, false},
		"in every case":          {"function q(req) {\n  switch (w) {\n    case 'a': return req.query.a;\n    default: return req.query.b;\n  }\n}\n", set, true},
		"or a callback":          {"function q(req) {\n  if (w) return req.query.c;\n  return xs.map((a) => {\n    return 1;\n  });\n}\n", set, false},
		"or a promise":           {"function q(req) {\n  if (w) { return new Promise((r) => {\n    r();\n  }); }\n  return req.query.c;\n}\n", set, false},
		"named like return":      {"function q(req) {\n  returned = xs.map((a) => {\n    f();\n  });\n  return req.query.c;\n}\n", set, true},
		"named like async":       {"const q = asyncReq => 'a ' + asyncReq;\n", "const x = q(req.query.c);\n  db.query(x);", true},
		"or nothing":             {"function q(req) {\n  if (w) return;\n  return req.query.c;\n}\n", set, false},
		"or a number":            {"function q(req) {\n  if (w) return 1;\n  return req.query.c;\n}\n", set, false},
		"a fixed text":           {"function q(req) {\n  log(req.query.c);\n  return 'a';\n}\n", set, false},
		"made a number":          {"function q(req) {\n  return Number(req.query.c);\n}\n", set, false},
		"parsed as a number":     {"function q(req) {\n  return parseInt(req.query.c, 10);\n}\n", set, false},
		"a function within":      {"function q(req) {\n  xs.map((a) => {\n    return req.query.c;\n  });\n  return 'a';\n}\n", set, false},
		"a function given back":  {"function q(req) {\n  return () => {\n    log(req.query.c);\n  };\n}\n", set, false},
		"another function":       {"function p(req) {\n  return req.query.c;\n}\n", set, false},
		"bound":                  {"function q(req) {\n  return req.query.c;\n}\n", "const x = q(req);\n  db.query('SELECT $1', [x]);", false},
	} {
		src := c.function + "function h(req, res) {\n  " + c.use + "\n}\n"
		if got := slices.Contains(analyzeRuleIDs(t, "a.js", lexctx.LangJavaScript, src), "TAINT-001"); got != c.want {
			t.Errorf("%s: reported = %v, want %v\n%s", name, got, c.want, src)
		}
	}
}

// A sink in an arrow function without braces is found once, also behind its parameter.
func TestJavaScriptArrowSinkOnce(t *testing.T) {
	for src, want := range map[string]int{
		"const h = (req, res) => db.query('a ' + req.query.c);\n":                                           1,
		"const run = (c) => db.query('a ' + c);\napp.get('/a', (req, res) => {\n  run(req.query.c);\n});\n": 1,
		"const run = (c) => db.query('a ' + c);\napp.get('/a', (req, res) => {\n  run('b');\n});\n":         0,
		// A local one of the same name takes nothing from the function that has the sink.
		"function run(c) {\n  db.query('a ' + c);\n}\napp.get('/a', (req, res) => {\n  run(req.query.c);\n});\nfunction g() {\n  const run = (k) => cache[k];\n}\n": 1,
	} {
		n := 0
		for _, id := range analyzeRuleIDs(t, "a.js", lexctx.LangJavaScript, src) {
			if id == "TAINT-001" {
				n++
			}
		}
		if n != want {
			t.Errorf("reported %d times, want %d\n%s", n, want, src)
		}
	}
}
