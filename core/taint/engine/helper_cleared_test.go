package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A function that cleans one argument and returns another as it is has cleaned nothing.
func TestAHelperClearsOnlyWhatEveryArgumentLoses(t *testing.T) {
	const a, b, c = "request.args.get('a')", "request.args.get('b')", "request.args.get('c')"
	for name, tc := range map[string]struct {
		def, call string
		want      bool
	}{
		"raw, quoted":                 {"def f(t, s):\n    return t + shlex.quote(s)", "f(" + a + ", " + b + ")", true},
		"quoted, raw":                 {"def f(s, t):\n    return shlex.quote(s) + t", "f(" + a + ", " + b + ")", true},
		"raw, quoted, quoted":         {"def f(t, s, u):\n    return t + shlex.quote(s) + shlex.quote(u)", "f(" + a + ", " + b + ", " + c + ")", true},
		"quoted, raw, quoted":         {"def f(s, t, u):\n    return shlex.quote(s) + t + shlex.quote(u)", "f(" + a + ", " + b + ", " + c + ")", true},
		"quoted, quoted, raw":         {"def f(s, u, t):\n    return shlex.quote(s) + shlex.quote(u) + t", "f(" + a + ", " + b + ", " + c + ")", true},
		"by name, raw first":          {"def f(s, t):\n    return shlex.quote(s) + t", "f(t=" + a + ", s=" + b + ")", true},
		"no such parameter, first":    {"def f(s):\n    return shlex.quote(s)", "f(x=" + a + ", s=" + b + ")", true},
		"no such parameter, last":     {"def f(s):\n    return shlex.quote(s)", "f(" + a + ", " + b + ")", true},
		"raw variable, quoted source": {"def f(t, s):\n    return t + shlex.quote(s)", "f(v, " + b + ")", true},
		"quoted source, raw variable": {"def f(s, t):\n    return shlex.quote(s) + t", "f(" + b + ", v)", true},
		"raw text of a variable":      {"def f(t, s):\n    return t + shlex.quote(s)", "f(v.strip(), " + b + ")", true},
		"two variables, raw first":    {"def f(t, s):\n    return t + shlex.quote(s)", "f(v, u)", true},
		"two variables, raw last":     {"def f(s, t):\n    return shlex.quote(s) + t", "f(u, v)", true},

		"three variables, raw last": {"def f(s, u, t):\n    return shlex.quote(s) + shlex.quote(u) + t", "f(u, z, v)", true},

		"three variables, all quoted":    {"def f(s, u, t):\n    return shlex.quote(s) + shlex.quote(u) + shlex.quote(t)", "f(u, z, v)", false},
		"two variables, both quoted":     {"def f(t, s):\n    return shlex.quote(t) + shlex.quote(s)", "f(u, v)", false},
		"variable quoted before":         {"def f(t, s):\n    return t + shlex.quote(s)", "f(q, " + b + ")", false},
		"both quoted":                    {"def f(t, s):\n    return shlex.quote(t) + shlex.quote(s)", "f(" + a + ", " + b + ")", false},
		"three quoted":                   {"def f(t, s, u):\n    return shlex.quote(t) + shlex.quote(s) + shlex.quote(u)", "f(" + a + ", " + b + ", " + c + ")", false},
		"fixed text, quoted source":      {"def f(t, s):\n    return t + shlex.quote(s)", "f('ls ', " + b + ")", false},
		"quoted variable, quoted source": {"def f(t, s):\n    return shlex.quote(t) + shlex.quote(s)", "f(v, " + b + ")", false},
		"clean variable, quoted source":  {"def f(t, s):\n    return t + shlex.quote(s)", "f(w, " + b + ")", false},
	} {
		src := "import os, shlex\nfrom flask import request\n\n" + tc.def + "\n\ndef go():\n    v = request.args.get('v')\n    u = request.args.get('u')\n    q = shlex.quote(v)\n    z = request.args.get('z')\n    w = 'ls'\n    x = " + tc.call + "\n    os.system('ls ' + x)\n"
		got := slices.Contains(ruleIDs(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.py", lexctx.LangPython, []byte(src)))), "TAINT-002")
		if got != tc.want {
			t.Errorf("%s: reported %v, want %v", name, got, tc.want)
		}
	}
}

// What a function cleans is clean everywhere, also where a check of it does not reach.
func TestAHelperCleansBeyondACheck(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want bool
	}{
		"cleaned":     {"return os.path.basename(s)", false},
		"not cleaned": {"return s.strip()", true},
	} {
		src := "import os\nfrom flask import request\n\ndef f(s):\n    " + tc.body + "\n\ndef go(a):\n    p = os.path.realpath(request.args.get('p'))\n" +
			"    if a:\n        if not p.startswith(BASE):\n            return None\n    x = f(p)\n    return open(x).read()\n"
		got := slices.Contains(ruleIDs(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.py", lexctx.LangPython, []byte(src)))), "TAINT-004")
		if got != tc.want {
			t.Errorf("%s: reported %v, want %v", name, got, tc.want)
		}
	}
}

// A source that stands in no argument is not cleaned by the function: a function of the
// file that is named like a source, or a language whose arguments are not walked.
func TestAHelperClearsNoSourceOutsideItsArguments(t *testing.T) {
	py := func(def, call string) string {
		return "import os, shlex\nfrom flask import request\n\n" + def + "\n\ndef go():\n    w = 'ls'\n    v = request.args.get('v')\n    q = shlex.quote(request.args.get('q'))\n    x = " + call + "\n    os.system('ls ' + x)\n"
	}
	for name, tc := range map[string]struct {
		file, src string
		want      bool
	}{
		"named like a source, no argument":           {"a.py", py("def input():\n    return request.args.get('a')", "input()"), true},
		"named like a source, a text":                {"a.py", py("def input(s):\n    return shlex.quote(s) + request.args.get('a')", "input('a')"), true},
		"named like a source, clean":                 {"a.py", py("def input(s):\n    return shlex.quote(s) + request.args.get('a')", "input(w)"), true},
		"named like a source, cleaned":               {"a.py", py("def input(s):\n    return s + request.args.get('a')", "input(q)"), true},
		"a method named like a source":               {"a.py", "import os, shlex\n\nclass A:\n    def get_argument(self, s):\n        return shlex.quote(s) + self.raw\n\n    def go(self):\n        x = self.get_argument('a')\n        os.system('ls ' + x)\n", true},
		"one of its own, raw":                        {"a.py", py("def f(s):\n    return shlex.quote(s) + request.args.get('b')", "f(request.args.get('a'))"), true},
		"one of its own, in a variable":              {"a.py", py("def f(s):\n    b = request.args.get('b')\n    return shlex.quote(s) + b", "f(request.args.get('a'))"), true},
		"one of its own, on one way":                 {"a.py", py("def f(s):\n    if s:\n        return shlex.quote(s)\n    return request.args.get('b')", "f(request.args.get('a'))"), true},
		"one of its own, and a variable":             {"a.py", py("def f(s):\n    return shlex.quote(s) + request.args.get('b')", "f(v)"), true},
		"a method like a source, given another":      {"a.py", "import os, shlex\nfrom flask import request\n\nclass A:\n    def get_argument(self, s):\n        return shlex.quote(s) + self.raw\n\n    def go(self):\n        x = self.get_argument(request.args.get('a'))\n        os.system('ls ' + x)\n", true},
		"one of its own, set again after":            {"a.py", py("def f(s):\n    b = request.args.get('b')\n    if s:\n        return shlex.quote(s) + b\n    b = 'x'\n    return shlex.quote(s) + b", "f(v)"), true},
		"one of its own, set further down":           {"a.py", py("def f(s):\n    b = 'x'\n    for i in s:\n        if i:\n            return shlex.quote(s) + b\n        b = request.args.get('b')\n    return shlex.quote(s)", "f(v)"), true},
		"named like the source in its argument":      {"a.py", py("def input(s):\n    return shlex.quote(s) + sys.stdin.readline()", "input(input('a'))"), true},
		"a method like that":                         {"a.py", "import os, shlex\n\nclass A:\n    def get_argument(self, s):\n        return shlex.quote(s) + self.raw\n\n    def go(self):\n        x = self.get_argument(self.get_argument('a'))\n        os.system('ls ' + x)\n", true},
		"the same source calls it":                   {"a.py", py("def f(s):\n    return shlex.quote(s)", "request.args.get('a').f(request.args.get('b'))"), true},
		"one of its own, on one way, and a variable": {"a.py", py("def f(s):\n    if s:\n        return shlex.quote(s)\n    return request.args.get('b')", "f(v)"), true},
		"one of another function":                    {"a.py", py("def g():\n    return request.args.get('b')\n\ndef f(s):\n    return shlex.quote(s) + g()", "f(v)"), true},
		"one of another, on one way":                 {"a.py", py("def g(a):\n    if a:\n        return 'a'\n    b = request.args.get('b')\n    return b\n\ndef f(s):\n    return shlex.quote(s) + g(1)", "f(request.args.get('a'))"), true},
		"one of another, no parameter":               {"a.py", py("def g():\n    if w:\n        return 'a'\n    b = request.args.get('b')\n    return b\n\ndef f(s):\n    return shlex.quote(s) + g()", "f(v)"), true},
		"the source calls it":                        {"a.py", py("def f(s):\n    return shlex.quote(s)", "request.args.get('a').f(w)"), true},
		"the source beside it":                       {"a.py", py("def f(s):\n    return shlex.quote(s)", "f(w) + request.args.get('a')"), true},

		"one of its own, cleaned":        {"a.py", py("def f(s):\n    b = request.args.get('b')\n    return shlex.quote(s) + shlex.quote(b)", "f(request.args.get('a'))"), false},
		"one of its own, cleaned before": {"a.py", py("def f(s):\n    b = shlex.quote(request.args.get('b'))\n    return shlex.quote(s) + b", "f(request.args.get('a'))"), false},
		"one of its own, not returned":   {"a.py", py("def f(s):\n    b = request.args.get('b')\n    log(b)\n    return shlex.quote(s)", "f(v)"), false},
		"by name, with a default":        {"a.py", py("def f(s):\n    return shlex.quote(s)", "f(s=request.args.get('a', 'b'))"), false},
		"by name, or a text":             {"a.py", py("def f(s):\n    return shlex.quote(s)", "f(s=request.args.get('a') or 'b')"), false},
		"in another call":                {"a.py", py("def f(s):\n    return shlex.quote(s)", "f(str(request.args.get('a')))"), false},
		"an attribute":                   {"a.py", py("def f(s):\n    return shlex.quote(s)", "f(request.args['a'])"), false},
	} {
		got := slices.Contains(ruleIDs(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(tc.file, lexctx.LangFromPath(tc.file), []byte(tc.src)))), "TAINT-002")
		if got != tc.want {
			t.Errorf("%s: reported %v, want %v", name, got, tc.want)
		}
	}
}

// If one way through a function returns the object the client filled, that may be what is
// copied: it counts as whole wherever its argument stands.
func TestOneParsedArgumentMakesTheResultWhole(t *testing.T) {
	const parse, raw = "if (a != null) return mapper.readValue(a, Form.class);", "return b;"
	for name, tc := range map[string]struct {
		call, params, body string
		want               bool
	}{
		"parsed, raw":        {"cookie, other", "String a, String b", parse + "\n    " + raw, true},
		"raw, parsed":        {"other, cookie", "String b, String a", parse + "\n    " + raw, true},
		"raw, raw, parsed":   {"other, other, cookie", "String b, String c, String a", parse + "\n    if (c != null) return c;\n    " + raw, true},
		"raw, raw":           {"cookie, other", "String a, String b", "if (a != null) return a;\n    " + raw, false},
		"a field of it, raw": {"cookie, other", "String a, String b", "if (a != null) return mapper.readValue(a, Form.class).getName();\n    " + raw, false},
	} {
		src := "import org.springframework.web.bind.annotation.*;\nimport org.springframework.beans.BeanUtils;\n\n@RestController\nclass C {\n  @PostMapping(\"/p\")\n" +
			"  public String save(@CookieValue(\"draft\") String cookie, @RequestParam String other) {\n    Object d = pick(" + tc.call + ");\n    BeanUtils.copyProperties(d, me);\n    return \"ok\";\n  }\n" +
			"  private Object pick(" + tc.params + ") {\n    " + tc.body + "\n  }\n}\n"
		if got := slices.Contains(analyzeRuleIDs(t, "src/main/java/C.java", lexctx.LangJava, src), "TAINT-014"); got != tc.want {
			t.Errorf("%s: reported %v, want %v", name, got, tc.want)
		}
	}
}

// Shell arguments are not walked, so nothing is known to stand in one.
func TestAHelperClearsNothingInShell(t *testing.T) {
	sum := newFuncSummary("f")
	sum.sanitizesClass[0] = map[taint.VulnClass]bool{taint.VulnCommandInjection: true}
	src := taint.Source{Call: "$1"}
	if got := NewStructuralEngine(nil).helperBindingCleared("shell", "f($1)", 1, &src, nil, map[string]*funcSummary{"f": sum}); len(got) > 0 {
		t.Errorf("cleared %v", got)
	}
}

// Making a text of a text leaves it raw, also beside a cleaned one.
func TestATextMadeOfATextIsRaw(t *testing.T) {
	py := func(def, x string) string {
		return "import os, shlex\nfrom flask import request\n\n" + def + "def go():\n    v = request.args.get('v')\n    x = " + x + "\n    os.system('ls ' + x)\n"
	}
	js := func(x string) string {
		return "const { execSync } = require('child_process');\napp.get('/', (req, res) => {\n  const v = req.query.v;\n  const x = " + x + ";\n  execSync('ls ' + x);\n});\n"
	}
	for name, tc := range map[string]struct {
		file, src string
		want      bool
	}{
		"py, beside a cleaned one":  {"a.py", py("", "shlex.quote(v) + str(v)"), true},
		"py, in the function":       {"a.py", py("def f(s):\n    m = shlex.quote(s) + str(s)\n    return m\n\n", "f(request.args.get('a'))"), true},
		"py, in the function, v":    {"a.py", py("def f(s):\n    m = shlex.quote(s) + str(s)\n    return m\n\n", "f(v)"), true},
		"js, beside a cleaned one":  {"a.js", js("shellescape([v]) + String(v)"), true},
		"py, cleaned, then a text":  {"a.py", py("", "str(shlex.quote(v))"), false},
		"py, a text, then cleaned":  {"a.py", py("", "shlex.quote(str(v))"), false},
		"py, both cleaned":          {"a.py", py("", "shlex.quote(v) + str(shlex.quote(v))"), false},
		"py, a text of a number":    {"a.py", py("", "shlex.quote(v) + str(int(v))"), false},
		"py, a text of the cleaned": {"a.py", py("def f(s):\n    return str(shlex.quote(s))\n\n", "f(v)"), false},
	} {
		got := slices.Contains(ruleIDs(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(tc.file, lexctx.LangFromPath(tc.file), []byte(tc.src)))), "TAINT-002")
		if got != tc.want {
			t.Errorf("%s: reported %v, want %v", name, got, tc.want)
		}
	}
}
