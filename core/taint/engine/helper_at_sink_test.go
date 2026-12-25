package engine

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A local function's answer counts the same whether its result is kept first or
// given to the sink directly (#1408).
func TestHelperAtTheSink(t *testing.T) {
	const (
		confined = "def confined(p, root):\n    real = os.path.realpath(p)\n    if os.path.commonpath([real, root]) != root:\n        raise SystemExit('outside')\n    return real\n\n"
		joined   = "def joined(p, root):\n    return os.path.join(root, p)\n\n"
		quoted   = "def quoted(s):\n    r = shlex.quote(s)\n    return r\n\n"
	)
	py := func(helpers, body string) string {
		return helpers + "def main():\n    p = request.args.get('p')\n" + body
	}
	js := func(body string) string {
		return "const cp = require('child_process');\nconst shellQuote = require('shell-quote');\nfunction esc(s) {\n  const r = shellQuote.quote([s]);\n  return r;\n}\nfunction same(s) {\n  return 'x' + s;\n}\napp.get('/', (req, res) => {\n  const q = req.query.q;\n" + body + "});\n"
	}
	for _, tc := range []struct {
		name, path string
		lang       lexctx.Lang
		src        string
		reported   bool
	}{
		{"kept first", "a.py", lexctx.LangPython, py(confined, "    path = confined(p, '/srv')\n    open(path)\n"), false},
		{"given directly", "a.py", lexctx.LangPython, py(confined, "    open(confined(p, '/srv'))\n"), false},
		{"in a with", "a.py", lexctx.LangPython, py(confined, "    with open(confined(p, '/srv')) as fh:\n        fh.read()\n"), false},
		{"with a mode", "a.py", lexctx.LangPython, py(confined, "    open(confined(p, '/srv'), 'w')\n"), false},
		{"inside another call", "a.py", lexctx.LangPython, py(confined, "    open(str(confined(p, '/srv')))\n"), false},
		{"quoted for the shell", "a.py", lexctx.LangPython, py(quoted, "    os.system('ls ' + quoted(p))\n"), false},
		{"own method, Java", "A.java", lexctx.LangJava, "class A {\n  String clean(String s) {\n    String r = Encode.forHtml(s);\n    return r;\n  }\n  void doGet(HttpServletRequest req, HttpServletResponse res) {\n    String q = req.getParameter(\"q\");\n    res.getWriter().println(clean(q));\n  }\n}\n", false},
		{"escaped, JS", "a.js", lexctx.LangJavaScript, js("  cp.exec('ls ' + esc(q));\n"), false},

		{"no check in it, kept first", "a.py", lexctx.LangPython, py(joined, "    path = joined(p, '/srv')\n    open(path)\n"), true},
		{"no check in it", "a.py", lexctx.LangPython, py(joined, "    open(joined(p, '/srv'))\n"), true},
		{"function not in the file", "a.py", lexctx.LangPython, py("", "    open(confined(p, '/srv'))\n"), true},
		{"the value beside it", "a.py", lexctx.LangPython, py(confined, "    open(confined(p, '/srv') + p)\n"), true},
		{"the value beside it in a second call", "a.py", lexctx.LangPython, py(confined+joined, "    open(confined(p, '/srv') + joined(p, '/srv'))\n"), true},
		{"the value in the place that is not checked", "a.py", lexctx.LangPython, py(confined, "    open(confined('x', p))\n"), true},
		{"the value in a keyword beside it", "a.py", lexctx.LangPython, py(confined, "    open(confined(p, '/srv'), opener=p)\n"), true},
		{"a source beside it", "a.py", lexctx.LangPython, py(confined, "    open(confined('x', '/srv') + request.args.get('q'))\n"), true},
		{"a method of another object, Java", "A.java", lexctx.LangJava, "class A {\n  String clean(String s) {\n    String r = Encode.forHtml(s);\n    return r;\n  }\n  void doGet(HttpServletRequest req, HttpServletResponse res) {\n    String q = req.getParameter(\"q\");\n    res.getWriter().println(other.clean(q));\n  }\n}\n", true},
		{"another attack", "a.py", lexctx.LangPython, py(confined, "    os.system(confined(p, '/srv'))\n"), true},
		{"quoted, but given to open", "a.py", lexctx.LangPython, py(quoted, "    open(quoted(p))\n"), true},
		{"no escaping, JS", "a.js", lexctx.LangJavaScript, js("  cp.exec('ls ' + same(q));\n"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flows := NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(tc.path, tc.lang, []byte(tc.src)))
			if (len(flows) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v\n%s", len(flows) > 0, tc.reported, tc.src)
			}
		})
	}
}

// A function that returns the raw value on one path clears nothing (#1408).
func TestHelperWithSeveralReturns(t *testing.T) {
	const check = "    real = os.path.realpath(p)\n    if os.path.commonpath([real, '/srv']) != '/srv':\n        raise SystemExit('outside')\n"
	for _, tc := range []struct {
		name, helper string
		reported     bool
	}{
		{"checked on both", "def f(p, strict):\n" + check + "    if strict:\n        return real\n    return real\n", false},
		{"a constant on one", "def f(p, strict):\n    if strict:\n        return None\n" + check + "    return real\n", false},
		{"raw first", "def f(p, strict):\n    if not strict:\n        return p\n" + check + "    return real\n", true},
		{"raw last", "def f(p, strict):\n    if strict:\n        real = os.path.realpath(p)\n        if os.path.commonpath([real, '/srv']) != '/srv':\n            raise SystemExit('outside')\n        return real\n    return p\n", true},
		{"raw under the same name first", "def f(p, strict):\n    real = p\n    if not strict:\n        return real\n" + check + "    return real\n", true},
		{"raw once a loop has run", "def f(p, strict):\n    out = ''\n    while strict:\n        if done(strict):\n            return out\n        out = out + p\n", true},
		{"raw beside it in one return", "def f(p, strict):\n" + check + "    return real + p\n", true},
	} {
		for form, use := range map[string]string{"kept": "    path = f(p, strict)\n    open(path)\n", "given": "    open(f(p, strict))\n"} {
			t.Run(tc.name+", "+form, func(t *testing.T) {
				src := tc.helper + "\ndef main(strict):\n    p = request.args.get('p')\n" + use
				flows := NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.py", lexctx.LangPython, []byte(src)))
				if (len(flows) > 0) != tc.reported {
					t.Errorf("reported = %v, want %v\n%s", len(flows) > 0, tc.reported, src)
				}
			})
		}
	}
}
