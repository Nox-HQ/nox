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
		quoted2  = "def quoted2(s, raw):\n    r = shlex.quote(s)\n    return r + raw\n\n"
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
		{"by name", "a.py", lexctx.LangPython, py(quoted2, "    os.system(quoted2(raw='x', s=p))\n"), false},
		{"by name, spaced", "a.py", lexctx.LangPython, py(quoted2, "    os.system(quoted2(raw = 'x', s = p))\n"), false},
		{"in an f-string", "a.py", lexctx.LangPython, py(quoted, "    os.system(f'ls {quoted(p)} -l')\n"), false},
		{"in a format", "a.py", lexctx.LangPython, py(quoted, "    os.system('ls {}'.format(quoted(p)))\n"), false},
		{"in a percent format", "a.py", lexctx.LangPython, py(quoted, "    os.system('ls %s' % quoted(p))\n"), false},
		{"text behind it", "a.py", lexctx.LangPython, py(quoted, "    os.system('ls ' + quoted(p) + ' -l')\n"), false},
		{"in a path", "a.py", lexctx.LangPython, py(confined, "    open(os.path.join('/srv', confined(p, '/srv')))\n"), false},
		{"method of the same object", "a.py", lexctx.LangPython, "class A:\n    def quoted(self, s):\n        r = shlex.quote(s)\n        return r\n\n    def main(self):\n        p = request.args.get('p')\n        os.system('ls ' + self.quoted(p))\n", false},
		{"twice in an f-string", "a.py", lexctx.LangPython, py(quoted, "    os.system(f'cp {quoted(p)} {quoted(p)}')\n"), false},
		{"in a format behind text", "a.py", lexctx.LangPython, py(quoted, "    os.system('ls ' + '{}'.format(quoted(p)))\n"), false},
		{"in a format in parentheses", "a.py", lexctx.LangPython, py(quoted, "    os.system(('ls {}'.format(quoted(p))))\n"), false},
		{"own method through this, Java", "A.java", lexctx.LangJava, "class A {\n  static String clean(String s) {\n    String r = Encode.forHtml(s);\n    return r;\n  }\n  void doGet(HttpServletRequest req, HttpServletResponse res) {\n    String q = req.getParameter(\"q\");\n    res.getWriter().println(this.clean(q));\n  }\n}\n", false},
		{"joined by a text", "a.py", lexctx.LangPython, py(quoted, "    os.system(' '.join(('ls', quoted(p))))\n"), false},
		{"in parentheses", "a.py", lexctx.LangPython, py(quoted, "    os.system(('ls ' + quoted(p)) + ' -l')\n"), false},
		{"by name, PHP", "a.php", lexctx.LangPHP, "<?php\nfunction quoted($s, $raw) {\n  $r = escapeshellarg($s);\n  return $r . $raw;\n}\nfunction main() {\n  $p = $_GET['p'];\n  system(quoted(raw: 'x', s: $p));\n}\n", false},
		{"joined with a dot, PHP", "a.php", lexctx.LangPHP, "<?php\nfunction quoted($s) {\n  $r = escapeshellarg($s);\n  return $r;\n}\nfunction main() {\n  $p = $_GET['p'];\n  system('ls ' . quoted($p) . ' -l');\n}\n", false},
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
		{"by name, the raw one", "a.py", lexctx.LangPython, py(quoted2, "    os.system(quoted2(raw=p, s='x'))\n"), true},
		{"by name, the raw one, PHP", "a.php", lexctx.LangPHP, "<?php\nfunction quoted($s, $raw) {\n  $r = escapeshellarg($s);\n  return $r . $raw;\n}\nfunction main() {\n  $p = $_GET['p'];\n  system(quoted(raw: $p, s: 'x'));\n}\n", true},
		{"by a name it does not have", "a.py", lexctx.LangPython, py(quoted2, "    os.system(quoted2(other=p, s='x'))\n"), true},
		{"inside another call", "a.py", lexctx.LangPython, py(quoted, "    os.system(undo(quoted(p)))\n"), true},
		{"inside another call in a format", "a.py", lexctx.LangPython, py(quoted, "    os.system('ls {}'.format(undo(quoted(p))))\n"), true},
		{"a method called on it", "a.py", lexctx.LangPython, py(quoted, "    os.system(quoted(p).replace(\"'\", ''))\n"), true},
		{"a method called on the format", "a.py", lexctx.LangPython, py(quoted, "    os.system('ls {}'.format(quoted(p)).replace(\"'\", ''))\n"), true},
		{"the raw value with a method beside it", "a.py", lexctx.LangPython, py(quoted, "    os.system(p.strip() + quoted(p))\n"), true},
		{"a method called on it in parentheses", "a.py", lexctx.LangPython, py(quoted, "    os.system((quoted(p)).replace(\"'\", ''))\n"), true},
		{"a method called on the joined text", "a.py", lexctx.LangPython, py(quoted, "    os.system(('ls ' + quoted(p)).replace(\"'\", ''))\n"), true},
		{"a method called on the f-string", "a.py", lexctx.LangPython, py(quoted, "    os.system(f'ls {quoted(p)}'.replace(\"'\", ''))\n"), true},
		{"another object's method", "a.py", lexctx.LangPython, py(quoted, "    os.system(other.quoted(p))\n"), true},
		{"a method of a field", "a.py", lexctx.LangPython, py(quoted, "    os.system(self.other.quoted(p))\n"), true},
		{"a method of a result", "a.py", lexctx.LangPython, py(quoted, "    os.system(other().quoted(p))\n"), true},
		{"another object's format", "a.py", lexctx.LangPython, py(quoted, "    os.system(formatter.format(quoted(p)))\n"), true},
		{"a format of a result", "a.py", lexctx.LangPython, py(quoted, "    os.system(formatter().format(quoted(p)))\n"), true},
		{"another method of a text", "a.py", lexctx.LangPython, py(quoted, "    os.system('ls {}'.undo(quoted(p)))\n"), true},
		{"a bare format", "a.py", lexctx.LangPython, py(quoted, "    os.system(format(quoted(p)))\n"), true},
		{"unpacked", "a.py", lexctx.LangPython, py(quoted, "    os.system(quoted(*p))\n"), true},
		{"unpacked by name", "a.py", lexctx.LangPython, py(quoted, "    os.system(quoted(**p))\n"), true},
		{"unpacked, JS", "a.js", lexctx.LangJavaScript, js("  cp.exec('ls ' + esc(...q));\n"), true},
		{"another object's method, JS", "a.js", lexctx.LangJavaScript, js("  cp.exec('ls ' + other.esc(q));\n"), true},
		{"a part of it", "a.py", lexctx.LangPython, py(quoted, "    os.system('ls ' + quoted(p)[1:])\n"), true},
		{"a function of its own called join", "a.py", lexctx.LangPython, py(quoted+"def join(s):\n    t = undo(s)\n    return t\n\n", "    os.system(join(quoted(p)))\n"), true},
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
		{"above the check", "def f(p, strict):\n    real = os.path.realpath(p)\n    if strict:\n        return real\n    if os.path.commonpath([real, '/srv']) != '/srv':\n        raise SystemExit('outside')\n    return real\n", true},
		{"above the check, copied", "def f(p, strict):\n    real = os.path.realpath(p)\n    out = real\n    if strict:\n        return out\n    if os.path.commonpath([real, '/srv']) != '/srv':\n        raise SystemExit('outside')\n    return real\n", true},
		{"check in the return", "def f(p, strict):\n    real = os.path.realpath(p)\n    return real if os.path.commonpath([real, '/srv']) == '/srv' else None\n", false},
		{"above a second check, below the first", "def f(p, strict):\n    real = os.path.realpath(p)\n    if os.path.commonpath([real, '/srv']) != '/srv':\n        raise SystemExit('outside')\n    if strict:\n        return real\n    if os.path.commonpath([real, '/srv']) != '/srv':\n        raise SystemExit('outside')\n    return real\n", false},
		{"set again, above the check of that", "def f(p, strict):\n    real = os.path.realpath(p)\n    if os.path.commonpath([real, '/srv']) != '/srv':\n        raise SystemExit('outside')\n    if strict:\n        real = os.path.realpath(p)\n    if done(strict):\n        return real\n    if os.path.commonpath([real, '/srv']) != '/srv':\n        raise SystemExit('outside')\n    return real\n", true},
		{"above the check, through a function", "def same(s):\n    t = s\n    return t\n\ndef f(p, strict):\n    real = os.path.realpath(p)\n    out = same(real)\n    if strict:\n        return out\n    if os.path.commonpath([real, '/srv']) != '/srv':\n        raise SystemExit('outside')\n    return real\n", true},
		{"checked before it was set", "def f(p, strict):\n    real = ''\n    if os.path.commonpath([real, '/srv']) != '/srv':\n        raise SystemExit('outside')\n    real = os.path.realpath(p)\n    return real\n", true},
		{"empty at the end", "def f(p, strict):\n    real = os.path.realpath(p)\n    if os.path.commonpath([real, '/srv']) != '/srv':\n        raise SystemExit('outside')\n    if strict:\n        return real\n    real = ''\n    return real\n", false},
		{"raw in the next round", "def f(p, strict):\n    out = str(int(p))\n    while strict:\n        if done(strict):\n            return out\n        out = p\n    return ''\n", true},
		{"raw through a function further down", "def f(p, strict):\n    if not strict:\n        raw = same(p)\n        return raw\n" + check + "    return real\n\ndef same(s):\n    t = s\n    return t\n", true},
		{"checked through a function further down", "def f(p, strict):\n    if not strict:\n        out = inside(p)\n        return out\n" + check + "    return real\n\ndef inside(p):\n" + check + "    return real\n", false},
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
