package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

func taintRule(t *testing.T, file, src, rule string) bool {
	t.Helper()
	units := ExtractUnits(file, lexctx.LangFromPath(file), []byte(src))
	return slices.ContainsFunc(NewStructuralEngine(taint.MustDefault()).AnalyzeFile(units), func(f taint.Flow) bool { return f.Sink.RuleID == rule })
}

func indentBy(s, by string) string { return by + strings.ReplaceAll(s, "\n", "\n"+by) }

// Which uses of a value a check of it covers (#1442).
func TestWhatACheckCovers(t *testing.T) {
	const open = "\nopen(real)"
	pyHelper := func(body string) string {
		return "def confined(p, root, strict):\n" + indentBy(body, "    ") + "\n\ndef go():\n    x = confined(request.args.get('f'), '/srv', False)\n    open(x)\n"
	}
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"leaves":                    {"if not real.startswith(root):\n    raise ValueError()" + open, false},
		"leaves, on the line":       {"if not real.startswith(root): return None" + open, false},
		"logs, then leaves":         {"if not real.startswith(root):\n    print('outside')\n    return None" + open, false},
		"inside":                    {"if real.startswith(root):\n    open(real)", false},
		"calls something":           {"if not real.startswith(root):\n    refuse('outside')" + open, false},
		"sets something":            {"ok = True\nif not real.startswith(root):\n    ok = False\nif not ok:\n    return None" + open, false},
		"logs, else leaves":         {"if real.startswith(root):\n    print('inside')\nelse:\n    return None" + open, false},
		"logs, elif":                {"if real.startswith(root):\n    print('inside')\nelif True:\n    return None" + open, false},
		"kept in a variable":        {"ok = real.startswith(root)\nif not ok:\n    return None" + open, false},
		"assert":                    {"assert real.startswith(root)" + open, false},
		"in a loop":                 {"for r in roots:\n    if not real.startswith(r):\n        return None" + open, false},
		"in a try":                  {"try:\n    if not real.startswith(root):\n        return None\nexcept OSError:\n    return None" + open, false},
		"if there is a value":       {"if real:\n    if not real.startswith(root):\n        return None" + open, false},
		"if there is a name":        {"if name:\n    if not real.startswith(root):\n        return None" + open, false},
		"in both branches":          {"if strict:\n    if not real.startswith(root):\n        return None\nelse:\n    if not real.startswith(other):\n        return None" + open, false},
		"in a branch, used there":   {"if strict:\n    if not real.startswith(root):\n        return None\n    open(real)", false},
		"in a branch, then for all": {"if strict:\n    if not real.startswith(root):\n        return None\nif not real.startswith(root):\n    return None" + open, false},

		"only logs":               {"if not real.startswith(root):\n    print('outside')" + open, true},
		"only logs, logger":       {"if not real.startswith(root):\n    logger.warning(\n        'outside %s',\n        real,\n    )" + open, true},
		"does nothing":            {"if not real.startswith(root):\n    pass" + open, true},
		"only logs, on the line":  {"if not real.startswith(root): print('outside')" + open, true},
		"above the check":         {"open(real)\nif not real.startswith(root):\n    return None", true},
		"above, copied":           {"r = real\nopen(r)\nif not real.startswith(root):\n    return None", true},
		"in a branch only":        {"if strict:\n    if not real.startswith(root):\n        return None" + open, true},
		"in a branch, copied":     {"if strict:\n    if not real.startswith(root):\n        return None\nr = real\nopen(r)", true},
		"cleaned as well":         {"n = os.path.basename(real)\nopen(n)\nif not real.startswith(root):\n    return None", false},
		"built from it":           {"p = os.path.join(real, 'a')\nif not real.startswith(root):\n    return None", false},
		"of two, one above":       {"b = os.path.realpath(request.args.get('g'))\nif not real.startswith(root):\n    return None\np = real + b\nopen(p)\nif not b.startswith(root):\n    return None", true},
		"of two, the other above": {"b = os.path.realpath(request.args.get('g'))\nif not b.startswith(root):\n    return None\np = real + b\nopen(p)\nif not real.startswith(root):\n    return None", true},
		"of two, one in a branch": {"b = os.path.realpath(request.args.get('g'))\nif not b.startswith(root):\n    return None\nif strict:\n    if not real.startswith(root):\n        return None\np = real + b\nopen(p)", true},
		"of two, both below":      {"b = os.path.realpath(request.args.get('g'))\nif not real.startswith(root):\n    return None\nif not b.startswith(root):\n    return None\np = real + b\nopen(p)", false},
		"a function above":        {"read(real)\nif not real.startswith(root):\n    return None", true},
		"in an elif only":         {"if a:\n    pass\nelif strict:\n    if not real.startswith(root):\n        return None" + open, true},
	} {
		src := "def read(p):\n    open(p)\n\ndef go(strict, root, roots, other, a):\n    name = request.args.get('f')\n    real = os.path.realpath(name)\n" + indentBy(c.body, "    ") + "\n"
		if got := taintRule(t, "a.py", src, "TAINT-004"); got != c.want {
			t.Errorf("python, %s: reported %v, want %v", name, got, c.want)
		}
	}
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"leaves":           {"real = os.path.realpath(p)\nif not real.startswith(root):\n    raise ValueError()\nreturn real", false},
		"in a branch, all": {"real = os.path.realpath(p)\nif strict:\n    if not real.startswith(root):\n        raise ValueError()\n    return real\nreturn None", false},
		"only logs":        {"real = os.path.realpath(p)\nif not real.startswith(root):\n    print('outside')\nreturn real", true},
		"in a branch only": {"real = os.path.realpath(p)\nif strict:\n    if not real.startswith(root):\n        raise ValueError()\nreturn real", true},
	} {
		if got := taintRule(t, "a.py", pyHelper(c.body), "TAINT-004"); got != c.want {
			t.Errorf("python helper, %s: reported %v, want %v", name, got, c.want)
		}
	}
	js := func(body string) string {
		return "function go(req, res, strict) {\n  const real = path.resolve(root, req.query.f);\n" + body + "\n}\n"
	}
	java := func(body string) string {
		return "class A {\n  void go(HttpServletRequest request, boolean strict) {\n    Path real = Paths.get(root, request.getParameter(\"f\")).normalize();\n" + body + "\n  }\n}\n"
	}
	php := func(body string) string {
		return "<?php\nfunction go($strict) {\n  $real = realpath($_GET['f']);\n" + body + "\n}\n"
	}
	gosrc := func(body string) string {
		return "package a\n\nfunc go1(w http.ResponseWriter, r *http.Request, strict bool) {\n\treal := filepath.Clean(r.FormValue(\"f\"))\n" + body + "\n}\n"
	}
	for name, c := range map[string]struct {
		file, src string
		want      bool
	}{
		"js leaves":                          {"a.js", js("  if (!real.startsWith(root)) {\n    return res.send(403);\n  }\n  fs.readFileSync(real);"), false},
		"js inside":                          {"a.js", js("  if (real.startsWith(root)) {\n    fs.readFileSync(real);\n  }"), false},
		"js logs, else":                      {"a.js", js("  if (real.startsWith(root)) {\n    console.log('in');\n  } else {\n    return;\n  }\n  fs.readFileSync(real);"), false},
		"js only logs":                       {"a.js", js("  if (!real.startsWith(root)) {\n    console.warn('outside', real);\n  }\n  fs.readFileSync(real);"), true},
		"js nothing":                         {"a.js", js("  if (!real.startsWith(root)) {\n    // later\n  }\n  fs.readFileSync(real);"), true},
		"js no semicolons, loop":             {"a.js", js("  if (strict) log('x')\n  for (const r of roots) {\n    if (!real.startsWith(r)) {\n      return\n    }\n  }\n  fs.readFileSync(real)"), false},
		"js no semicolons, if":               {"a.js", js("  if (real) log('x')\n  if (strict) {\n    if (!real.startsWith(root)) {\n      return\n    }\n  }\n  fs.readFileSync(real)"), true},
		"js all in the branch":               {"a.js", "function go(req, res, strict) {\n  let real;\n  if (strict) {\n    real = path.resolve(root, req.query.f);\n    if (!real.startsWith(root)) {\n      return;\n    }\n  }\n  fs.readFileSync(real);\n}\n", false},
		"js built and checked in a function": {"a.js", "function load(name) {\n  const p = path.resolve(path.join(root, name));\n  if (!p.startsWith(root)) {\n    throw new Error('x');\n  }\n  return fs.readFileSync(p);\n}\nfunction go(req, res) {\n  load(req.query.f);\n}\n", false},
		"js built, checked and read":         {"a.js", "function load(name) {\n  const p = path.resolve(path.join(root, name));\n  if (!p.startsWith(root)) {\n    throw new Error('x');\n  }\n  const z = fs.readFileSync(p);\n  return p + z;\n}\nfunction go(req, res) {\n  load(req.query.f);\n}\n", false},
		"js built in a function":             {"a.js", "function load(name) {\n  const p = path.resolve(path.join(root, name));\n  return fs.readFileSync(p);\n}\nfunction go(req, res) {\n  load(req.query.f);\n}\n", true},
		"js above":                           {"a.js", js("  fs.readFileSync(real);\n  if (!real.startsWith(root)) {\n    return;\n  }"), true},
		"js in a branch":                     {"a.js", js("  if (strict) {\n    if (!real.startsWith(root)) {\n      return;\n    }\n  }\n  fs.readFileSync(real);"), true},
		"java leaves":                        {"A.java", java("    if (!real.startsWith(root)) {\n      throw new E();\n    }\n    Files.readString(real);"), false},
		"java only logs":                     {"A.java", java("    if (!real.startsWith(root)) {\n      log.warn(\"outside\");\n    }\n    Files.readString(real);"), true},
		"java in a branch":                   {"A.java", java("    if (strict) {\n      if (!real.startsWith(root)) {\n        throw new E();\n      }\n    }\n    Files.readString(real);"), true},
		"php leaves":                         {"a.php", php("  if (!str_starts_with($real, BASE)) {\n    die();\n  }\n  readfile($real);"), false},
		"php only logs":                      {"a.php", php("  if (!str_starts_with($real, BASE)) {\n    error_log('outside');\n  }\n  readfile($real);"), true},
		"php in a branch":                    {"a.php", php("  if ($strict) {\n    if (!str_starts_with($real, BASE)) {\n      die();\n    }\n  }\n  readfile($real);"), true},
		"go in a branch, used there":         {"a.go", gosrc("\tif strict {\n\t\tif !strings.HasPrefix(real, root) {\n\t\t\treturn\n\t\t}\n\t\tos.ReadFile(real)\n\t}"), false},
		"go if there is one":                 {"a.go", gosrc("\tif real != \"\" {\n\t\tif !strings.HasPrefix(real, root) {\n\t\t\treturn\n\t\t}\n\t}\n\tos.ReadFile(real)"), false},
		"go in a loop":                       {"a.go", gosrc("\tif strict {\n\t\tprepare()\n\t}\n\tfor _, root := range roots {\n\t\tif !strings.HasPrefix(real, root) {\n\t\t\treturn\n\t\t}\n\t}\n\tos.ReadFile(real)"), false},
		"go leaves":                          {"a.go", gosrc("\tif !strings.HasPrefix(real, root) {\n\t\treturn\n\t}\n\tos.ReadFile(real)"), false},
		"go fatal":                           {"a.go", gosrc("\tif !strings.HasPrefix(real, root) {\n\t\tlog.Fatal(\"outside\")\n\t}\n\tos.ReadFile(real)"), false},
		"go only logs":                       {"a.go", gosrc("\tif !strings.HasPrefix(real, root) {\n\t\tlog.Printf(\"outside %s\", real)\n\t}\n\tos.ReadFile(real)"), true},
		"go in a branch":                     {"a.go", gosrc("\tif strict {\n\t\tif !strings.HasPrefix(real, root) {\n\t\t\treturn\n\t\t}\n\t}\n\tos.ReadFile(real)"), true},
		"rails download name":                {"a.rb", "def show\n  send_file report, filename: params[:name]\nend\n", false},
		"rails download path":                {"a.rb", "def show\n  send_file params[:name], filename: 'a.pdf'\nend\n", true},
		"rails other option":                 {"a.rb", "def show\n  send_file report, path: params[:name]\nend\n", true},
		"rails path, brackets":               {"a.rb", "def show\n  send_file(params[:name])\nend\n", true},
	} {
		if got := taintRule(t, c.file, c.src, "TAINT-004"); got != c.want {
			t.Errorf("%s: reported %v, want %v", name, got, c.want)
		}
	}
}

// A cleaning call in the return counts for what stands in it (#1442).
func TestCleanedInTheReturn(t *testing.T) {
	for name, c := range map[string]struct {
		ret  string
		want bool
	}{
		"cleaned":               {"shlex.quote(s)", false},
		"cleaned, joined":       {"'-n ' + shlex.quote(s)", false},
		"cleaned, trimmed":      {"shlex.quote(s.strip())", false},
		"cleaned, inside":       {"str(shlex.quote(s))", false},
		"twice":                 {"shlex.quote(s) + shlex.quote(s)", false},
		"and raw":               {"shlex.quote(s) + s", true},
		"or raw":                {"s if fast else shlex.quote(s)", true},
		"trimmed only":          {"s.strip()", true},
		"cleaned, then trimmed": {"shlex.quote(s).strip()", false},
		"for another use":       {"html.escape(s)", true},
		"raw":                   {"s", true},
	} {
		src := "def quoted(s, fast=False):\n    return " + c.ret + "\n\ndef go():\n    x = quoted(request.args.get('p'))\n    os.system('ls ' + x)\n"
		if got := taintRule(t, "a.py", src, "TAINT-002"); got != c.want {
			t.Errorf("%s: reported %v, want %v", name, got, c.want)
		}
	}
	mixed := "def quoted(s, fast):\n    if fast:\n        return s\n    return shlex.quote(s)\n\ndef go():\n    x = quoted(request.args.get('p'), True)\n    os.system('ls ' + x)\n"
	if !taintRule(t, "a.py", mixed, "TAINT-002") {
		t.Error("one return cleaned, another raw: not reported")
	}
	for call, want := range map[string]bool{
		"quoted(request.args.get('p'))":                         false,
		"quoted(s=request.args.get('p'))":                       false,
		"quoted(request.args.get('p')) + request.args.get('q')": true,
		"quoted('a', request.args.get('p'))":                    true,
		"quoted(request.args.get('p'), request.args.get('q'))":  true,
		"quoted(*request.args.getlist('p'))":                    true,
		"quoted(request.args.get('p')) + other":                 true,
		"unquote(quoted(request.args.get('p')))":                true,
	} {
		src := "def quoted(s, t=''):\n    return shlex.quote(s) + t\n\ndef go():\n    other = request.args.get('q')\n    x = " + call + "\n    os.system('ls ' + x)\n"
		if got := taintRule(t, "a.py", src, "TAINT-002"); got != want {
			t.Errorf("x = %s: reported %v, want %v", call, got, want)
		}
	}
	// What a function does inside is judged by itself, however it cleans what it returns.
	inside := "def quoted(s):\n    os.system('ls ' + s)\n    return shlex.quote(s)\n\ndef go():\n    p = request.args.get('p')\n    x = quoted(p)\n"
	if !taintRule(t, "a.py", inside, "TAINT-002") {
		t.Error("a function that runs the raw value and returns a clean one: not reported")
	}
	for name, c := range map[string]struct{ file, src string }{
		"js":  {"a.js", "function clean(s) {\n  return encodeURIComponent(s);\n}\nfunction go(req, res) {\n  const x = clean(req.query.p);\n  res.send('<b>' + x);\n}\n"},
		"php": {"a.php", "<?php\nfunction clean($s) {\n  return htmlspecialchars($s);\n}\nfunction go() {\n  $x = clean($_GET['p']);\n  echo $x;\n}\n"},
	} {
		if taintRule(t, c.file, c.src, "TAINT-003") {
			t.Errorf("%s: a value cleaned in the return is reported", name)
		}
	}
}

// A canonicalized path is still the path it was made of.
func TestACanonicalPathIsTheValue(t *testing.T) {
	for body, want := range map[string]bool{
		"open(real)": true,
		"if not real.startswith(root):\n        return\n    open(real)":           false,
		"if not real.startswith(root):\n        print('outside')\n    open(real)": true,
	} {
		src := "def show(p, root):\n    real = os.path.realpath(p)\n    " + body + "\n\ndef go():\n    name = request.args.get('f')\n    show(name, '/srv')\n"
		if got := taintRule(t, "a.py", src, "TAINT-004"); got != want {
			t.Errorf("%s: reported %v, want %v", body, got, want)
		}
	}
}
