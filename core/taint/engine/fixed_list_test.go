package engine

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// fixedListLang is one language's handler: a value `kind` from the request, the
// lines under test, and a shell command (Python: a file) built from it.
type fixedListLang struct {
	file, before, after, indent, rule string
	lang                              lexctx.Lang
}

var fixedListLangs = map[string]fixedListLang{
	"python": {"a.py", "from flask import request\nTOP\ndef h():\n    kind = request.args.get('kind')\n", "    open('uploads/' + kind, 'wb')\n", "    ", "TAINT-004", lexctx.LangPython},
	"js":     {"a.js", "const { exec } = require('child_process');\nTOP\nfunction h(req, res) {\n  const kind = req.query.kind;\n", "  exec('ls ' + kind);\n}\n", "  ", "TAINT-002", lexctx.LangJavaScript},
	"java":   {"A.java", "class A {\n  TOP\n  void h(HttpServletRequest request) throws Exception {\n    String kind = request.getParameter(\"kind\");\n", "    Runtime.getRuntime().exec(\"ls \" + kind);\n  }\n}\n", "    ", "TAINT-002", lexctx.LangJava},
	"kotlin": {"a.kt", "TOP\nfun h(request: HttpServletRequest) {\n    val kind = request.getParameter(\"kind\")\n", "    Runtime.getRuntime().exec(\"ls \" + kind)\n}\n", "    ", "TAINT-002", lexctx.LangKotlin},
	"ruby":   {"a.rb", "TOP\nclass A < ApplicationController\n  def h\n    kind = params[:kind]\n", "    system(\"ls \" + kind)\n  end\nend\n", "    ", "TAINT-002", lexctx.LangRuby},
	"php":    {"a.php", "<?php\nTOP\nfunction h() {\n  $kind = $_GET['kind'];\n", "  system(\"ls \" . $kind);\n}\n", "  ", "TAINT-002", lexctx.LangPHP},
	"csharp": {"A.cs", "class A : Controller {\n  TOP\n  public void H() {\n    var kind = Request.Query[\"kind\"];\n", "    Process.Start(\"ls \" + kind);\n  }\n}\n", "    ", "TAINT-002", lexctx.LangCSharp},
	"go":     {"a.go", "package a\n\nTOP\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tkind := r.FormValue(\"kind\")\n", "\texec.Command(\"sh\", \"-c\", \"ls \"+kind).Run()\n}\n", "\t", "TAINT-002", lexctx.LangGo},
}

func (l *fixedListLang) source(top, check string) string {
	var b strings.Builder
	b.WriteString(strings.Replace(l.before, "TOP", top, 1))
	for line := range strings.Lines(check + "\n") {
		if strings.TrimSpace(line) != "" {
			b.WriteString(l.indent)
		}
		b.WriteString(line)
	}
	return b.String() + l.after
}

// A value that is one of the program's own literals carries nothing of the
// request into any sink (#1454). Quiet when every way past the check has
// compared the value itself; reported when one hasn't, or can't be read.
func TestAValueCheckedAgainstAFixedList(t *testing.T) {
	for _, c := range []struct {
		lang, name, top, check string
		reported               bool
	}{
		{"python", "no check", "", "", true},
		{"python", "inline set", "", "if kind not in {'photo', 'invoice'}:\n    raise ValueError('bad')", false},
		{"python", "inline tuple", "from flask import abort", "if kind not in ('photo', 'invoice'):\n    abort(400)", false},
		{"python", "not … in", "", "if not kind in ['photo', 'invoice']:\n    return None", false},
		{"python", "named", "KINDS = {'photo', 'invoice'}", "if kind not in KINDS:\n    log(kind)\n    raise ValueError('bad')", false},
		{"python", "named, several lines", "KINDS = [\n    'photo',  # a picture\n    'invoice',\n]", "if kind not in KINDS:\n    raise ValueError('bad')", false},
		{"python", "enum in the file", "class Kind(str, Enum):\n    PHOTO = 'photo'\n    INVOICE = 'invoice'\n", "if kind not in {k.value for k in Kind}:\n    raise ValueError('bad')", false},
		{"python", "enum, bound first", "class Kind(Enum):\n    PHOTO = 'photo'\n\nKINDS = [k.value for k in Kind]", "if kind not in KINDS:\n    raise ValueError('bad')", false},
		{"python", "missing or unknown", "from flask import abort", "if not kind or kind not in ('photo', 'invoice'):\n    abort(400)", false},
		{"python", "given and unknown", "from flask import abort", "if kind is not None and kind not in ('photo', 'invoice'):\n    abort(400)", false},
		{"python", "comparisons", "from flask import abort", "if kind != 'photo' and kind != 'invoice':\n    abort(400)", false},
		{"python", "replaced by a literal", "", "if kind not in ('photo', 'invoice'):\n    kind = 'photo'", false},
		{"python", "on several lines", "", "if kind not in (\n    'photo',\n    'invoice',\n):\n    raise ValueError(\n        'bad',\n    )", false},
		{"python", "in a try", "", "try:\n    if kind not in ('photo', 'invoice'):\n        raise ValueError('bad')\nexcept ValueError:\n    pass", true},
		{"python", "enum of another file", "from kinds import Kind", "if kind not in {k.value for k in Kind}:\n    raise ValueError('bad')", true},
		{"python", "enum with a computed value", "class Kind(Enum):\n    PHOTO = os.environ['PHOTO']\n", "if kind not in {k.value for k in Kind}:\n    raise ValueError('bad')", true},
		{"python", "enum with one computed value", "class Kind(Enum):\n    PHOTO = 'photo'\n    MORE = os.environ['MORE']\n", "if kind not in {k.value for k in Kind}:\n    raise ValueError('bad')", true},
		{"python", "value of something else", "class Kind(Enum):\n    PHOTO = 'photo'\n", "if kind not in {j.value for k in Kind}:\n    raise ValueError('bad')", true},
		{"python", "abort imported and defined", "from flask import abort\ndef abort(code):\n    log(code)\n", "if kind not in ('photo', 'invoice'):\n    abort(400)", true},
		{"python", "abort of another module", "from tools import abort", "if kind not in ('photo', 'invoice'):\n    abort(400)", true},
		{"python", "leaves only sometimes, on one line", "", "if kind not in ('photo', 'invoice'):\n    if strict: raise ValueError('bad')", true},
		{"python", "gets another text", "", "if kind not in ('photo', 'invoice'):\n    kind = f'{other}'", true},
		{"python", "goes on", "", "if kind not in ('photo', 'invoice'):\n    log('bad')", true},
		{"python", "leaves only sometimes", "", "if kind not in ('photo', 'invoice'):\n    if strict:\n        raise ValueError('bad')", true},
		{"python", "leaves in a nested function", "", "if kind not in ('photo', 'invoice'):\n    def f():\n        return None", true},
		{"python", "only in one case", "", "if strict:\n    if kind not in ('photo', 'invoice'):\n        raise ValueError('bad')", true},
		{"python", "elif", "", "if strict:\n    pass\nelif kind not in ('photo', 'invoice'):\n    raise ValueError('bad')", true},
		{"python", "and something else", "", "if strict and kind not in ('photo', 'invoice'):\n    raise ValueError('bad')", true},
		{"python", "the other way round", "", "if kind in ('photo', 'invoice'):\n    raise ValueError('bad')", true},
		{"python", "comparisons with or", "", "if kind == 'photo' or kind == 'invoice':\n    raise ValueError('bad')", true},
		{"python", "a part of it", "", "if kind[:5] not in ('photo', 'invoi'):\n    raise ValueError('bad')", true},
		{"python", "changed for the check", "", "if kind.split('/')[0] not in ('photo', 'invoice'):\n    raise ValueError('bad')", true},
		{"python", "another value", "", "if other not in ('photo', 'invoice'):\n    raise ValueError('bad')", true},
		{"python", "another value gets a literal", "", "if kind not in ('photo', 'invoice'):\n    other = 'photo'", true},
		{"python", "comparisons of two values", "", "if other != 'photo' and kind != 'invoice':\n    raise ValueError('bad')", true},
		{"python", "set again", "", "if kind not in ('photo', 'invoice'):\n    raise ValueError('bad')\nkind = request.args.get('other')", true},
		{"python", "in a comment", "", "# if kind not in ('photo', 'invoice'):\n#     raise ValueError('bad')", true},
		{"python", "in a text", "", "x = '''\nif kind not in ('photo', 'invoice'):\n    raise ValueError('bad')\n'''", true},
		{"python", "a text, not a list", "", "if kind not in ('photo invoice'):\n    raise ValueError('bad')", true},
		{"python", "a named text", "KINDS = ('photo invoice')", "if kind not in KINDS:\n    raise ValueError('bad')", true},
		{"python", "list with a variable", "", "if kind not in ('photo', request.args['more']):\n    raise ValueError('bad')", true},
		{"python", "unknown list", "from config import KINDS", "if kind not in KINDS:\n    raise ValueError('bad')", true},
		{"python", "list that grows", "KINDS = {'photo'}\ndef more(x):\n    KINDS.add(x)\n", "if kind not in KINDS:\n    raise ValueError('bad')", true},
		{"python", "list set again", "KINDS = {'photo'}\ndef more(x):\n    global KINDS\n    KINDS = x\n", "if kind not in KINDS:\n    raise ValueError('bad')", true},
		{"python", "list set twice", "KINDS = [other]\nKINDS = ['photo']\n", "if kind not in KINDS:\n    raise ValueError('bad')", true},
		{"python", "list that grows with |=", "KINDS = {'photo'}\ndef more(x):\n    KINDS |= x\n", "if kind not in KINDS:\n    raise ValueError('bad')", true},
		{"python", "list set on an object", "class C:\n    KINDS = {'photo'}\n    def __init__(self, x):\n        self.KINDS = x\n", "if kind not in self.KINDS:\n    raise ValueError('bad')", true},
		{"python", "list set on an object, with a type", "KINDS = {'photo'}\nclass C:\n    def __init__(self, x):\n        self.KINDS: set = x\n", "if kind not in KINDS:\n    raise ValueError('bad')", true},
		{"python", "enum defined twice", "class Kind(Enum):\n    PHOTO = os.environ['PHOTO']\n\nclass Kind(Enum):\n    PHOTO = 'photo'\n", "if kind not in {k.value for k in Kind}:\n    raise ValueError('bad')", true},
		{"python", "list of another object", "KINDS = {'photo'}", "if kind not in other.KINDS:\n    raise ValueError('bad')", true},

		{"js", "no check", "", "", true},
		{"js", "inline", "", "if (!['photo', 'invoice'].includes(kind)) { return res.status(400).end(); }", false},
		{"js", "named, in a block", "const KINDS = ['photo', 'invoice'];", "if (!KINDS.includes(kind)) {\n  res.status(400).end();\n  return;\n}", false},
		{"js", "as const, no braces", "const KINDS = ['photo', 'invoice'] as const;", "if (!KINDS.includes(kind))\n  throw new Error('bad');", false},
		{"js", "Set", "const KINDS = new Set(['photo', 'invoice']);", "if (!kind || !KINDS.has(kind)) return res.end();", false},
		{"js", "indexOf", "const KINDS = ['photo', 'invoice'];", "if (KINDS.indexOf(kind) === -1) { return; }", false},
		{"js", "comparisons", "", "if (kind !== 'photo' && kind !== 'invoice') { return; }", false},
		{"js", "only in one case", "", "if (req.query.strict) {\n  if (!['photo'].includes(kind)) { return; }\n}", true},
		{"js", "only in one case, no braces", "", "if (req.query.strict)\n  if (!['photo'].includes(kind)) { return; }", true},
		{"js", "else if", "", "if (req.query.lax) {\n  log(kind);\n} else if (!['photo'].includes(kind)) { return; }", true},
		{"js", "in a case of a switch", "", "switch (req.query.mode) {\n  case 'a':\n    if (!['photo'].includes(kind)) { return; }\n}", true},
		{"js", "later in a case of a switch", "function g(req) {\n  const kind = req.query.kind;\n  switch (req.query.mode) {\n    case 'a':\n      log(kind);\n      if (!['photo'].includes(kind)) { return; }\n      break;\n    case 'b':\n      exec('ls ' + kind);\n  }\n}", "if (!['photo'].includes(kind)) { return; }", true},
		{"js", "else, if on the next line", "", "if (req.query.lax) {\n  log(kind);\n} else\n  if (!['photo'].includes(kind)) { return; }", true},
		{"js", "parameter of an inner function", "function g(req) {\n  const kind = req.query.kind;\n  if (!['photo'].includes(kind)) { return; }\n  function run(kind) {\n    exec('ls ' + kind);\n  }\n  run(req.query.other);\n}", "if (!['photo'].includes(kind)) { return; }", true},
		{"js", "next goes on", "", "if (!['photo'].includes(kind)) { next(new Error('bad')); }", true},
		{"js", "next, returned", "", "if (!['photo'].includes(kind)) { return next(new Error('bad')); }", false},
		{"js", "functions of its own", "function abort() {}\nfunction panic() {}\nfunction exit() {}\nfunction raise() {}\nfunction die() {}", "if (!['photo'].includes(kind)) { log('bad'); abort(); }", true},
		{"js", "exit of its own", "function exit() {}", "if (!['photo'].includes(kind)) { exit(1); }", true},
		{"js", "panic of its own", "function panic() {}", "if (!['photo'].includes(kind)) { panic('bad'); }", true},
		{"js", "raise of its own", "function raise() {}", "if (!['photo'].includes(kind)) { raise('bad'); }", true},
		{"js", "process.exit", "", "if (!['photo'].includes(kind)) { process.exit(1); }", false},
		{"js", "leaves only sometimes, on two lines", "", "if (!['photo'].includes(kind)) {\n  if (strict)\n    return;\n}", true},
		{"js", "leaves only in the other case", "", "if (!['photo'].includes(kind)) {\n  if (lax) {\n    log(kind);\n  } else\n    return;\n}", true},
		{"js", "leaves in a loop", "", "if (!['photo'].includes(kind)) {\n  for (const x of xs)\n    return;\n}", true},
		{"js", "leaves after a short if", "", "if (!['photo'].includes(kind)) {\n  if (strict)\n    log(kind);\n  return;\n}", false},
		{"js", "in a comment", "", "/*\nif (!['photo'].includes(kind)) { return; }\n*/", true},
		{"js", "in a callback", "", "later(() => {\n  if (!['photo'].includes(kind)) { return; }\n});", true},
		{"js", "caught", "", "try {\n  if (!['photo'].includes(kind)) { throw new Error('bad'); }\n} catch (e) { log(e); }", true},
		{"js", "one of two comparisons", "", "if (kind !== 'photo' || kind !== other) { log(kind); }", true},
		{"js", "in a text", "", "if (!'photo invoice'.includes(kind)) { return; }", true},
		{"js", "list from the request", "", "if (!req.query.kinds.includes(kind)) { return; }", true},
		{"js", "list with the same name as a parameter", "const KINDS = ['photo'];\nfunction g(req, KINDS) {\n  const kind = req.query.kind;\n  if (!KINDS.includes(kind)) { return; }\n  exec('ls ' + kind);\n}", "if (!KINDS.includes(kind)) { return; }", true},

		{"java", "no check", "", "", true},
		{"java", "inline", "", "if (!Set.of(\"photo\", \"invoice\").contains(kind)) {\n  throw new IllegalArgumentException();\n}", false},
		{"java", "named", "private static final Set<String> KINDS = Set.of(\"photo\", \"invoice\");", "if (!KINDS.contains(kind)) { throw new IllegalArgumentException(); }", false},
		{"java", "asList", "static final List<String> KINDS = Arrays.asList(\"photo\", \"invoice\");", "if (kind == null || !KINDS.contains(kind)) return;", false},
		{"java", "equals", "", "if (!\"photo\".equals(kind) && !kind.equals(\"invoice\")) { return; }", false},
		{"java", "parameter list", "", "if (!allowed.contains(kind)) { return; }", true},
		{"java", "one equals of two", "", "if (!\"photo\".equals(kind) && !other.equals(kind)) { return; }", true},

		{"kotlin", "no check", "", "", true},
		{"kotlin", "!in", "", "if (kind !in setOf(\"photo\", \"invoice\")) { throw IllegalArgumentException() }", false},
		{"kotlin", "gets a literal", "", "if (kind !in setOf(\"photo\")) { kind = \"photo\" }", false},
		{"kotlin", "gets a text with a place", "", "if (kind !in setOf(\"photo\")) { kind = \"$other\" }", true},
		{"kotlin", "named, no braces", "val KINDS = listOf(\"photo\", \"invoice\")", "if (kind !in KINDS) return", false},
		{"kotlin", "require in a when", "", "when (mode) {\n  \"a\" -> {\n    if (kind !in setOf(\"photo\")) { return }\n  }\n}", true},

		{"ruby", "no check", "", "", true},
		{"ruby", "unless", "KINDS = %w[photo invoice].freeze", "return head(:bad_request) unless KINDS.include?(kind)", false},
		{"ruby", "raise if exclude", "KINDS = ['photo', 'invoice'].freeze", "raise ArgumentError if KINDS.exclude?(kind)", false},
		{"ruby", "block", "", "unless ['photo', 'invoice'].include?(kind)\n  render plain: 'bad'\n  return\nend", false},
		{"ruby", "leaves only sometimes", "", "unless ['photo'].include?(kind)\n  return if strict\nend", true},
		{"ruby", "gets a literal", "", "unless ['photo'].include?(kind)\n  kind = 'photo'\nend", false},
		{"ruby", "gets a text with a place", "", "unless ['photo'].include?(kind)\n  kind = \"#{params[:x]}\"\nend", true},
		{"ruby", "only logs", "KINDS = %w[photo invoice].freeze", "logger.warn('bad') unless KINDS.include?(kind)", true},
		{"ruby", "render goes on", "KINDS = %w[photo invoice].freeze", "render plain: 'bad' unless KINDS.include?(kind)", true},
		{"ruby", "only in one case", "KINDS = %w[photo invoice].freeze", "if strict\n  return unless KINDS.include?(kind)\nend", true},
		{"ruby", "interpolated list", "", "return unless [\"a#{params[:x]}\"].include?(kind)", true},

		{"php", "no check", "", "", true},
		{"php", "in_array", "", "if (!in_array($kind, ['photo', 'invoice'], true)) { exit; }", false},
		{"php", "in_array, named", "const KINDS = ['photo', 'invoice'];", "if (!in_array($kind, KINDS)) { http_response_code(400); die('bad'); }", false},
		{"php", "gets a text with a place", "", "if (!in_array($kind, ['photo'], true)) { $kind = \"$other\"; }", true},
		{"php", "abort of its own", "function abort() {}", "if (!in_array($kind, ['photo'], true)) { abort(); }", true},
		{"php", "loose, with numbers", "", "if (!in_array($kind, ['1', 'invoice'])) { exit; }", true},
		{"php", "loose comparison with a number", "", "if ($kind != '1' && $kind != 'invoice') { return; }", true},
		{"php", "comparisons", "", "if ($kind !== 'photo' && $kind !== 'invoice') { return; }", false},

		{"csharp", "no check", "", "", true},
		{"csharp", "inline", "", "if (!new[] { \"photo\", \"invoice\" }.Contains(kind)) { return; }", false},
		{"csharp", "named", "static readonly HashSet<string> Kinds = new() { \"photo\", \"invoice\" };", "if (!Kinds.Contains(kind)) throw new ArgumentException();", false},
		{"csharp", "named, with its type", "static readonly HashSet<string> Kinds = new HashSet<string> { \"photo\" };", "if (!Kinds.Contains(kind)) throw new ArgumentException();", false},
		{"csharp", "ignores case", "static readonly HashSet<string> Kinds = new() { \"photo\" };\n  void Add(string x) { Kinds.Add(x); }", "if (!Kinds.Contains(kind)) { return; }", true},

		{"go", "no check", "", "", true},
		{"go", "slices", "", "if !slices.Contains([]string{\"photo\", \"invoice\"}, kind) {\n\treturn\n}", false},
		{"go", "named", "var kinds = []string{\"photo\", \"invoice\"}", "if !slices.Contains(kinds, kind) {\n\thttp.Error(w, \"bad\", 400)\n\treturn\n}", false},
		{"go", "map", "var kinds = map[string]bool{\"photo\": true, \"invoice\": true}", "if !kinds[kind] {\n\treturn\n}", false},
		{"go", "comparisons", "", "if kind != \"photo\" && kind != \"invoice\" {\n\treturn\n}", false},
		{"go", "map that grows", "var kinds = map[string]bool{\"photo\": true}\n\nfunc add(k string) { kinds[k] = true }", "if !kinds[kind] {\n\treturn\n}", true},
		{"go", "only in one case", "var kinds = []string{\"photo\"}", "if strict {\n\tif !slices.Contains(kinds, kind) {\n\t\treturn\n\t}\n}", true},
		{"go", "panic", "", "if !slices.Contains([]string{\"photo\"}, kind) {\n\tpanic(\"bad\")\n}", false},
		{"go", "functions of its own", "func abort() {}\n\nfunc exit() {}", "if !slices.Contains([]string{\"photo\"}, kind) {\n\tabort()\n}", true},
		{"go", "exit of its own", "func exit() {}", "if !slices.Contains([]string{\"photo\"}, kind) {\n\texit()\n}", true},
		{"go", "panic of its own", "func panic(s string) {}", "if !slices.Contains([]string{\"photo\"}, kind) {\n\tpanic(\"bad\")\n}", true},
		{"go", "goes on", "var kinds = []string{\"photo\"}", "if !slices.Contains(kinds, kind) {\n\tlog.Print(\"bad\")\n}", true},
	} {
		t.Run(c.lang+"/"+c.name, func(t *testing.T) {
			l := fixedListLangs[c.lang]
			src := l.source(c.top, c.check)
			if got := slices.Contains(analyzeRuleIDs(t, l.file, l.lang, src), l.rule); got != c.reported {
				t.Errorf("reported = %v, want %v\n%s", got, c.reported, src)
			}
		})
	}
}

// Every list is looked up where its name stands, never by reading the file again: a
// file with many lists takes as long as its size says (counted, not timed).
func TestLookingUpListsReadsAFileOnce(t *testing.T) {
	many := func(n int, line string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(strings.ReplaceAll(line, "N", strconv.Itoa(i)))
		}
		return b.String()
	}
	for name, src := range map[string]string{
		"many names":     "def h():\n" + many(3000, "    if k not in LN:\n        return\n"),
		"many lists":     many(3000, "LN = ['a']\n") + "def h():\n" + many(3000, "    if k not in LN:\n        return\n"),
		"one enum":       "class K(Enum):\n" + many(3000, "    AN = 'a'\n") + "def h():\n" + many(3000, "    if k not in {e.value for e in K}:\n        return\n"),
		"lists unclosed": "def h():\n" + many(3000, "    if k not in LN:\n        return\n") + many(3000, "LN = [\n") + strings.Repeat("x\n", 100_000),
	} {
		l := literalLists{lang: lexctx.LangPython, text: src, known: map[string]bool{}, found: map[string]string{}, enums: map[string]bool{}}
		for _, g := range leavingIfs(lexctx.LangPython, []byte(src)) {
			l.leftWith(&g)
		}
		if most := 40*len(src) + 3000*longestList; l.read == 0 || l.read > most {
			t.Errorf("%s: read %d bytes of a file of %d, want at most %d", name, l.read, len(src), most)
		}
	}
}

// A text with a place for a value is no literal, in each language's own writing.
func TestATextWithAPlaceIsNoLiteral(t *testing.T) {
	for lang, text := range map[lexctx.Lang]string{
		lexctx.LangKotlin: `"$x"`, lexctx.LangPHP: `"$x"`, lexctx.LangGroovy: `"$x"`, lexctx.LangDart: `'$x'`,
		lexctx.LangRuby: `"#{x}"`, lexctx.LangSwift: `"\(x)"`,
	} {
		l := literalLists{lang: lang}
		if l.plain(text) {
			t.Errorf("%v: %s passes for a literal", lang, text)
		}
		if !l.plain(`"x"`) {
			t.Errorf("%v: a plain text does not pass for a literal", lang)
		}
	}
}
