package core

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nox-hq/nox/core/taint"
)

// ringLang is how a language writes what the rings below are made of.
type ringLang struct {
	ext        string
	head       string // of the file
	open, shut string // of a function; %s is its name
	set        string // %s = %s
	text       string // a text that holds a variable: "%s/x"
	call       string // %s(%s)
	get        string // a value from a request
	// ends are lines that use the value NAME in ways that other analyzers than the taint engine read.
	// ADDRESS stands for it where a name has to say that it is one: image_url.
	ends []string
}

var ringLangs = map[string]ringLang{
	"python": {".py", "import os, requests, hashlib, tarfile\nfrom flask import request, redirect\n\nBASE = \"/srv/files\"\n\n", "@app.route(\"/%[1]s\")\ndef %[1]s():\n", "\n", "%s = %s", `f"{%s}/x"`, "%s(%s)", `request.args["a"]`,
		[]string{`open(os.path.join(BASE, NAME), "w").write("x")`, `requests.get(ADDRESS)`, `db.execute("SELECT a FROM t WHERE b = " + NAME)`, `os.system("ls " + NAME)`, `redirect(NAME)`, `hashlib.md5(NAME.encode())`, `tarfile.open(NAME).extractall(NAME)`, `log.info("user %s", NAME)`, `subprocess.run(["sh", "-c", NAME])`}},
	"javascript": {".js", "const fs = require('node:fs');\nconst path = require('node:path');\nconst root = '/srv/files';\n\n", "app.post('/%[1]s', async function %[1]s(req, res) {\n", "});\n", "let %s = %s;", "`${%s}/x`", "%s(%s)", "req.query.a",
		[]string{"fs.writeFileSync(path.join(root, NAME), 'x');", "await fetch(ADDRESS);", "db.query(`SELECT a FROM t WHERE b = ${NAME}`);", "exec('ls ' + NAME);", "res.redirect(NAME);", "if (!NAME.startsWith(root)) return;\n  fs.readFileSync(NAME);", "crypto.createHash('md5').update(NAME);", "for (const a of [NAME, NAME]) { await fetch(a); }", "await db.user.update({ where: {}, data: { ...NAME } });"}},
	"go": {".go", "package shop\n\nconst root = \"/srv/files\"\n\n", "func %[1]s(w http.ResponseWriter, r *http.Request) {\n", "}\n", "%s := %s", "%s + \"/x\"", "%s(%s)", `r.URL.Query().Get("a")`,
		[]string{"os.WriteFile(filepath.Join(root, NAME), nil, 0o600)", "http.Get(ADDRESS)", "db.Query(\"SELECT a FROM t WHERE b = \" + NAME)", "exec.Command(\"sh\", \"-c\", NAME).Run()", "http.Redirect(w, r, NAME, 302)", "if !strings.HasPrefix(NAME, root) {\n\t\treturn\n\t}\n\tos.ReadFile(NAME)", "log.Printf(\"prompt %s\", NAME)", "b := make([]byte, int32(len(NAME)))\n\t_ = b"}},
	"java": {".java", "class Shop {\n  private final Path root = Paths.get(\"/srv/files\");\n\n", "  @GetMapping(\"/%[1]s\")\n  String %[1]s(@RequestParam String a, HttpServletRequest req) throws Exception {\n", "  }\n", "String %s = %s;", `%s + "/x"`, "%s(%s)", `req.getParameter("a")`,
		[]string{"Files.write(root.resolve(NAME), new byte[0]);", "new URL(ADDRESS).openStream();", "stmt.executeQuery(\"SELECT a FROM t WHERE b = '\" + NAME + \"'\");", "ResultSet rows = stmt.executeQuery(NAME);\n    new URL(rows.getString(1)).openStream();", "Runtime.getRuntime().exec(new String[]{\"sh\", \"-c\", NAME});", "if (!NAME.startsWith(\"/srv\")) { return null; }\n    new FileInputStream(NAME);"}},
	"kotlin": {".kt", "class Shop {\n", "  @GetMapping(\"/%[1]s\")\n  fun %[1]s(@RequestParam a: String): String {\n", "  }\n", "val %s = %s", `"${%s}/x"`, "%s(%s)", `request.getParameter("a")`,
		[]string{"File(root, NAME).writeText(\"x\")", "URL(ADDRESS).readText()", "stmt.executeQuery(\"SELECT a FROM t WHERE b = $NAME\")", "val rows = stmt.executeQuery(NAME)\n    URL(rows.getString(1)).readText()"}},
	"ruby": {".rb", "ROOT = '/srv/files'\n\n", "def %[1]s\n", "end\n", "%s = %s", `"#{%s}/x"`, "%s(%s)", "params[:a]",
		[]string{"File.write(File.join(ROOT, NAME), 'x')", "Net::HTTP.get(URI(ADDRESS))", "Item.where(\"a = #{NAME}\")", "system(\"ls #{NAME}\")", "redirect_to NAME", "IO.popen([NAME, NAME])"}},
	"php": {".php", "<?php\n$root = '/srv/files';\n", "function %[1]s($a) {\n", "}\n", "%s = %s;", `"{%s}/x"`, "%s(%s)", "$_GET['a']",
		[]string{"file_put_contents($root . '/' . NAME, 'x');", "file_get_contents(ADDRESS);", "mysqli_query($db, \"SELECT a FROM t WHERE b = NAME\");", "shell_exec('ls ' . NAME);", "header('Location: ' . NAME);"}},
	"csharp": {".cs", "public class ShopController : Controller\n{\n", "    [HttpGet]\n    public IActionResult %[1]s(string a)\n    {\n", "    }\n", "var %s = %s;", `$"{%s}/x"`, "%s(%s)", `Request.Query["a"]`,
		[]string{"System.IO.File.WriteAllText(Path.Combine(root, NAME), \"x\");", "await client.GetAsync(ADDRESS);", "cmd.CommandText = $\"SELECT a FROM t WHERE b = {NAME}\"; cmd.ExecuteReader();", "Process.Start(\"sh\", NAME);", "return Redirect(NAME);"}},
	"rust":       {".rs", "", "fn %[1]s(a: String) {\n", "}\n", "let %s = %s;", `format!("{}/x", %s)`, "%s(%s)", "env::args().nth(1).unwrap()", []string{"fs::write(Path::new(\"/srv\").join(NAME), \"x\");", "reqwest::get(ADDRESS);", "Command::new(\"sh\").arg(\"-c\").arg(NAME).spawn();"}},
	"cpp":        {".cpp", "", "void %[1]s(char *a) {\n", "}\n", "char *%s = %s;", `%s + "/x"`, "%s(%s)", `getenv("A")`, []string{"system(NAME);", "fopen(NAME, \"w\");", "strcpy(b, NAME);"}},
	"scala":      {".scala", "object Shop {\n", "  def %[1]s(a: String) = {\n", "  }\n", "val %s = %s", `s"${%s}/x"`, "%s(%s)", `request.getQueryString("a")`, []string{"Source.fromURL(ADDRESS)", "Seq(\"sh\", \"-c\", NAME).!"}},
	"perl":       {".pl", "", "sub %[1]s {\n", "}\n", "my %s = %s;", `"%s/x"`, "%s(%s)", "param('a')", []string{"system(\"ls NAME\");", "open(my $f, '>', NAME);"}},
	"swift":      {".swift", "", "func %[1]s(a: String) {\n", "}\n", "let %s = %s", `"\(%s)/x"`, "%s(%s)", "CommandLine.arguments[1]", []string{"URLSession.shared.dataTask(with: URL(string: ADDRESS)!)"}},
	"dart":       {".dart", "", "void %[1]s(String a) {\n", "}\n", "var %s = %s;", `"${%s}/x"`, "%s(%s)", "request.uri.queryParameters['a']", []string{"File('/srv/' + NAME).writeAsStringSync('x');", "http.get(Uri.parse(ADDRESS));"}},
	"objc":       {".m", "", "void %[1]s(NSString *a) {\n", "}\n", "NSString *%s = %s;", `[NSString stringWithFormat:@"%%@/x", %s]`, "%s(%s)", "a", []string{"system([NAME UTF8String]);"}},
	"powershell": {".ps1", "", "function %[1]s($a) {\n", "}\n", "%s = %s", `"$(%s)/x"`, "%s %s", "$args[0]", []string{"Invoke-Expression NAME", "Invoke-WebRequest ADDRESS", "Get-Content NAME"}},
	"shell":      {".sh", "#!/bin/bash\n", "%[1]s() {\n", "}\n", "%s=%s", `"${%s}/x"`, "$(%s %s)", `"$1"`, []string{"eval \"NAME\"", "curl \"ADDRESS\"", "sh -c \"NAME\"", "cat \"/srv/NAME\""}},
	"lua":        {".lua", "", "function %[1]s(a)\n", "end\n", "local %s = %s", `%s .. "/x"`, "%s(%s)", "ngx.req.get_uri_args().a", []string{"os.execute('ls ' .. NAME)", "io.open(NAME)"}},
	"elixir":     {".ex", "defmodule Shop do\n", "  def %[1]s(conn, params) do\n", "  end\n", "%s = %s", `"#{%s}/x"`, "%s(%s)", `params["a"]`, []string{"System.cmd(\"sh\", [\"-c\", NAME])", "File.write(NAME, \"x\")"}},
	"clojure":    {".clj", "(ns shop)\n", "(defn %[1]s [req]\n", ")\n", "(def %s %s)", `(str %s "/x")`, "(%s %s)", "(get-in req [:params :a])", []string{"(sh \"sh\" \"-c\" NAME)", "(slurp NAME)"}},
	"groovy":     {".groovy", "", "def %[1]s(a) {\n", "}\n", "def %s = %s", `"${%s}/x"`, "%s(%s)", "params.a", []string{"\"ls ${NAME}\".execute()", "new File(NAME).text = 'x'"}},
}

// wraps are calls that hand on what they get, by language; the others have trim.
var wraps = map[string]string{"python": "str", "javascript": "String", "go": "filepath.Clean", "java": "Paths.get", "kotlin": "File", "ruby": "Pathname"}

// knownRings are the forms that stopped a scan once, as the files below write them, with NAME,
// OTHER and ADDRESS for the names. A smaller test has to keep them.
var knownRings = []struct{ lang, text string }{
	{"go", "    NAME := OTHER\n    OTHER = NAME\n    os.WriteFile(filepath.Join(root, NAME), nil, 0o600)\n"},
	{"python", "    NAME = request.args[\"a\"]\n    NAME = str(NAME)\n    open(os.path.join(BASE, NAME), \"w\").write(\"x\")\n"},
	{"python", "    OTHER = f\"{OTHER}/x\"\n    ADDRESS = f\"{OTHER}/x\"\n    requests.get(ADDRESS)\n"},
	{"javascript", "    let OTHER = `${OTHER}/x`;\n    let ADDRESS = `${OTHER}/x`;\n    await fetch(ADDRESS);\n"},
}

// rings are ways for a name to be made from itself. A line sets a name to an expression.
func rings(l ringLang, n, b, wrap, clean string) []string {
	set := func(name, value string) string { return fmt.Sprintf(l.set, name, value) + "\n" }
	again := func(name, value string) string { // without the word that declares
		s := set(name, value)
		for _, word := range []string{"let ", "val ", "var ", "def ", "my ", "local ", "String ", "char *", "NSString *"} {
			s = strings.TrimPrefix(s, word)
		}
		return strings.Replace(s, ":=", "=", 1)
	}
	text := func(name string) string { return fmt.Sprintf(l.text, name) }
	call := func(name string) string { return fmt.Sprintf(l.call, clean, name) }
	from := set(n, l.get)
	return []string{
		from + again(n, n),
		from + again(n, fmt.Sprintf(l.call, wrap, n)),
		from + again(n, call(n)),
		from + strings.Repeat(again(n, call(n)), 3),
		from + again(n, text(n)),
		set(n, call(n)),
		set(n, text(n)),
		set(n, b) + again(b, n),
		set(n, call(b)) + set(b, call(n)),
		set(n, text(b)) + set(b, text(n)),
		set(b, text(b)) + set(n, text(b)),
		set(n, b) + set(b, "c") + set("c", n),
		from + set(b, n) + again(n, b) + again(b, n),
	}
}

// ringNames are the names of the values: some rules read only what a name says.
var ringNames = []string{"name", "image_url", "imageUrl", "path", "sql", "command", "password", "base"}

var ringAddresses = []string{"image_url", "imageUrl", "webhook_url"}

// ringFiles are the files of the test by name.
func ringFiles() map[string]string {
	catalog := taint.MustDefault()
	files := map[string]string{}
	for lang, l := range ringLangs {
		sigil := ""
		if lang == "php" || lang == "perl" || lang == "powershell" {
			sigil = "$"
		}
		var clean []string
		for _, s := range catalog.Sanitizers(lang) {
			clean = append(clean, s.Call)
		}
		clean = append(clean, "filepath.Clean", "str", "String", "Path", "File", "trim")
		var calls []string
		for _, s := range catalog.Sinks(lang) {
			calls = append(calls, fmt.Sprintf(l.call, s.Call, "NAME"))
		}
		// The endings written here meet every ring. The calls of the catalog take turns, four in
		// a function: under the race detector the time is that of the text.
		var b strings.Builder
		file, count := 0, 0
		flush := func() {
			if count > 0 {
				files[fmt.Sprintf("%s/shop%d%s", lang, file, l.ext)] = l.head + b.String()
				b.Reset()
				file, count = file+1, 0
			}
		}
		add := func(i, form int, end string) {
			n, other := sigil+ringNames[i%len(ringNames)], sigil+ringNames[(i+3)%len(ringNames)]
			if strings.Contains(end, "ADDRESS") {
				n, other = sigil+ringAddresses[i%len(ringAddresses)], sigil+"base"
				end = strings.ReplaceAll(end, "ADDRESS", "NAME")
			}
			wrap := wraps[lang]
			if wrap == "" {
				wrap = "trim"
			}
			body := rings(l, n, other, wrap, clean[i%len(clean)])
			lines := body[form%len(body)] + strings.ReplaceAll(end, "NAME", n) + "\n"
			fmt.Fprintf(&b, l.open, fmt.Sprintf("use%d", i))
			for line := range strings.Lines(lines) {
				b.WriteString("    " + line)
			}
			b.WriteString(l.shut)
			count++
			if count == 40 {
				flush()
			}
		}
		i := 0
		for _, end := range l.ends {
			for form := range len(rings(l, "a", "b", "c", "d")) {
				add(i, form, end)
				i++
			}
		}
		for four := range slices.Chunk(calls, 4) {
			add(i, i, strings.Join(four, "\n"))
			i++
		}
		// Functions that call each other in a ring, and one that calls itself.
		for k, next := range []string{"ring1", "ring2", "ring0", "ring3"} {
			arg := sigil + "a"
			fmt.Fprintf(&b, l.open, fmt.Sprintf("ring%d", k))
			b.WriteString("    " + fmt.Sprintf(l.set, arg, fmt.Sprintf(l.call, next, arg)) + "\n    return " + fmt.Sprintf(l.call, next, arg) + "\n" + l.shut)
			count++
		}
		flush()
	}
	for name, text := range map[string]string{
		"docker/a/Dockerfile":          "ARG A=${B}\nARG B=${A}\nARG C=${C:-${C}}\nFROM ${A} AS one\nFROM two AS one\nFROM one AS two\nUSER ${A}\nENV P=$P:/x\nENV Q=${R} R=${Q}\nCOPY --from=two /a /b\nRUN A=$B; B=$A; apt-get install $A ${B}\n",
		"docker/b/Dockerfile":          "FROM self AS self\nFROM self\nRUN f() { f; }; f\n",
		"compose/compose.yaml":         "x-a: &a\n  image: app:${TAG:-${TAG}}\nservices:\n  one:\n    extends: { service: two }\n    <<: *a\n  two:\n    extends: { service: one }\n  three:\n    extends: { service: three }\n",
		"yaml/a.yaml":                  "apiVersion: v1\nkind: Pod\nmetadata: &m\n  name: a\n  labels: *m\nspec: &s\n  containers:\n    - name: a\n      image: b\n      env: *s\n",
		"yaml/b.yaml":                  "a: &a [*b]\nb: &b [*a]\n",
		".github/workflows/a.yml":      "on: workflow_dispatch\nenv:\n  A: ${{ env.B }}\n  B: ${{ env.A }}\njobs:\n  one:\n    needs: two\n    runs-on: ubuntu-latest\n    outputs:\n      a: ${{ needs.two.outputs.a }}\n    steps:\n      - run: echo ${{ env.A }}\n  two:\n    needs: one\n    runs-on: ubuntu-latest\n    outputs:\n      a: ${{ needs.one.outputs.a }}\n    steps:\n      - uses: ./.github/actions/a\n",
		".github/actions/a/action.yml": "name: a\nruns:\n  using: composite\n  steps:\n    - uses: ./.github/actions/a\n",
		"tf/main.tf":                   "locals {\n  a = local.b\n  b = local.a\n  c = \"${local.c}/x\"\n}\n\nmodule \"self\" {\n  source = \"./\"\n}\n\nresource \"aws_s3_bucket\" \"a\" {\n  bucket = local.a\n  acl    = aws_s3_bucket.a.acl\n}\n",
		"js/package.json":              "{\"name\":\"a\",\"version\":\"1.0.0\",\"dependencies\":{\"a\":\"file:.\"},\"scripts\":{\"a\":\"npm run b\",\"b\":\"npm run a\"}}\n",
		"js/one.js":                    "import { two } from './two.js';\nexport const one = two;\nexport * from './two.js';\n",
		"js/two.js":                    "import { one } from './one.js';\nexport const two = one;\nexport * from './one.js';\n",
		"py/one.py":                    "from two import *\nfrom two import b\na = b\n",
		"py/two.py":                    "from one import *\nfrom one import a\nb = a\n",
		"make/Makefile":                "A = $(B)\nB = $(A)\nall:\n\tcurl $(A) | sh\n\t$(MAKE) all\n",
		"maven/pom.xml":                "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>a</artifactId><version>${v}</version><parent><groupId>g</groupId><artifactId>a</artifactId><version>1</version><relativePath>pom.xml</relativePath></parent><properties><v>${w}</v><w>${v}</w></properties><dependencies><dependency><groupId>x</groupId><artifactId>y</artifactId><version>${v}</version></dependency></dependencies></project>\n",
		"types/a.cs":                   "public class A : B { }\npublic class B : A { }\n[Authorize]\npublic class C : C { public IActionResult Get(string a) { return Ok(); } }\n",
		"types/a.py":                   "class A(B):\n    pass\n\nclass B(A):\n    def get(self, request):\n        return Item.objects.all()\n",
		"types/a.rb":                   "class A < B\n  before_action :x\n  def x; y; end\n  def y; x; end\nend\nclass B < A\n  def index; render json: Item.all; end\nend\n",
	} {
		files[name] = text
	}
	return files
}

// Nothing that a name or a file leads back to may keep nox from ending: each scan of a file in which
// a name is made from itself has to come to its end, and with a small stack.
func TestRingsComeToAnEnd(t *testing.T) {
	for _, lang := range taint.MustDefault().Languages() {
		if _, ok := ringLangs[lang]; !ok {
			t.Errorf("no rings for %s: add it to ringLangs", lang)
		}
	}
	dir, files := t.TempDir(), ringFiles()
	byLang := map[string]string{}
	for name, text := range files {
		lang, _, _ := strings.Cut(name, "/")
		byLang[lang] += text
	}
	for _, known := range knownRings {
		found := false
		for _, n := range ringNames {
			for _, b := range ringNames {
				for _, a := range ringAddresses {
					found = found || strings.Contains(byLang[known.lang], strings.NewReplacer("NAME", n, "OTHER", b, "ADDRESS", a).Replace(known.text))
				}
			}
		}
		if !found {
			t.Errorf("not among the files any more, %s:\n%s", known.lang, known.text)
		}
	}
	for name, text := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	defer debug.SetMaxStack(debug.SetMaxStack(64 << 20))
	type answer struct {
		result *ScanResult
		err    error
	}
	done := make(chan answer, 1)
	go func() {
		result, err := RunScanWithOptions(dir, ScanOptions{Offline: true})
		done <- answer{result, err}
	}()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatal(got.err)
		}
		seen := map[string]bool{}
		for _, f := range got.result.Findings.Findings() {
			seen[f.RuleID] = true
		}
		for _, id := range []string{"TAINT-001", "TAINT-002", "TAINT-004", "TAINT-006", "FILEPATH-001", "SSRF-001"} {
			if !seen[id] {
				t.Errorf("no %s: the files no longer reach what they test", id)
			}
		}
		t.Logf("%d files, %d rules reported", len(files), len(seen))
	case <-time.After(15 * time.Minute): // seconds, and minutes under the race detector
		t.Fatal("the scan did not end")
	}
}
