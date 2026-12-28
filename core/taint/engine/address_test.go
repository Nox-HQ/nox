package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
	"github.com/nox-hq/nox/internal/testenv"
)

func requests(t *testing.T, lang lexctx.Lang, src string) bool {
	t.Helper()
	for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a", lang, []byte(src))) {
		if f.Sink.RuleID == "TAINT-006" {
			return true
		}
	}
	return false
}

// A value behind the fixed host of an address doesn't choose the server (#1526).
func TestFixedHost(t *testing.T) {
	const js = "app.get('/', async (req, res) => {\n  const k = req.query.k;\n  %s\n});\n"
	for body, want := range map[string]bool{
		"await fetch(`https://api.example.com/v1?key=${k}`);":                                           false,
		"await fetch('https://api.example.com/v1?key=' + k);":                                           false,
		"await fetch(`https://api.example.com:8443/v1/${k}/x`, { method: 'POST' });":                    false,
		"await fetch(`https://api.example.com?key=${k ? k : 'a'}`);":                                    false,
		"await fetch(`https://api.example.com/v1?key=${req.query.x}`);":                                 false,
		"const url = `https://api.example.com/v1?key=${k}`;\n  await fetch(url);":                       false,
		"const url = 'https://api.example.com/v1?key=' + k;\n  await fetch(url);":                       false,
		"let url = 'https://api.example.com/v1?a=' + k;\n  url = url + '&b=' + k;\n  await fetch(url);": false,
		"const a = 'https://api.example.com/' + k;\n  const b = a + '?x=1';\n  await fetch(b);":         false,

		"const url = 'https://api.example.com/' + k;\n  if (url !== '' && url) {\n    await fetch(url);\n  }": false,
		"const url = 'https://api.example.com/' + k;\n  if (!url) return;\n  await fetch(url);":               false,
		"let url = 'https://api.example.com/' + k;\n  url ||= k;\n  await fetch(url);":                        true,
		"await fetch(`https://${k}/v1`);":                                                                true,
		"await fetch(`https://api.example.com${k}`);":                                                    true,
		"await fetch('https://api.example.com' + k);":                                                    true,
		"await fetch(`https://api.example.com:${k}/v1`);":                                                true,
		"await fetch(`https://${k}.example.com/v1`);":                                                    true,
		"await fetch(`${k}://api.example.com/v1`);":                                                      true,
		"await fetch(`https://user@${k}/v1`);":                                                           true,
		"await fetch(k + 'https://api.example.com/v1');":                                                 true,
		"await fetch(c ? 'https://api.example.com/' + k : k);":                                           true,
		"await fetch('https://api.example.com/' && k);":                                                  true,
		"await fetch('https://api.example.com/'.replace('api.example.com', k));":                         true,
		"await fetch('https://api.example.com/'.slice(0, 8) + k);":                                       true,
		"await fetch(('https://api.example.com/', k));":                                                  true,
		"await fetch(pick('https://api.example.com/', k));":                                              true,
		"const url = c ? 'https://api.example.com/' + k : k;\n  await fetch(url);":                       true,
		"const url = c || 'https://api.example.com/' + k;\n  await fetch(url + k);":                      true,
		"let url = 'https://api.example.com/' + k;\n  url = k;\n  await fetch(url);":                     true,
		"let url = k;\n  if (c) {\n    url = 'https://api.example.com/' + k;\n  }\n  await fetch(url);":  true,
		"let url = 'https://api.example.com/' + k;\n  url = url.replace('api', k);\n  await fetch(url);": true,
		"let url = 'https://api.example.com/' + k;\n  url = k + url;\n  await fetch(url);":               true,
		"let url = 'https://api.example.com/' + k;\n  const { a } = url;\n  await fetch(a);":             true,
		"const url = 'https://api.example.com/' + k;\n  await fetch('https://' + url.slice(24));":        true,
		"const a = b;\n  const b = a;\n  await fetch(a + k);":                                            true,
		// chooses, not joined; joined, but chosen from
		"await fetch('https://api.example.com/' + a || k);":                                                        true,
		"await fetch('https://api.example.com/' + a ? k : 'x');":                                                   true,
		"const url = new URL(k, 'https://api.example.com/');\n  await fetch(url);":                                 true,
		"const url = new URL('https://api.example.com/' + k, base);\n  await fetch(url);":                          true,
		"const url = new URL('https://api.example.com/').origin + k;\n  await fetch(url);":                         true,
		"await fetch('https://api.example.com/', { body: k });":                                                    false,
		"await fetch('https://api.example.com/' + k, { body: k });":                                                false,
		"const u = new URL('https://api.example.com/' + k);\n  u.hostname = k;\n  await fetch(u);":                 true,
		"await fetch(new URL('https://api.example.com/' + k));":                                                    false,
		"const url = 'https://api.example.com/';\n  const $url = k;\n  await fetch($url);":                         true,
		"await Promise.all([fetch(k), fetch('https://api.example.com/' + k)]);":                                    true,
		"const f = (_, value) => value;\n  await fetch(f`https://api.example.com/${k}`);":                          true,
		"await fetch('https://api.example.com#' + k);":                                                             false,
		"await fetch('https://api.example.com/{' && k + '}');":                                                     true,
		"let url = 'https://api.example.com/';\n  [other, url] = [url, ''];\n  await fetch(url + k);":              true,
		"await fetch('https://api.example.com/#{' && k + '}');":                                                    true,
		"const format = (base, url) => url;\n  await fetch(format('https://api.example.com/', k));":                true,
		"if (c) url = 'https://api.example.com/';\n  await fetch(url + k);":                                        true,
		"if (c) {\n    url = 'https://api.example.com/';\n  }\n  await fetch(url + k);":                            true,
		"let url = 'https://api.example.com/';\n  for (url of urls) {\n    await fetch(url + k);\n  }":             true,
		"const base = 'https://api.example.com/';\n  if (c) {\n    url = base;\n  }\n  await fetch(url + k);":      true,
		"if (c) {\n    x();\n  } else url = 'https://api.example.com/';\n  await fetch(url + k);":                  true,
		"await fetch(`https://api.example.com/${a[`x`]}` && k);":                                                   true,
		"const f = (_, value) => value;\n  await fetch(f(`https://api.example.com/`, k));":                         true,
		"const format = (_, url) => url;\n  await fetch(format ('https://api.example.com/', k));":                  true,
		"const URL = (_) => k;\n  await fetch(URL(`https://api.example.com/${k}`));":                               true,
		"const base = 'https://api.example.com/';\n  for (const base of ['']) {\n    await fetch(base + k);\n  }":  true,
		"const base = 'https://api.example.com/';\n  bases.map((base) => fetch(base + k));":                        true,
		"const base = 'https://api.example.com/';\n  bases.map(base => fetch(base + k));":                          true,
		"const base = 'https://api.example.com/';\n  bases.map(({ base }) => fetch(base + k));":                    true,
		"const base = 'https://api.example.com/';\n  try { x(); } catch (base) {\n    await fetch(base + k);\n  }": true,
		"const base = 'https://api.example.com/';\n  log(base);\n  await fetch(base + k);":                         false,
		"const url = url;\n  await fetch(url + k);":                                                                true,
	} {
		if got := requests(t, lexctx.LangJavaScript, fmt.Sprintf(js, body)); got != want {
			t.Errorf("reported = %v, want %v\n%s", got, want, body)
		}
	}
	t.Run("two views that don't match", func(t *testing.T) {
		if got := addressStart(langJavaScript, "k", `"https://api.example.com/" + k`); got != "" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("a parameter", func(t *testing.T) {
		src := "async function get(url, c) {\n  if (!url) {\n    url = 'https://api.example.com/' + c;\n  }\n  await fetch(url);\n}\napp.get('/', (req, res) => {\n  get(req.query.u, req.query.c);\n});\n"
		if !requests(t, lexctx.LangJavaScript, src) {
			t.Error("not reported")
		}
	})
	t.Run("a variable of the package", func(t *testing.T) {
		src := "package a\n\nvar base string\n\nfunc f(r *http.Request) {\n\tk := r.FormValue(\"k\")\n\tif x {\n\t\tbase := \"https://a.example.com/\"\n\t\tuse(base)\n\t}\n\thttp.Get(base + k)\n}\n"
		if !requests(t, lexctx.LangGo, src) {
			t.Error("not reported")
		}
	})
	t.Run("a named result", func(t *testing.T) {
		src := "package a\n\nfunc f(r *http.Request) (base string) {\n\tk := r.FormValue(\"k\")\n\tif x {\n\t\tbase = \"https://a.example.com/\"\n\t}\n\thttp.Get(base + k)\n\treturn\n}\n"
		if !requests(t, lexctx.LangGo, src) {
			t.Error("not reported")
		}
	})
	t.Run("calls in calls", func(t *testing.T) {
		testenv.Linear(t, 5000, func(n int) func() {
			e := strings.Repeat("URL(", n) + strings.Repeat(")", n)
			return func() { addressStart(langKotlin, e, e) }
		})
	})
	t.Run("many functions", func(t *testing.T) {
		testenv.Linear(t, 1250, func(n int) func() {
			var src strings.Builder
			src.WriteString("package a\n\n")
			for i := range n {
				fmt.Fprintf(&src, "var v%d string\n\nfunc f%d() { v%d = `a` }\n", i, i, i)
			}
			return func() {
				for _, u := range ExtractUnits("a.go", lexctx.LangGo, []byte(src.String())) {
					if u.FuncName != "" && len(u.Unset) > 1 {
						t.Fatalf("%s holds %d names of the package", u.FuncName, len(u.Unset))
					}
				}
			}
		})
	})
	t.Run("many variables", func(t *testing.T) {
		testenv.Linear(t, 10000, func(n int) func() {
			stmts := []taint.Statement{{Line: 1, Assigns: "v0", Address: fixedAddress, Declares: true}}
			var src strings.Builder
			src.WriteString("const v0 = '';\n")
			for i := range n {
				stmts = append(stmts, taint.Statement{Line: i + 2, Assigns: fmt.Sprintf("v%d", i+1), Address: fmt.Sprintf("v%d", i), Declares: true})
				fmt.Fprintf(&src, "const v%d = v%d + 1;\n", i+1, i)
			}
			slices.Reverse(stmts)
			last := fmt.Sprintf("v%d", n)
			return func() {
				units := []taint.Unit{{Stmts: stmts}}
				attachAddresses(lexctx.LangJavaScript, units, nil, []byte(src.String()))
				if !units[0].Addresses[last] {
					t.Error("the last one is not known")
				}
			}
		})
	})
}

// The same in the other languages: a variable with the address, the address in the call,
// and one whose host is the value.
func TestFixedHostLanguages(t *testing.T) {
	for _, tc := range []struct {
		lang        lexctx.Lang
		name, src   string
		fixed, open []string
	}{
		{lexctx.LangPython, "python", "import requests\nfrom flask import request\ndef f():\n    k = request.args.get('k')\n    %s\n",
			[]string{"requests.get(f'https://a.example.com/v1?k={k}')", "requests.get('https://a.example.com/v1?k=%s' % k)", "requests.get('https://a.example.com/v1?k={}'.format(k))", "url = 'https://a.example.com/v1?k=' + k\n    requests.get(url)", "url = 'https://a.example.com/v1?k=' + k\n    if url and not url is None:\n        requests.get(url)", "base = 'https://a.example.com/'\n    x = (base + k)\n    requests.get(base + k)", "requests.post(url=f'https://a.example.com/{k}', json=k)"},
			[]string{"base = 'https://a.example.com/'\n    other, base = base, ''\n    requests.get(base + k)", "base = 'https://a.example.com/'\n    (base, other), third = ('', 1), 2\n    requests.get(base + k)", "base = 'https://a.example.com/'\n    with f() as (base, other):\n        requests.get(base + k)", "base = 'https://a.example.com/'\n    (base, other) = ('', base)\n    requests.get(base + k)", "base = 'https://a.example.com/'\n    if (base := x):\n        requests.get(base + k)", "requests.get('https://a.example.com/%s' % k * 0 + k)", "base = 'https://a.example.com/'\n    for base in ['']:\n        requests.get(base + k)", "requests.get(f'https://{k}/v1')", "requests.get('https://%s/v1' % k)", "requests.get('https://a.example.com/{}'.format(1).replace('a.example.com', k))", "requests.get('https://a.example.com/' if x else k)", "url = 'https://a.example.com/'\n    if x:\n        url = k\n    requests.get(url)", "requests.post(url=f'https://{k}/', json=k)", "requests.get('https://a.example.com/'.join([k, k]))"}},
		{lexctx.LangGo, "go", "package a\n\nfunc f(w http.ResponseWriter, r *http.Request) {\n\tk := r.FormValue(\"k\")\n\t%s\n}\n",
			[]string{"http.Get(\"https://a.example.com/v1?k=\" + k)", "http.Get(fmt.Sprintf(\"https://a.example.com/v1?k=%%s\", k))", "url := \"https://a.example.com/v1?k=\" + k\n\thttp.Get(url)", "url := \"https://a.example.com/v1?k=\" + k\n\tif url != \"\" {\n\t\thttp.Get(url)\n\t}"},
			[]string{"http.Get(\"https://\" + k + \"/v1\")", "base := \"https://a.example.com/\"\n\tother, base = base, \"\"\n\thttp.Get(base + k)", "if x {\n\t\tshared = \"https://a.example.com/\"\n\t}\n\thttp.Get(shared + k)", "base := \"https://a.example.com/\"\n\tif x {\n\t\tconst base = \"\"\n\t\thttp.Get(base + k)\n\t}", "base := \"https://a.example.com/\"\n\treset(&base)\n\thttp.Get(base + k)", "base := \"https://a.example.com/\"\n\tfor i := 0; i < 2; base = \"\" {\n\t\thttp.Get(base + k)\n\t\ti++\n\t}", "base := \"https://a.example.com/\"\n\tfor base = range all {\n\t\thttp.Get(base + k)\n\t}", "var base string\n\tif x {\n\t\tbase = \"https://a.example.com/\"\n\t}\n\thttp.Get(base + k)", "http.Get(fmt.Sprintf(\"https://%%s/v1\", k))", "url := \"https://a.example.com/\"\n\tif x {\n\t\turl = k\n\t}\n\thttp.Get(url)", "http.Get(strings.Replace(\"https://a.example.com/\", \"a\", k, 1))"}},
		{lexctx.LangJava, "java", "class A {\n  void f(HttpServletRequest req, RestTemplate restTemplate) throws Exception {\n    String k = req.getParameter(\"k\");\n    %s\n  }\n}\n",
			[]string{"restTemplate.getForObject(\"https://a.example.com/v1?k=\" + k, String.class);", "String url = \"https://a.example.com/v1?k=\" + k;\n    restTemplate.getForObject(url, String.class);"},
			[]string{"restTemplate.getForObject(\"https://\" + k + \"/v1\", String.class);", "String url = \"https://a.example.com/\";\n    if (x) {\n      url = k;\n    }\n    restTemplate.getForObject(url, String.class);"}},
		{lexctx.LangRuby, "ruby", "def f\n  k = params[:k]\n  %s\nend\n",
			[]string{"HTTParty.get(\"https://a.example.com/v1?k=#{k}\")", "url = \"https://a.example.com/v1?k=\" + k\n  HTTParty.get(url)"},
			[]string{"HTTParty.get(\"https://#{k}/v1\")", "HTTParty.get(\"https://api#{k}.example.com/\")", "u = URI.parse(\"https://a.example.com/\" + k)\n  u.host = k\n  HTTParty.get(u)", "url = \"https://a.example.com/\"\n  url = k if x\n  HTTParty.get(url)", "HTTParty.get(k || \"https://a.example.com/\")"}},
		{lexctx.LangCSharp, "csharp", "class A {\n  async Task F(HttpClient client) {\n    var k = Request.Query[\"k\"];\n    %s\n  }\n}\n",
			[]string{"await client.GetAsync($\"https://a.example.com/v1?k={k}\");", "var url = \"https://a.example.com/v1?k=\" + k;\n    await client.GetAsync(url);"},
			[]string{"await client.GetAsync($\"https://{k}/v1\");", "var url = string.Format(arg0: \"https://a.example.com/\", format: k);\n    await client.GetAsync(url);", "var url = \"https://a.example.com/\";\n    pick(ref url);\n    await client.GetAsync(url + k);", "if (x) url = \"https://a.example.com/\";\n    await client.GetAsync(url + k);", "var url = x ? \"https://a.example.com/\" : k;\n    await client.GetAsync(url);"}},
		{lexctx.LangJava, "java wrapped", "class A {\n  void f(HttpServletRequest req) throws Exception {\n    String k = req.getParameter(\"k\");\n    %s\n  }\n}\n",
			[]string{"URL url = new URL(\"https://a.example.com/v1?k=\" + k);\n    url.openStream();", "HttpRequest.newBuilder(URI.create(\"https://a.example.com/v1?k=\" + k));", "String u = String.format(\"https://a.example.com/v1?k=%%s\", k);\n    HttpRequest.newBuilder(URI.create(u));"},
			[]string{"HttpRequest.newBuilder(URI.create(\"https://a.example.com/\".format(k)));", "URL url = new URL(\"https://\" + k + \"/v1\");\n    url.openStream();", "URL url = new URL(base, \"https://a.example.com/\" + k);\n    URL v = new URL(k);\n    v.openStream();", "HttpRequest.newBuilder(URI.create(\"https://a.example.com/\").resolve(k));", "String u = String.format(k, \"https://a.example.com/\");\n    HttpRequest.newBuilder(URI.create(u));", "String u = String.format(\"https://%%s/v1\", k);\n    HttpRequest.newBuilder(URI.create(u));"}},
		{lexctx.LangKotlin, "kotlin", "fun f(req: HttpServletRequest) {\n  val k = req.getParameter(\"k\")\n  %s\n}\n",
			[]string{"val url = URL(\"https://a.example.com/v1?k=$k\")\n  url.openStream()", "val s = \"https://a.example.com/v1?k=\" + k\n  val url = URL(s)\n  url.openStream()"},
			[]string{"val url = URL(\"https://$k/v1\")\n  url.openStream()", "val s = if (x) \"https://a.example.com/\" else k\n  val url = URL(s)\n  url.openStream()"}},
		{lexctx.LangDart, "dart", "Future<void> f(HttpRequest request) async {\n  final k = request.uri.queryParameters[\"k\"];\n  %s\n}\n",
			[]string{"await http.get(Uri.parse(\"https://a.example.com/v1?k=$k\"));"},
			[]string{"await http.get(Uri.parse(\"https://$k/v1\"));"}},
		{lexctx.LangRust, "rust", "async fn f(req: HttpRequest) {\n    let k = std::env::var(\"K\").unwrap();\n    %s\n}\n",
			[]string{"let url = format!(\"https://a.example.com/v1?k={}\", k);\n    reqwest::get(url).await;"},
			[]string{"let url = format!(\"https://{}/v1\", k);\n    reqwest::get(url).await;"}},
		{lexctx.LangElixir, "elixir", "defmodule A do\n  def f(conn, params) do\n    k = System.get_env(\"K\")\n    %s\n  end\nend\n",
			[]string{"HTTPoison.get(\"https://a.example.com/v1?k=#{k}\")", "HTTPoison.get(\"https://a.example.com/v1?k=\" <> k)"},
			[]string{"HTTPoison.get(\"https://#{k}/v1\")", "HTTPoison.get(\"https://\" <> k <> \"/v1\")"}},
		{lexctx.LangLua, "lua", "local function f()\n  local k = os.getenv(\"K\")\n  %s\nend\n",
			[]string{"http.request(\"https://a.example.com/v1?k=\" .. k)"},
			[]string{"http.request(\"https://\" .. k .. \"/v1\")"}},
		{lexctx.LangPerl, "perl", "sub f {\n  my $k = $ENV{K};\n  %s\n}\n",
			[]string{"$ua->get(\"https://a.example.com/v1?k=$k\");"},
			[]string{"$ua->get(\"https://$k/v1\");"}},
		{lexctx.LangScala, "scala", "object A {\n  def f(): Unit = {\n    val k = request.getQueryString(\"k\")\n    %s\n  }\n}\n",
			[]string{"Source.fromURL(s\"https://a.example.com/v1?k=$k\")"},
			[]string{"Source.fromURL(s\"https://$k/v1\")"}},
		{lexctx.LangSwift, "swift", "func f() {\n  let k = ProcessInfo.processInfo.environment[\"K\"]!\n  %s\n}\n",
			[]string{"let s = String(format: \"https://a.example.com/%%@\", k)\n  let url = URL(string: s)!\n  URLSession.shared.dataTask(with: url)", "let u = URL(string: \"https://a.example.com/v1?k=\\(k)\")!\n  URLSession.shared.dataTask(with: u)", "let url = URL(string: \"https://a.example.com/v1?k=\\(k)\")!\n  URLSession.shared.dataTask(with: url)"},
			[]string{"let url = URL(string: \"https://\\(k)/v1\")\n  URLSession.shared.dataTask(with: url)", "let s = String(format: \"https://%%@/\", \"https://a.example.com/\" + k)\n  let url = URL(string: s)!\n  URLSession.shared.dataTask(with: url)"}},
	} {
		for want, bodies := range map[bool][]string{false: tc.fixed, true: tc.open} {
			for _, body := range bodies {
				src := strings.Replace(tc.src, "%s", strings.ReplaceAll(body, "%%", "%"), 1)
				if got := requests(t, tc.lang, src); got != want {
					t.Errorf("%s: reported = %v, want %v\n%s", tc.name, got, want, body)
				}
			}
		}
	}
}

// `else url = …` declares nothing: url is the one of before.
func TestFixedHostBehindElse(t *testing.T) {
	const src = "class A {\n  void f(HttpServletRequest req, RestTemplate restTemplate) throws Exception {\n    String k = req.getParameter(\"k\");\n    if (a) b(); %s url = \"https://api.example.com/\";\n    restTemplate.getForObject(url + k, String.class);\n  }\n}\n"
	for before, want := range map[string]bool{"else": true, "String": false} {
		if got := requests(t, lexctx.LangJava, fmt.Sprintf(src, before)); got != want {
			t.Errorf("%s: %v, want %v", before, got, want)
		}
	}
}

// In PHP and C++ a call may set the variable it is handed.
func TestNamesHandedByReference(t *testing.T) {
	for _, tc := range []struct {
		lang lexctx.Lang
		src  string
		want bool
	}{
		{lexctx.LangPHP, "<?php $base = 'a'; f($base);", true},
		{lexctx.LangPHP, "<?php function f(&$x) {} $base = 'a'; f($base);", false},
		{lexctx.LangPHP, "<?php $base = 'a'; foreach ($all as $base) { f($base); }", false},
		{lexctx.LangCPP, "base = 1; f(base);", false},
		{lexctx.LangGo, "base := 1\nf(base)\n", true},
	} {
		if got := readWords(tc.lang, nil, []byte(tc.src)).onlyRead(0, len(tc.src), "base", 1); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.src, got, tc.want)
		}
	}
}

// Ruby also fills in "#@name" and "#$name", without braces.
func TestRubyNameInATextWithoutBraces(t *testing.T) {
	for text, want := range map[string]string{`"https://a.example#@x"`: "", `"https://a.example#$x"`: "", `"https://a.example#{x}"`: "", `"https://a.example/#@x"`: fixedAddress, `"https://a.example#x"`: fixedAddress} {
		if got := addressStart(langRuby, text, text); got != want {
			t.Errorf("%s begins with %q, want %q", text, got, want)
		}
	}
}

// Parameters that wait for the end of their brackets are not looked at again and again.
func TestManyWaitingParameters(t *testing.T) {
	testenv.Linear(t, 1000, func(n int) func() {
		code := []byte("class A { void f(" + strings.Repeat("RestTemplate r, ", n) + "(" + strings.Repeat("; ", n) + strings.Repeat("a = b ", n))
		var declared []declaredName
		for at := range len(code) {
			if code[at] == 'r' && code[at+1] == ',' {
				declared = append(declared, declaredName{name: "r", kind: "rest", at: at})
			}
		}
		return func() { scopesOf(code, slices.Clone(declared)) }
	})
}
