package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// markTreeFixedAddresses skips files without the literal scheme delimiter.
func TestFixedServerPrefixRequiresSchemeDelimiter(t *testing.T) {
	for _, prefix := range []string{"//a.example/", "https:/a.example/", "https:a.example/"} {
		if fixedLiteralPrefix.MatchString(prefix) {
			t.Errorf("fixedLiteralPrefix matches %q without ://", prefix)
		}
	}
}

// A value behind the server that the code names doesn't choose where a request goes (#1526).
// One in the host, the port or the scheme does, and so does one right behind the host.
func TestFixedServer(t *testing.T) {
	t.Run("parsed", checkFixedServer)
	t.Run("line by line", func(t *testing.T) {
		t.Setenv("NOX_TAINT_TREESITTER", "none") // as in a file that the parser can't read
		checkFixedServer(t)
	})
}

func checkFixedServer(t *testing.T) {
	const js = "app.get('/', async (req, res) => {\n  const k = req.query.k;\n  %s\n});\n"
	for _, tc := range []struct {
		lang         lexctx.Lang
		around       string
		silent, seen []string
	}{
		{lexctx.LangJavaScript, js, []string{
			"await fetch(`https://a.example/v1?k=${k}`);",
			"await fetch('https://a.example/v1?k=' + k);",
			"await fetch('https://a.example#' + k);",
			"await fetch('https://a.example/\\'' + k);",
			"await fetch(`https://a.example:8443/v1/${k}/x`, { method: 'POST', body: k });",
			"await fetch(`https://a.example?k=${k ? k : 'a'}`);",
			"await fetch(`https://a.example/v1?k=${req.query.x}`);",
			"await fetch('https://a.example/' + pick(k ? k : 1)[0].x + '/y');",
			"const url = `https://a.example/v1?k=${k}`;\n  try {\n    await fetch(url);\n  } catch (e) {}\n  log(url);",
			"const url = 'https://a.example/v1?k=' + k;\n  await fetch(url, { method: 'POST' });",
			"const url = 'https://a.example/v1?k=' + k\n\n  // no semicolon\n  await fetch(url)",
		}, []string{
			"await fetch(`https://${k}/v1`);",
			"await fetch(`https://a.example${k}`);",
			"await fetch('https://a.example' + k);",
			"await fetch('https://a.example:' + k + '/');",
			"await fetch(`https://a.example:${k}/v1`);",
			"await fetch(`https://${k}.example/v1`);",
			"await fetch(`https://user@${k}/v1`);",
			"await fetch(`${k}://a.example/v1`);",
			"await fetch(k + 'https://a.example/v1');",
			"await fetch(c ? 'https://a.example/' + k : k);",
			"await fetch('https://a.example/' + c ? k : 1);",
			"await fetch('https://a.example/' && k);",
			"await fetch('https://a.example/' + c || k);",
			"await fetch('https://a.example/'.replace('a.example', k));",
			"await fetch('https://a.example/'.slice(0, 8) + k);",
			"await fetch(('https://a.example/', k));",
			"await fetch(pick('https://a.example/', k));",
			"await fetch(f`https://a.example/${k}`);",
			"await Promise.all([fetch(k), fetch('https://a.example/' + k)]);",
			"let url = 'https://a.example/' + k;\n  await fetch(url);\n  url = k;",
			"const url = c ? 'https://a.example/' + k : k;\n  await fetch(url);",
			"const url = 'https://a.example/' + k;\n  await fetch(url.slice(18));",
			"const url = 'https://a.example/' + k\n    ? k : 'x';\n  await fetch(url);",
			"const url = 'https://a.example/' + k // why\n    // not\n    || k\n  await fetch(url)",
			"const url = 'https://a.example/' + k;\n  k.map(url => fetch(url));",
			"const url = 'https://a.example/' + k;\n  for (const url of k) {\n    await fetch(url);\n  }",
			"const url = 'https://a.example/' + k;\n  await fetch(url); await k.map(url => fetch(url));",
			"let url = k;\n  if (c) {\n    const url = 'https://a.example/' + k;\n  }\n  await fetch(url);",
			"let url = k;\n  if (c) {\n    const url = 'https://a.example/' + k;\n  }\n  if (d) {\n    await fetch(url);\n  }",
			"let url = k;\n  if (c) { const url = 'https://a.example/' + k; } await fetch(url);",
			"const url = 'https://a.example/' + k;\n  const [a] = url.split('/').slice(3);\n  await fetch(a);",
		}},
		{lexctx.LangPython, "import requests\nfrom flask import request\ndef f():\n    k = request.args.get('k')\n    %s\n", []string{
			"requests.get(f'https://a.example/v1?k={k}')", "requests.get('https://a.example/v1?k=%s' % k)", "requests.get('https://a.example/v1?k={}'.format(k))",
			"requests.post(url=f'https://a.example/{k}', json=k)", "requests.request('GET', 'https://a.example/' + k)", "requests.request('GET', 'https://a.example/' + k, timeout=5)", "requests.request( 'GET' , 'https://a.example/' + k , None)", "requests.post(json=k, url='https://a.example/' + k)",
		}, []string{
			"requests.get(f'https://{k}/v1')", "requests.get('https://%s/v1' % k)", "requests.get('https://a.example/{}'.format(1).replace('a.example', k))",
			"requests.get('https://a.example/' if x else k)", "requests.get('https://a.example/' + x or k)", "requests.get('https://a.example/'.join([k, k]))",
			"requests.post(url=f'https://{k}/', json=k)", "requests.request('https://a.example/', k)", "requests.get(rb'https://a.example/' if x else k)",
		}},
		{lexctx.LangGo, "package a\n\nfunc f(w http.ResponseWriter, r *http.Request) {\n\tk := r.FormValue(\"k\")\n\t%s\n}\n",
			[]string{"http.Get(\"https://a.example/v1?k=\" + k)", "http.Get(fmt.Sprintf(\"https://a.example/v1?k=%s\", k))", "http.NewRequest(\"GET\", `https://a.example/`+k+\"/x\", nil)"},
			[]string{"http.Get(\"https://\" + k + \"/v1\")", "http.Get(\"https://a.example\" + k)", "http.Get(fmt.Sprintf(\"https://%s/v1\", k))", "http.Get(my.Sprintf(\"https://a.example/\", k))", "http.Get(strings.Replace(\"https://a.example/\", \"a\", k, 1))"}},
		{lexctx.LangJava, "class A {\n  void f(HttpServletRequest req, RestTemplate restTemplate) throws Exception {\n    String k = req.getParameter(\"k\");\n    %s\n  }\n}\n",
			[]string{"restTemplate.getForObject(\"https://a.example/v1?k=\" + k, String.class);", "final String url = \"https://a.example/v1?k=\" + k;\n    restTemplate.getForObject(url, String.class);"},
			[]string{"restTemplate.getForObject(\"https://\" + k + \"/v1\", String.class);", "String url = \"https://a.example/\" + k;\n    if (x) {\n      url = k;\n    }\n    restTemplate.getForObject(url, String.class);"}},
		{lexctx.LangKotlin, "fun f(req: HttpServletRequest, restTemplate: RestTemplate) {\n  val k = req.getParameter(\"k\")\n  %s\n}\n",
			[]string{"restTemplate.getForObject(\"https://a.example/v1?k=$k\", String::class.java)", "val url = \"https://a.example/v1?k=$k\"\n  restTemplate.getForObject(url, String::class.java)"},
			[]string{"restTemplate.getForObject(\"https://$k/v1\", String::class.java)", "restTemplate.getForObject(\"https://a.example$k\", String::class.java)", "var url = \"https://a.example/$k\"\n  url = k\n  restTemplate.getForObject(url, String::class.java)"}},
		{lexctx.LangRuby, "def f\n  k = params[:k]\n  @k = k\n  %s\nend\n",
			[]string{"HTTParty.get(\"https://a.example/v1?k=#{k}\")", "HTTParty.get(\"https://a.example/v1?k=\" + k)"},
			[]string{"HTTParty.get(\"https://#{k}/v1\")", "HTTParty.get(\"https://a.example#{k}\")", "HTTParty.get(\"https://a.example#\" \"@#{k}\")", "HTTParty.get(k || \"https://a.example/\")", "HTTParty.get(\"https://a.example/\".sub(\"a.example\", k))"}},
		{lexctx.LangCSharp, "class A {\n  async Task F(HttpClient client) {\n    var k = Request.Query[\"k\"];\n    %s\n  }\n}\n",
			[]string{"await client.GetAsync($\"https://a.example/v1?k={k}\");", "await client.GetAsync(\"https://a.example/v1?k=\" + k);"},
			[]string{"await client.GetAsync($\"https://{k}/v1\");", "await client.GetAsync(x ? \"https://a.example/\" : k);"}},
		{lexctx.LangPerl, "sub f {\n  my $k = $ENV{K};\n  %s\n}\n",
			[]string{"$ua->get(\"https://a.example/v1?k=$k\");", "$ua->get('https://a.example/v1?k=' . $k);"}, []string{"$ua->get(\"https://$k/v1\");", "$ua->get('https://a.example' . $k);"}},
		{lexctx.LangLua, "local function f()\n  local k = os.getenv(\"K\")\n  %s\nend\n",
			[]string{"http.request(\"https://a.example/v1?k=\" .. k)"}, []string{"http.request(\"https://\" .. k .. \"/v1\")"}},
		{lexctx.LangElixir, "defmodule A do\n  def f(conn, params) do\n    k = System.get_env(\"K\")\n    %s\n  end\nend\n",
			[]string{"HTTPoison.get(\"https://a.example/v1?k=#{k}\")", "HTTPoison.get(\"https://a.example/v1?k=\" <> k)", "HTTPoison.post(\"https://a.example/\" <> k, \"x\")"}, []string{"HTTPoison.get(\"https://a.example/\", k)", "HTTPoison.get(\"https://#{k}/v1\")", "HTTPoison.get(\"https://a.example\" <> k)"}},
		{lexctx.LangScala, "object A {\n  def f(): Unit = {\n    val k = request.getQueryString(\"k\")\n    %s\n  }\n}\n",
			[]string{"Source.fromURL(s\"https://a.example/v1?k=$k\")"}, []string{"Source.fromURL(s\"https://$k/v1\")", "Source.fromURL(s\"https://a.example/$k\", enc = k)"}},
		{lexctx.LangDart, "Future<void> f(HttpRequest request) async {\n  final k = request.uri.queryParameters[\"k\"];\n  %s\n}\n",
			[]string{"await http.get(\"https://a.example/v1?k=$k\");"}, []string{"await http.get(\"https://$k/v1\");"}},
		{lexctx.LangRust, "async fn f(req: HttpRequest) {\n    let k = std::env::var(\"K\").unwrap();\n    %s\n}\n",
			nil, []string{"reqwest::get(format!(\"https://a.example/v1?k={}\", k)).await;"}},
	} {
		for want, bodies := range map[bool][]string{false: tc.silent, true: tc.seen} {
			for _, body := range bodies {
				src := strings.Replace(tc.around, "%s", body, 1)
				if got := slices.Contains(analyzeRuleIDs(t, "a", tc.lang, src), "TAINT-006"); got != want {
					t.Errorf("%s: reported = %v, want %v\n%s", tc.lang, got, want, body)
				}
			}
		}
	}
}

// In a page or a command it doesn't matter which server the text names.
func TestFixedServerIsForRequestsOnly(t *testing.T) {
	for call, want := range map[string]string{
		"res.send('https://a.example/' + k)":                      "TAINT-003",
		"require('child_process').exec('https://a.example/' + k)": "TAINT-002",
		"db.query('https://a.example/' + k)":                      "TAINT-001",
	} {
		src := "app.get('/', (req, res) => {\n  const k = req.query.k;\n  " + call + ";\n});\n"
		if got := analyzeRuleIDs(t, "a.js", lexctx.LangJavaScript, src); !slices.Contains(got, want) {
			t.Errorf("%s: %v, want %s", call, got, want)
		}
	}
	src := "import subprocess\nfrom flask import request\n\ndef f():\n    k = request.args['k']\n    subprocess.run('https://a.example/' + k)\n"
	if got := analyzeRuleIDs(t, "a.py", lexctx.LangPython, src); !slices.Contains(got, "TAINT-002") {
		t.Errorf("subprocess.run: %v, want TAINT-002", got)
	}
}
