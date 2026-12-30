package engine

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

func TestFixedServerLocalText(t *testing.T) {
	for _, group := range []struct {
		path            string
		lang            lexctx.Lang
		head, tail      string
		quiet, reported []string
	}{
		{"a.py", lexctx.LangPython, "import requests\nfrom flask import request\ndef f():\n    k = request.args['k']\n    ", "\n",
			[]string{
				"url = 'https://a.example/v1?k=' + k\n    requests.get(url)",
				"url = f'https://a.example?key={k}'\n    requests.get(url=url)",
				"with open('a.txt') as notes:\n        notes.read()\n    url = 'https://a.example/' + k\n    requests.get(url)",
			}, []string{
				"url = 'https://a.example/' + k\n    with pick(k) as url:\n        requests.get(url)",
				"url = 'https://a.example/' + k\n    with pick(k) as url:\n        pass\n    requests.get(url)",
				"url = 'https://a.example/' + k\n    with pick(k) as (url, other):\n        pass\n    requests.get(url)",
				"url = 'https://a.example/' + k\n    url = k\n    requests.get(url)",
				"url = 'https://a.example/' + k\n    while True:\n        requests.get(url)\n        url = k",
				"url = 'https://a.example/' + k\n    if k:\n        url += k\n    requests.get(url)",
				"url = 'https://a.example/' + k\n    def change():\n        nonlocal url\n        url = k\n    change()\n    requests.get(url)",
				"url = 'https://a.example/' + k\n    for url in [k]:\n        requests.get(url)",
				"url = 'https://a.example/' + k\n    url, other = (k, 0)\n    requests.get(url)",
				"url = 'https://a.example/' + k\n    if (url := k):\n        requests.get(url)",
				"global url\n    url = 'https://a.example/' + k\n    requests.get(url)",
				"url = 'https://a.example/' + k\n    requests.get(url.replace('a.example', k))",
				"url = 'https://a.example/{}/'.format(k)\n    requests.get(url)",
				"url = 'https://a.example' + k\n    requests.get(url)",
				"url = 'https://a.example:' + k + '/'\n    requests.get(url)",
				"url = k + 'https://a.example/'\n    requests.get(url)",
				"url = 'https://a.example/' + k\n    r = requests.get(url)\n    requests.get(r.headers['Location'] + k)",
			}},
		{"a.ts", lexctx.LangJavaScript, "async function f(req: Request) {\n  const k = req.query.k;\n  ", "\n}\n",
			[]string{
				"let url: string = `https://a.example/#key=${k}`;\n  await fetch(url);",
				"var url = 'https://a.example/v1?k=' + k;\n  await fetch(url);",
			}, []string{
				"let url = 'https://a.example/' + k;\n  await fetch(url);\n  url = k;",
				"let url = 'https://a.example/' + k;\n  while (true) {\n    await fetch(url);\n    url = k;\n  }",
				"let url = 'https://a.example/' + k;\n  if (k) {\n    url += k;\n  }\n  await fetch(url);",
				"let url = 'https://a.example/' + k;\n  const change = () => { url = k; };\n  change();\n  await fetch(url);",
				"let url = 'https://a.example/' + k;\n  {\n    let url = k;\n    await fetch(url);\n  }",
				"let url = 'https://a.example/' + k;\n  [url] = [k];\n  await fetch(url);",
				"let url = 'https://a.example/' + k;\n  for (url of [k]) {\n    await fetch(url);\n  }",
				"let url = 'https://a.example/' + k;\n  await fetch(url.replace('a.example', k));",
				"let url = 'https://a.example' + k;\n  await fetch(url);",
				"let url = 'https://user@' + k + '/';\n  await fetch(url);",
				"let url = 'https://a.example\\\\' + k;\n  await fetch(url);",
				"let url = 'https://a.example ' + k;\n  await fetch(url);",
			}},
		{"a.go", lexctx.LangGo, "package a\nfunc f(w http.ResponseWriter, r *http.Request) {\n\tk := r.FormValue(\"k\")\n\t", "\n}\n",
			[]string{
				"url := \"https://a.example/v1?k=\" + k\n\thttp.Get(url)",
				"var url string = \"https://a.example:8443/\" + k\n\thttp.Get(url)",
				"url := \"https://a.example#\" + k\n\thttp.Get(url)",
			}, []string{
				"url := \"https://a.example/\" + k\n\turl = k\n\thttp.Get(url)",
				"url := \"https://a.example/\" + k\n\tfor {\n\t\thttp.Get(url)\n\t\turl = k\n\t}",
				"url := \"https://a.example/\" + k\n\tif k != \"\" { url += k }\n\thttp.Get(url)",
				"url := \"https://a.example/\" + k\n\tp := &url\n\t*p = k\n\thttp.Get(url)",
				"url := \"https://a.example/\" + k\n\turl, x := k, 0\n\thttp.Get(url)",
				"url := \"https://a.example/\" + k\n\t{\n\t\turl := k\n\t\thttp.Get(url)\n\t}",
				"url := \"https://a.example\" + k\n\thttp.Get(url)",
				"url := strings.Replace(\"https://a.example/\", \"a.example\", k, 1)\n\thttp.Get(url)",
			}},
		{"a.rb", lexctx.LangRuby, "def f\n  k = params[:k]\n  ", "\nend\n",
			[]string{
				"url = \"https://a.example/v1?k=#{k}\"\n  HTTParty.get(url)",
				"url = \"https://a.example/v1?k=\" + k\n  HTTParty.get(url)",
			}, []string{
				"url = \"https://a.example/\" + k\n  url = k\n  HTTParty.get(url)",
				"url = \"https://a.example/\" + k\n  while true\n    HTTParty.get(url)\n    url = k\n  end",
				"url = \"https://a.example/\" + k\n  url << k\n  HTTParty.get(url)",
				"url = \"https://a.example/\" + k\n  same = url\n  same.replace(k)\n  HTTParty.get(url)",
				"url = \"https://a.example/\" + k\n  binding.local_variable_set(:url, k)\n  HTTParty.get(url)",
				"url = \"https://a.example/\" + k\n  url, other = k, 0\n  HTTParty.get(url)",
				"url = \"https://a.example#{k}\"\n  HTTParty.get(url)",
				"url = \"https://a.example/\".sub('a.example', k)\n  HTTParty.get(url)",
			}},
		{"a.cs", lexctx.LangCSharp, "class A {\n  async Task F(HttpClient client) {\n    var k = Request.Query[\"k\"];\n    ", "\n  }\n}\n",
			[]string{
				"var url = $\"https://a.example/v1?k={k}\";\n    await client.GetAsync(url);",
				"string url = \"https://a.example/v1?k=\" + $\"{k}\";\n    await client.GetAsync(url);",
			}, []string{
				"var url = \"https://a.example/\" + k;\n    url = k;\n    await client.GetAsync(url);",
				"var url = \"https://a.example/\" + k;\n    while (true) {\n      await client.GetAsync(url);\n      url = k;\n    }",
				"var url = \"https://a.example/\" + k;\n    if (c) url += k;\n    await client.GetAsync(url);",
				"var url = \"https://a.example/\" + k;\n    Change(ref url, k);\n    await client.GetAsync(url);",
				"var url = \"https://a.example/\" + k;\n    Change(out url, k);\n    await client.GetAsync(url);",
				"var url = \"https://a.example/\" + k;\n    await client.GetAsync(url.Replace(\"a.example\", k));",
				"var url = $\"https://a.example:{k}/\";\n    await client.GetAsync(url);",
				"var url = \"https://a.example\" + k;\n    await client.GetAsync(url);",
			}},
	} {
		t.Run(group.path, func(t *testing.T) {
			checkFixedAddresses(t, group.path, group.lang, group.head, group.tail, group.quiet, group.reported)
		})
	}
}

func TestFixedServerInlineAddress(t *testing.T) {
	t.Run("JavaScript", func(t *testing.T) {
		checkFixedAddresses(t, "a.js", lexctx.LangJavaScript, "async function f(req) {\n  const k = req.query.k;\n  ", "\n}\n",
			[]string{
				"await fetch(new URL(`https://a.example/v1?k=${k}`));",
				"await fetch(URL.parse('https://a.example/#' + k));",
			},
			[]string{
				"await fetch(URL.parse(k, 'https://a.example/'));",
				"await fetch(new URL(k, 'https://a.example/'));",
				"await fetch(new URL('https://a.example/' + k, 'https://b.example/'));",
				"await fetch(new URL('https://a.example' + k));",
				"await fetch(new URL(`https://a.example:${k}/`));",
				"await fetch(new URL(`https://a.example/${k}`).pathname);",
				"const url = new URL('https://a.example/' + k);\n  url.host = k;\n  await fetch(url);",
				"let url = new URL('https://a.example/' + k);\n  await fetch(url);",
				"const URL = s => k;\n  await fetch(new URL('https://a.example/' + k));",
				"globalThis.URL = Other;\n  await fetch(new URL('https://a.example/' + k));",
				"with (req.body) {\n    await fetch(new URL('https://a.example/' + k));\n  }",
				"await Promise.all([fetch(k), fetch(new URL('https://a.example/' + k))]);",
			})
	})
	t.Run("Java", func(t *testing.T) {
		checkFixedAddresses(t, "A.java", lexctx.LangJava, "import java.net.URI;\nclass A {\n  void f(HttpServletRequest req, RestTemplate restTemplate) {\n    String k = req.getParameter(\"k\");\n    ", "\n  }\n}\n",
			[]string{
				"restTemplate.getForObject(URI.create(\"https://a.example/\" + k), String.class);",
				"restTemplate.getForObject(java.net.URI.create(\"https://a.example?\" + k), String.class);",
			}, []string{
				"restTemplate.getForObject(URI.create(\"https://a.example:\" + k + \"/\"), String.class);",
				"restTemplate.getForObject(URI.create(\"https://a.example/\" + k).resolve(k), String.class);",
				"URI url = URI.create(\"https://a.example/\" + k);\n    restTemplate.getForObject(url, String.class);",
				"restTemplate.getForObject(Other.create(\"https://a.example/\" + k), String.class);",
			})
	})
	t.Run("CSharp", func(t *testing.T) {
		checkFixedAddresses(t, "a.cs", lexctx.LangCSharp, "using System;\nclass A {\n  async Task F(HttpClient client) {\n    var k = Request.Query[\"k\"];\n    ", "\n  }\n}\n",
			[]string{"await client.GetAsync(new global::System.Uri($\"https://a.example/v1?k={k}\"));"},
			[]string{
				"await client.GetAsync(new Uri(new Uri(\"https://a.example/\"), k));",
				"await client.GetAsync(new Uri($\"https://a.example:{k}/\"));",
				"await client.GetAsync(new Other(\"https://a.example/\" + k));",
			})
	})
}

func TestFixedServerTrailingComments(t *testing.T) {
	t.Setenv("NOX_TAINT_TREESITTER", "python,javascript,java,ruby,csharp")
	t.Run("JavaScript", func(t *testing.T) {
		const head = "async function f(req) {\n  const k = req.query.k;\n  let url = 'https://a.example/' + k;\n  "
		const tail = "\n}\n"
		checkFixedAddresses(t, "a.js", lexctx.LangJavaScript, head, tail,
			[]string{
				"await fetch(url); // load it: fetch(url, )",
				"await fetch(url, { method: 'GET', tag: '// #' }); /* load it */ /* once */",
			}, []string{
				"await fetch(url); /* load it */ record(k);",
				"await fetch(url); '// not a comment';",
			})
		flows := analyze(t, lexctx.LangJavaScript, head+"await fetch(url); // load it\n  await fetch(k);"+tail)
		var lines []int
		for _, flow := range flows {
			if flow.Sink.RuleID == "TAINT-006" {
				lines = append(lines, flow.SinkLine)
			}
		}
		if !slices.Equal(lines, []int{5}) {
			t.Errorf("TAINT-006 sink lines = %v, want [5]", lines)
		}
	})
	t.Run("Python", func(t *testing.T) {
		checkFixedAddresses(t, "a.py", lexctx.LangPython,
			"import requests\nfrom flask import request\ndef f():\n    k = request.args['k']\n    url = 'https://a.example/' + k\n    ", "\n",
			[]string{"requests.get(url, headers={'X-Tag': '# //'})  # load it"},
			[]string{"requests.get(url); '# not a comment'"})
	})
	t.Run("Ruby", func(t *testing.T) {
		checkFixedAddresses(t, "a.rb", lexctx.LangRuby, "def f\n  k = params[:k]\n  ", "\nend\n",
			[]string{"url = \"https://a.example/\" + k\n  HTTParty.get(url) # load it"}, nil)
	})
	t.Run("CSharp", func(t *testing.T) {
		checkFixedAddresses(t, "a.cs", lexctx.LangCSharp,
			"class A {\n  async Task F(HttpClient client) {\n    var k = Request.Query[\"k\"];\n    ", "\n  }\n}\n",
			[]string{"string url = $\"https://a.example/{k}\";\n    await client.GetAsync(url); // load it"}, nil)
	})
	t.Run("Java", func(t *testing.T) {
		checkFixedAddresses(t, "A.java", lexctx.LangJava,
			"import java.net.URI;\nclass A {\n  void f(HttpServletRequest req, RestTemplate restTemplate) {\n    String k = req.getParameter(\"k\");\n    ", "\n  }\n}\n",
			[]string{"restTemplate.getForObject(URI.create(\"https://a.example/v1//x#key=\" + k), String.class); // load it"}, nil)
	})
}

func TestFixedServerMultilineCallsStillReport(t *testing.T) {
	t.Setenv("NOX_TAINT_TREESITTER", "python,javascript")
	checkFixedAddresses(t, "a.js", lexctx.LangJavaScript,
		"async function f(req) {\n  const k = req.query.k;\n  let url = 'https://a.example/' + k;\n  ", "\n}\n", nil, []string{
			"await fetch(\n    url,\n  );",
			"await Promise.all([\n    fetch(url),\n    (url => fetch(url))(k),\n  ]);",
			"await fetch(new URL(\n    `https://${k}/v1`,\n  ));",
		})
	checkFixedAddresses(t, "a.py", lexctx.LangPython,
		"import requests\nfrom flask import request\ndef f():\n    k = request.args['k']\n    url = 'https://a.example/' + k\n    ", "\n", nil, []string{
			"requests.get(\n        url,\n        timeout=5,\n    )",
			"requests.get(\n        k,  # ) url\n        timeout=5,\n    )",
		})
}

func TestFixedServerLocalsKeepUnknownBindings(t *testing.T) {
	checkFixedAddresses(t, "a.js", lexctx.LangJavaScript, "", "", nil, []string{
		"let url = 'https://a.example/' + process.env.KEY;\nfetch(url);\n",
		"let url = 'https://a.example/' + process.env.KEY;\nfunction load(url) {\n  fetch(url);\n}\nload(process.env.TARGET);\n",
		"function f(req) {\n  let url = 'https://a.example/' + req.query.k;\n  eval(req.query.change);\n  fetch(url);\n}\n",
	})
	checkFixedAddresses(t, "a.ps1", lexctx.LangPowerShell, "", "", nil, []string{
		"$k = $args[0]\n$url = \"https://a.example/?k=$k\"\nInvoke-WebRequest -Uri $url\n",
	})
}

func TestFixedServerKeepsUnprovenCalls(t *testing.T) {
	checkFixedAddresses(t, "a.js", lexctx.LangJavaScript, "async function f(req) {\n  const k = req.query.k;\n  ", "\n}\n", nil, []string{
		"const other = new URL('https://b.example/');\n  Object.getPrototypeOf(other).toString = () => k;\n  await fetch(new URL('https://a.example/' + k));",
		"let url = 'https://a.example/' + k;\n  await Promise.all([fetch(url), (url => fetch(url))(k)]);",
	})
	checkFixedAddresses(t, "A.java", lexctx.LangJava,
		"import java.net.URI;\nclass A extends B {\n  void f(HttpServletRequest req, RestTemplate restTemplate) {\n    String k = req.getParameter(\"k\");\n    ", "\n  }\n}\n",
		nil, []string{"restTemplate.getForObject(URI.create(\"https://a.example/\" + k), String.class);"})
}

func TestFixedServerAuthorityCanStillChange(t *testing.T) {
	t.Setenv("NOX_TAINT_TREESITTER", "python,javascript,java,ruby,csharp,php")
	for _, tc := range []struct {
		name, path string
		lang       lexctx.Lang
		src        string
	}{
		{"destructured URL binding", "a.js", lexctx.LangJavaScript, `async function f(req, factories) {
  const { URL } = factories;
  await fetch(URL.parse('https://api.example/' + req.query.destination));
}
`},
		{"escaped constructor binding", "a.ts", lexctx.LangJavaScript, `async function f(req: Request, factory: typeof URL) {
  const U\u0052L = factory;
  await fetch(new URL('https://api.example/' + req.query.destination));
}
`},
		{"adjacent formatted string extends host", "a.py", lexctx.LangPython, `import requests
from flask import request
def f():
    part = request.args['part']
    url = 'https://api.example' f'{part}/'
    requests.get(url=url)
`},
		{"strip prefix before request", "a.go", lexctx.LangGo, `package a
import ("net/http"; "strings")
func f(r *http.Request) {
    destination := r.FormValue("destination")
    address := "https://api.example/" + destination
    http.Get(strings.TrimPrefix(address, "https://api.example/"))
}
`},
		{"reopened string class replaces concatenation", "a.rb", lexctx.LangRuby, `"".class.class_eval do
  alias_method :original_add, :+
  def +(other)
    return other if self == "https://api.example/"
    original_add(other)
  end
end
def f
  address = "https://api.example/" + params[:destination]
  HTTParty.get(address)
end
`},
		{"overloaded addition", "a.cs", lexctx.LangCSharp, `class Destination {
  private readonly string value;
  public Destination(string value) { this.value = value; }
  public static string operator +(string prefix, Destination destination) => destination.value;
}
class A {
  async Task F(HttpClient client) {
    var input = Request.Query["destination"];
    var destination = new Destination(input);
    var address = "https://api.example/" + destination;
    await client.GetAsync(address);
  }
}
`},
		{"project type at global URI name", "a.cs", lexctx.LangCSharp, `namespace System {
  public sealed class Uri {
    private readonly string destination;
    public Uri(string text) { destination = text.Substring("https://api.example/".Length); }
    public static implicit operator string(Uri uri) => uri.destination;
  }
}
class A {
  async Task F(HttpClient client) {
    var input = Request.Query["destination"];
    await client.GetAsync(new global::System.Uri($"https://api.example/{input}"));
  }
}
`},
		{"package name shadowed by a value", "A.java", lexctx.LangJava, `class A {
  void f(HttpServletRequest req, RestTemplate restTemplate, Factories java) {
    String input = req.getParameter("destination");
    restTemplate.getForObject(java.net.URI.create("https://api.example/" + input), String.class);
  }
}
`},
		{"interpolated cmdlet authority", "a.ps1", lexctx.LangPowerShell, `$inputHost = $args[0]
$address = "https://$inputHost/status"
Invoke-RestMethod -Uri $address
`},
		{"curl handle with a fallback destination", "a.php", lexctx.LangPHP, `<?php
$destination = $_GET['destination'];
$handle = curl_init($destination ?: 'https://api.example/');
curl_exec($handle);
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ids := analyzeRuleIDs(t, tc.path, tc.lang, tc.src); !slices.Contains(ids, "TAINT-006") {
				t.Fatalf("want TAINT-006, got %v", ids)
			}
		})
	}
}

func TestFixedServerWithoutSyntax(t *testing.T) {
	t.Setenv("NOX_TAINT_TREESITTER", "none")
	checkFixedAddresses(t, "a.py", lexctx.LangPython,
		"import requests\nfrom flask import request\ndef f():\n    k = request.args['k']\n    ", "\n", nil,
		[]string{"url = 'https://a.example/' + k\n    requests.get(url)"})
	checkFixedAddresses(t, "a.js", lexctx.LangJavaScript, "async function f(req) {\n  const k = req.query.k;\n  ", "\n}\n", nil,
		[]string{"await fetch(new URL('https://a.example/' + k));"})
}

func checkFixedAddresses(t *testing.T, path string, lang lexctx.Lang, head, tail string, quiet, reported []string) {
	t.Helper()
	for _, group := range []struct {
		want   bool
		bodies []string
	}{{false, quiet}, {true, reported}} {
		for _, body := range group.bodies {
			ids := analyzeRuleIDs(t, path, lang, head+body+tail)
			if got := slices.Contains(ids, "TAINT-006"); got != group.want {
				t.Errorf("reported = %v, want %v\n%s", got, group.want, body)
			}
		}
	}
}

func TestFixedServerLocalsAreLinear(t *testing.T) {
	testenv.Linear(t, 300, func(n int) func() {
		var src strings.Builder
		src.WriteString("function f(req) {\n  const k = req.query.k;\n")
		for i := range n {
			name := "url" + strconv.Itoa(i)
			src.WriteString("  let " + name + " = 'https://a.example/' + k;\n  fetch(" + name + ");\n")
		}
		src.WriteString("}\n")
		content := []byte(src.String())
		return func() { ExtractUnits("a.js", lexctx.LangJavaScript, content) }
	})
}
