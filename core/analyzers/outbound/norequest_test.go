package outbound

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// An address that is built, but not requested at a host the user picks (#1415).
func TestSSRFNoRequest(t *testing.T) {
	for _, tc := range noRequestCases() {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src))
			if (len(got) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v\n%s", len(got) > 0, tc.reported, tc.src)
			}
		})
	}
}

// The function is longer than what is read of it, so the name may be set again.
func TestSSRFFixedHostInALongFunction(t *testing.T) {
	head := "def load(body):\n    image_url = 'https://img.example.com/none.png'\n    while True:\n        r = requests.get(image_url)\n"
	for _, tc := range []struct {
		lines    int
		reported bool
	}{{10, false}, {scopeLimit / 10, true}} {
		src := head + strings.Repeat("        x = 1\n", tc.lines)
		if got := ScanFile("a.py", lexctx.LangPython, []byte(src)); (len(got) > 0) != tc.reported {
			t.Errorf("%d lines: reported = %v, want %v", tc.lines, len(got) > 0, tc.reported)
		}
	}
}

// A parsed URL that a later request is given is reported there, once.
func TestSSRFReportsTheRequestOnce(t *testing.T) {
	src := "class A {\n  void a() {\n    client.target(fixed);\n  }\n  void c(@RequestParam String redirectUrl) {\n    URI uri = URI.create(redirectUrl);\n    b.uri(uri);\n  }\n}\n"
	if got := ScanFile("A.java", lexctx.LangJava, []byte(src)); len(got) != 1 || got[0].Location.StartLine != 7 {
		t.Errorf("findings = %+v, want one on line 7", got)
	}
}

func noRequestCases() []ssrfCase {
	java := func(body string) string {
		return "class A {\n  Object send(@RequestParam String redirectUrl) {\n" + body + "  }\n}\n"
	}
	py := func(params, body string) string {
		return "def load(" + params + "):\n" + body + "    return requests.get(image_url)\n"
	}
	return []ssrfCase{
		// A redirect sends the browser there, not the server.
		{"redirect", "A.java", java("    return HttpResponse.seeOther(URI.create(redirectUrl == null ? \"/\" : redirectUrl));\n"), false},
		{"location header", "A.java", java("    return ResponseEntity.status(302).location(URI.create(redirectUrl)).build();\n"), false},
		{"given to another call", "A.java", java("    return loader.load(URI.create(redirectUrl));\n"), true},
		{"given to another call, a request above it", "A.java", "class A {\n  void a(URI uri) {\n    b.uri(uri);\n  }\n  Object c(@RequestParam String redirectUrl) {\n    URI uri = URI.create(redirectUrl);\n    return loader.load(uri);\n  }\n}\n", true},
		{"own method called redirect", "A.java", java("    return redirect(URI.create(redirectUrl));\n"), true},
		{"requested before the redirect", "A.java", java("    response.redirect(new URL(redirectUrl).openStream().toString());\n"), true},
		{"redirect with a status", "A.java", java("    return Response.redirect(URI.create(redirectUrl), 302);\n"), false},
		{"parsed, then given to OkHttp", "A.java", java("    URL u = new URL(redirectUrl);\n    return new Request.Builder().url(u.toExternalForm()).build();\n"), true},
		{"parsed, then given to a request as a URI", "A.java", java("    URL u = new URL(redirectUrl);\n    return b.uri(u.toURI());\n"), true},
		{"parsed, checked, then given to OkHttp", "A.java", java("    URL u = new URL(redirectUrl);\n    if (!ALLOWED_HOSTS.contains(u.getHost())) throw new X();\n    return new Request.Builder().url(u.toExternalForm()).build();\n"), false},
		{"parsed, then given to a request with more", "A.java", java("    URL u = new URL(redirectUrl);\n    return new Request.Builder().url(u + \"/x\").build();\n"), true},
		{"a query, which may be an address", "A.java", java("    URL u = new URL(redirectUrl);\n    String q = u.getQuery();\n    return restTemplate.getForObject(q, String.class);\n"), true},
		{"a query read at once", "A.java", java("    String q = new URL(redirectUrl).getQuery();\n    return restTemplate.getForObject(q, String.class);\n"), true},
		{"path and query, read at once", "A.java", java("    return new URL(redirectUrl).getFile();\n"), true},
		{"a part that is the address requested", "A.java", java("    return restTemplate.getForObject(new URL(redirectUrl).getPath(), String.class);\n"), true},
		{"a part of the local that is the address requested", "A.java", java("    URL u = new URL(redirectUrl);\n    return restTemplate.getForObject(u.getPath(), String.class);\n"), true},
		{"a part in a header of the request", "A.java", java("    return new Request.Builder().header(\"A\", new URL(redirectUrl).getPath()).url(FIXED).build();\n"), false},
		{"a part in a request's URL, after another request", "A.java", java("    return b.uri(join(client.target(FIXED), new URL(redirectUrl).getPath()));\n"), true},
		{"a part in a request's other argument", "A.java", java("    return restTemplate.postForObject(FIXED, new URL(redirectUrl).getPath(), String.class);\n"), false},
		// A parsed address of which only parts are read.
		{"part of it read at once", "A.java", java("    return new URL(redirectUrl).getPath();\n"), false},
		{"opened at once", "A.java", java("    return new URL(redirectUrl).openStream();\n"), true},
		{"only parts of the local read", "A.java", java("    URL url = new URL(redirectUrl);\n    String p = url.getPath();\n    return p + url.getProtocol();\n"), false},
		{"parsed, and no use in sight", "A.java", java("    URL url = new URL(redirectUrl);\n    return \"ok\";\n"), true},
		{"part read, then opened", "A.java", java("    URL url = new URL(redirectUrl);\n    log(url.getPath());\n    return url.openStream();\n"), true},
		{"part read, then handed on", "A.java", java("    URL url = new URL(redirectUrl);\n    log(url.getPath());\n    return loader.load(url);\n"), true},
		{"part read, kept in a field", "A.java", java("    url = new URL(redirectUrl);\n    return url.getHost();\n"), true},
		{"host of the local handed on", "A.java", java("    URL url = new URL(redirectUrl);\n    return new Socket(url.getHost(), 80);\n"), true},
		{"local of what was opened", "A.java", java("    var file = new URL(redirectUrl).openConnection();\n    return file.getFile();\n"), true},
		{"field, opened in another method", "A.java", "class A {\n  URL url = new URL(sourceUrl);\n  String a() {\n    return url.getPath();\n  }\n  Object b() {\n    return this.url.openStream();\n  }\n}\n", true},
		{"field, a part read in sight", "A.java", "class A {\n  URL url = new URL(sourceUrl);\n  String a() {\n    return url.getPath();\n  }\n}\n", true},
		// A name that sounds like a user's address, with the host in plain sight.
		{"fixed host", "a.py", py("name", "    image_url = f'https://img.example.com/{name}.png'\n"), false},
		{"fixed host in a constant", "a.py", py("name", "    root = 'https://example.com/releases'\n    image_url = f'{root}/{name}.zip'\n"), false},
		{"fixed host, joined", "A.java", "class A {\n  void send(String name) {\n    String imageUrl = \"https://img.example.com/\" + name;\n    b.uri(imageUrl);\n  }\n}\n", false},
		{"host not finished", "a.py", py("name", "    image_url = f'https://img.example.com{name}'\n"), true},
		{"host not finished in a constant", "a.py", py("name", "    root = 'https://example.com'\n    image_url = f'{root}{name}'\n"), true},
		{"fixed only when missing", "a.py", py("image_url", "    if not image_url:\n        image_url = 'https://img.example.com/none.png'\n"), true},
		{"fixed as the default of a parameter", "a.py", py("image_url='https://img.example.com/none.png'", ""), true},
		{"fixed as the default of a parameter, on its own line", "a.py", py("\n    image_url='https://img.example.com/none.png'\n", ""), true},
		{"fixed, then set in a tuple", "a.py", py("body", "    image_url = 'https://img.example.com/none.png'\n    image_url, n = body['pair']\n"), true},
		{"fixed, then set by a loop", "a.py", "def load(body):\n    image_url = 'https://img.example.com/none.png'\n    for image_url in body['all']:\n        requests.get(image_url)\n", true},
		{"fixed, then set by with", "a.py", py("body", "    image_url = 'https://img.example.com/none.png'\n    with pick(body) as image_url:\n        pass\n"), true},
		{"fixed, then set by a walrus", "a.py", py("body", "    image_url = 'https://img.example.com/none.png'\n    if (image_url := body['x']):\n        pass\n"), true},
		{"fixed, then extended", "a.py", py("body", "    image_url = 'https://img.example.com/'\n    image_url += body['x']\n"), true},
		{"fixed, set again below in a loop", "a.py", "def load(body):\n    image_url = 'https://img.example.com/none.png'\n    while True:\n        r = requests.get(image_url)\n        image_url = r.json()['next']\n", true},
		{"fixed or the user's", "a.py", py("body", "    image_url = 'https://img.example.com/none.png' if body.x else body.url\n"), true},
		{"fixed or the user's, on the next line", "server/a.ts", "function load(body) {\n  const imageUrl = 'https://img.example.com/none.png'\n    && body.url;\n  return fetch(imageUrl);\n}\n", true},
		{"a literal made into something else", "a.py", py("body", "    image_url = 'https://img.example.com/x'.replace('img.example.com', body.host)\n"), true},
		{"fixed in a class body", "a.py", "class A:\n    image_url = 'https://img.example.com/none.png'\n    r = requests.get(image_url)\n", true},
		{"fixed in another function", "a.py", "def a():\n    image_url = 'https://img.example.com/none.png'\n\ndef b(body):\n    return requests.get(image_url)\n", true},
		{"fixed in a field, set by a method", "A.java", "class A {\n  String imageUrl = \"https://img.example.com/none.png\";\n  void set(String u) {\n    this.imageUrl = u;\n  }\n  void send(String u) {\n    new URL(imageUrl).openStream();\n  }\n}\n", true},
		{"fixed in a field, nothing else in sight", "A.java", "class A {\n  String imageUrl = \"https://img.example.com/none.png\";\n  void send(String u) {\n    new URL(imageUrl).openStream();\n  }\n}\n", true},
		{"fixed in a field of an anonymous class", "A.java", "class A {\n  void send(String u) {\n    run(new Task() {\n      String imageUrl = \"https://img.example.com/none.png\";\n      Object go() { return b.uri(imageUrl); }\n    });\n  }\n}\n", true},
		{"fixed in a local that is not declared here", "A.java", "class A {\n  void send(String u) {\n    imageUrl = \"https://img.example.com/none.png\";\n    b.uri(imageUrl);\n  }\n}\n", true},
		{"fixed host in a function with a return type", "server/a.ts", "async function load(name: string): Promise<Response> {\n  const imageUrl: string = `https://img.example.com/${name}.png`;\n  return fetch(imageUrl);\n}\n", false},
		{"fixed host in Kotlin", "A.kt", "class A {\n  fun send(name: String): Any {\n    val imageUrl = \"https://img.example.com/$name\"\n    return b.uri(imageUrl)\n  }\n}\n", false},
		{"fixed host over lines", "A.java", "class A {\n  void send(String u) {\n    try {\n      String imageUrl =\n          \"https://img.example.com/\"\n              + u\n              + ((Number) id).longValue();\n      b.uri(imageUrl);\n    } finally {\n    }\n  }\n}\n", false},
		{"fixed in one place of two", "a.py", py("body", "    image_url = 'https://img.example.com/none.png'\n    if body:\n        image_url = body['x']\n"), true},
		{"fixed as the default of a request field", "server/a.ts", "const { imageUrl = \"https://img.example.com/none.png\" } = req.body;\nawait fetch(imageUrl);\n", true},
		{"fixed as the default of the last request field", "server/a.ts", "const {\n  id,\n  imageUrl = \"https://img.example.com/none.png\"\n} = req.body;\nawait fetch(imageUrl);\n", true},
		{"fixed as the default of a request field, comma after", "server/a.ts", "const {\n  imageUrl = \"https://img.example.com/none.png\",\n} = req.body;\nawait fetch(imageUrl);\n", true},
		{"fixed as the default of a request field, another after it", "server/a.ts", "const {\n  imageUrl = \"https://img.example.com/none.png\",\n  id,\n} = req.body;\nawait fetch(imageUrl);\n", true},
		{"fixed as the default of a parameter, with a comment", "a.py", py("\n    image_url='https://img.example.com/none.png',  # a picture\n    size=1\n", ""), true},
		{"fixed in a field", "server/a.ts", "hook.imageUrl = \"https://img.example.com/none.png\";\nawait fetch(hook.imageUrl);\n", true},
		{"built on itself", "a.py", py("image_url", "    image_url = f'{image_url}/x'\n"), true},
		{"built on each other", "a.py", py("name", "    image_url = f'{root}/x'\n    root = f'{image_url}/x'\n"), true},
		{"fixed host, longer names beside it", "a.py", py("big_image_url, image_url_count", "    image_url = 'https://img.example.com/none.png'\n"), false},
		{"fixed host in a method that throws", "A.java", "class A {\n  void send() throws IOException, URISyntaxException {\n    String imageUrl = \"https://img.example.com/none.png\";\n    b.uri(imageUrl);\n  }\n}\n", false},
		{"fixed host in an arrow function", "server/a.ts", "export const load = async () => {\n  const imageUrl = 'https://img.example.com/none.png';\n  await fetch(imageUrl);\n}\n", false},
		{"fixed host in a lambda", "A.java", "class A {\n  void send(String u) {\n    run(() -> {\n      String imageUrl = \"https://img.example.com/none.png\";\n      b.uri(imageUrl);\n    });\n  }\n}\n", false},
		{"fixed host in an async function", "a.py", "async def load(name):\n    image_url = 'https://img.example.com/none.png'\n    return requests.get(image_url)\n", false},
		{"fixed host below a header over lines", "a.py", py("\n    name,\n", "    image_url = 'https://img.example.com/none.png'\n"), false},
		{"fixed host, set in another function too", "a.py", "def a(image_url):\n    log(image_url)\n\ndef b():\n    image_url = 'https://img.example.com/none.png'\n    return requests.get(image_url)\n", false},
		{"fixed host with a quote in it", "A.java", "class A {\n  void send(String u) {\n    String imageUrl = \"https://img.example.com/\\\"x\\\"\";\n    b.uri(imageUrl);\n  }\n}\n", false},
		{"fixed host, named in a message", "a.py", "def f(n):\n    image_url = 'https://img.example.com/none.png'\n    r = requests.get(image_url)\n    if n:\n        raise ValueError(f'no file at {image_url} for {n}')\n", false},
		{"fixed host, named in a template", "server/a.ts", "async function load() {\n  const imageUrl = 'https://img.example.com/none.png';\n  console.log(`loading ${imageUrl}`);\n  return fetch(imageUrl);\n}\n", false},
		{"fixed, then taken from a request in braces", "server/a.ts", "async function load(req) {\n  let imageUrl = 'https://img.example.com/none.png';\n  ({imageUrl} = req.body);\n  return fetch(imageUrl);\n}\n", true},
		{"fixed, then set in a template", "server/a.ts", "async function load(body) {\n  let imageUrl = 'https://img.example.com/none.png';\n  console.log(`now ${imageUrl = body.url}`);\n  return fetch(imageUrl);\n}\n", true},
		{"fixed, then set in a message", "a.py", "def f(n):\n    image_url = 'https://img.example.com/none.png'\n    log(f'now {(image_url := n)}')\n    return requests.get(image_url)\n", true},
		{"fixed root of a root", "a.py", py("name", "    base = 'https://example.com/a'\n    root = f'{base}/b'\n    image_url = f'{root}/{name}.zip'\n"), false},
		{"root fixed in another function", "a.py", "def a():\n    root = 'https://example.com/a'\n\ndef b(root):\n    image_url = f'{root}/x'\n    return requests.get(image_url)\n", true},
		{"root fixed in another function, a global here", "a.py", "def a():\n    root = 'https://example.com/a'\n\ndef b():\n    image_url = f'{root}/x'\n    return requests.get(image_url)\n", true},
		{"fixed in a field of a Kotlin class", "A.kt", "class A(val x: Int) {\n  var imageUrl = \"https://img.example.com/none.png\"\n  val r = b.uri(imageUrl)\n}\n", true},
		{"fixed in a field of an enum constant", "A.java", "enum A {\n  RED(1) {\n    String imageUrl = \"https://img.example.com/none.png\";\n    Object go() { return b.uri(imageUrl); }\n  };\n}\n", true},
		{"fixed in a field of an enum constant without arguments", "A.java", "enum A {\n  RED {\n    String imageUrl = \"https://img.example.com/none.png\";\n    Object go() { return b.uri(imageUrl); }\n  };\n}\n", true},
		{"fixed in a class inside a function", "a.py", "def f():\n    class A:\n        image_url = 'https://img.example.com/none.png'\n        def go(self):\n            return requests.get(image_url)\n", true},
		{"fixed in a global", "a.py", "def f(x):\n    global image_url\n    def g():\n        pass\n    if x:\n        image_url = 'https://img.example.com/none.png'\n        requests.get(image_url)\n", true},
		{"fixed in an attribute", "a.py", py("self", "    self.image_url = 'https://img.example.com/none.png'\n"), true},
		{"fixed in an argument, requested over lines", "a.py", "def f(n):\n    save(\n        image_url='https://img.example.com/' + n)\n    return requests.get(\n        image_url)\n", true},
		{"fixed host, then a comment at the margin", "a.py", py("n", "    image_url = 'https://img.example.com/none.png'\n\n# load it\n"), false},
		{"fixed in an argument", "a.py", py("n", "    save(\n        image_url='https://img.example.com/' + n)\n"), true},
		{"a literal that joins others", "a.py", py("parts", "    image_url = 'https://img.example.com/'.join(parts)\n"), true},
		{"fixed and a tail, or the user's", "a.py", py("body", "    image_url = 'https://img.example.com/' + body.n if body.n else body.url\n"), true},
		{"fixed and a tail, or the user's, with ?:", "server/a.ts", "async function load(body) {\n  const imageUrl = 'https://img.example.com/' + body.a ? body.url : '';\n  await fetch(imageUrl);\n}\n", true},
		{"fixed and a tail over lines, or the user's", "server/a.ts", "async function load(body) {\n  const imageUrl = 'https://img.example.com/' +\n    body.a ? body.url : '';\n  await fetch(imageUrl);\n}\n", true},
		{"unfinished code after a literal", "a.py", "def f():\n    image_url = 'https://img.example.com/' + g(\n    requests.get(image_url)\n", true},
		{"root set in one place of two", "a.py", py("body", "    root = 'https://example.com/a'\n    if body:\n        root = body.host\n    image_url = f'{root}/x'\n"), true},
		{"root is a parameter", "a.py", py("root='https://example.com/a'", "    image_url = f'{root}/x'\n"), true},
	}
}
