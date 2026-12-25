package outbound

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func runSSRF(t *testing.T, cases []ssrfCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src))
			if (len(got) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v\n%s", len(got) > 0, tc.reported, tc.src)
			}
		})
	}
}

// A check behind braces that are part of the condition (#1425).
func TestSSRFCheckBehindBraces(t *testing.T) { runSSRF(t, behindBracesCases()) }

func behindBracesCases() []ssrfCase {
	py := func(body string) string {
		return "def go(cache, strict):\n    url = request.args.get('url')\n" + body
	}
	js := func(body string) string {
		return "app.get('/', async (req, res) => {\n  const { url } = req.query;\n" + body + "});\n"
	}
	java := func(body string) string {
		return "class A {\n  String a(@RequestParam String url) {\n" + body + "    return restTemplate.getForObject(url, String.class);\n  }\n}\n"
	}
	return []ssrfCase{
		{"py set", "a.py", py("    if urlparse(url).scheme not in {'https'} or is_private(url):\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py set on one line", "a.py", py("    if urlparse(url).scheme not in {'https'} or is_private(url): abort(400)\n    return requests.get(url)\n"), false},
		{"py set over lines", "a.py", py("    if urlparse(url).scheme not in {\n        'http',\n        'https',\n    } or is_private(url):\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py dict", "a.py", py("    if urlparse(url).scheme not in {'https': 443} or is_private(url):\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py two sets", "a.py", py("    if urlparse(url).scheme not in {'https'} or urlparse(url).port in {22} or is_private(url):\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py set in parentheses", "a.py", py("    if (urlparse(url).scheme not in {'https'}) or is_private(url):\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py condition grouped in part", "a.py", py("    if (strict) or is_private(url):\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py set, stored and tested", "a.py", py("    ok = urlparse(url).scheme in {'https'} and not is_private(url)\n    if not ok:\n        abort(400)\n    return requests.get(url)\n"), false},
		{"js object", "a.js", js("  if (!{ https: 1 }[scheme] || isPrivate(url)) return res.sendStatus(400);\n  await fetch(url);\n"), false},
		{"js object as an argument", "a.js", js("  if (!parse(url, { strict: true }) || isPrivate(url)) return res.sendStatus(400);\n  await fetch(url);\n"), false},
		{"js callback with a block", "a.js", js("  if (schemes.every((s) => { return s !== scheme; }) || isPrivate(url)) return res.sendStatus(400);\n  await fetch(url);\n"), false},
		{"py set compared", "a.py", py("    if {urlparse(url).scheme} != {'https'} or {strict} == {True} or is_private(url):\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py sets joined", "a.py", py("    if urlparse(url).scheme not in {'http'} | {'https'} or is_private(url):\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py sets intersected", "a.py", py("    if {'https'} & {urlparse(url).scheme} and validate_url(url):\n        return requests.get(url)\n"), false},
		{"py set and more", "a.py", py("    if urlparse(url).scheme in {'https'} and validate_url(url):\n        return requests.get(url)\n"), false},
		{"js method of an object", "a.js", js("  if (!{ https: 1 }.hasOwnProperty(scheme) || isPrivate(url)) return res.sendStatus(400);\n  await fetch(url);\n"), false},
		{"js object in a list", "a.js", js("  if (![{ p: 'https' }].some((s) => s.p === scheme) || isPrivate(url)) return res.sendStatus(400);\n  await fetch(url);\n"), false},
		{"js object as the first argument", "a.js", js("  if (!parse({ url }, true) || isPrivate(url)) return res.sendStatus(400);\n  await fetch(url);\n"), false},
		{"js check after a block on its line, that leaves", "a.js", js("  if (strict) { log(1); } if (isPrivate(url)) return res.sendStatus(400);\n  await fetch(url);\n"), false},
		{"java array", "A.java", java("    if (!Arrays.asList(new String[]{\"https\"}).contains(scheme) || isPrivate(url)) throw new X();\n"), false},

		{"py set, log only", "a.py", py("    if urlparse(url).scheme not in {'https'} or is_private(url):\n        log.warn('p')\n    return requests.get(url)\n"), true},
		{"py set, exit under a condition", "a.py", py("    if urlparse(url).scheme not in {'https'} or is_private(url):\n        if strict:\n            abort(400)\n    return requests.get(url)\n"), true},
		{"py set, another value checked", "a.py", py("    if urlparse(url).scheme not in {'https'} or is_private(other):\n        abort(400)\n    return requests.get(url)\n"), true},
		{"py set, stored and ignored", "a.py", py("    ok = urlparse(url).scheme in {'https'} and not is_private(url)\n    return requests.get(url)\n"), true},
		{"py condition grouped in part, log only", "a.py", py("    if (strict) or is_private(url):\n        log.warn('p')\n    return requests.get(url)\n"), true},
		{"js condition closed before the check", "a.js", js("  if (strict) audit(isPrivate(url));\n  await fetch(url);\n"), true},
		{"py condition grouped in part, check in the body", "a.py", py("    if (strict) or cached: is_private(url)\n    return requests.get(url)\n"), true},
		{"py set, only logged", "a.py", py("    log.info(scheme in {'https'} or is_private(url))\n    return requests.get(url)\n"), true},
		{"js object, log only", "a.js", js("  if (!{ https: 1 }[scheme] || isPrivate(url)) log(url);\n  await fetch(url);\n"), true},
		{"js object and the check in a log line", "a.js", js("  log({ a: 1 }, isPrivate(url));\n  await fetch(url);\n"), true},
		{"js check after a block on its line", "a.js", js("  if (strict) { return; } isPrivate(url);\n  await fetch(url);\n"), true},
		{"js check after another if's block", "a.js", js("  if (strict) { log(1); }\n  isPrivate(url) || log(url);\n  await fetch(url);\n"), true},
		{"java array, log only", "A.java", java("    if (!Arrays.asList(new String[]{\"https\"}).contains(scheme) || isPrivate(url)) log.warn(url);\n"), true},
	}
}

// Kotlin writes an annotated parameter as name: Type (#1425).
func TestSSRFKotlin(t *testing.T) { runSSRF(t, kotlinCases()) }

func kotlinCases() []ssrfCase {
	fn := func(params, body string) string {
		return "@RestController\nclass A(private val restTemplate: RestTemplate) {\n  @GetMapping(\"/a\")\n  fun a(" + params + "): String {\n" + body + "  }\n}\n"
	}
	const request = "    return restTemplate.getForObject(url, String::class.java)\n"
	return []ssrfCase{
		{"request value", "A.kt", fn("request: HttpServletRequest", "    val url = request.getParameter(\"url\")\n"+request), true},
		{"@RequestParam", "A.kt", fn("@RequestParam url: String", request), true},
		{"@RequestParam with a name", "A.kt", fn("@RequestParam(\"u\") url: String", request), true},
		{"@RequestParam that may be missing", "A.kt", fn("@RequestParam(required = false) url: String?", request), true},
		{"@RequestParam on its own line", "A.kt", fn("\n    @RequestParam\n    url: String,\n  ", request), true},
		{"second parameter", "A.kt", fn("@PathVariable id: Long, @RequestParam url: String", request), true},
		{"@PathVariable", "A.kt", fn("@PathVariable url: String", request), true},
		{"@RequestHeader", "A.kt", fn("@RequestHeader(\"X-Url\") url: String", request), true},
		{"through a local", "A.kt", fn("@RequestParam address: String", "    val url = address.trim()\n"+request), true},
		{"body field", "A.kt", fn("@RequestBody body: Hook", "    return restTemplate.getForObject(body.callbackUrl, String::class.java)\n"), true},
		{"named in a comment", "A.kt", fn("@RequestParam url: String", "    // url: what the user typed\n"+request), true},
		{"as an expression", "A.kt", "class A {\n  fun a(@RequestParam url: String) = restTemplate.getForObject(url, String::class.java)\n}\n", true},
		{"check that only logs", "A.kt", fn("@RequestParam url: String", "    if (isPrivate(url)) {\n      log.warn(url)\n    }\n"+request), true},
		{"check of another value", "A.kt", fn("@RequestParam url: String, @RequestParam other: String", "    if (isPrivate(other)) throw Bad()\n"+request), true},
		{"check behind a lambda that only logs", "A.kt", fn("@RequestParam url: String", "    if (schemes.none { it == scheme } || isPrivate(url)) log.warn(url)\n"+request), true},

		{"check that throws", "A.kt", fn("@RequestParam url: String", "    if (isPrivate(url)) throw Bad()\n"+request), false},
		{"check that returns", "A.kt", fn("@RequestParam url: String", "    if (isPrivate(url)) {\n      return \"no\"\n    }\n"+request), false},
		{"require", "A.kt", fn("@RequestParam url: String", "    require(!isPrivate(url)) { \"no\" }\n"+request), false},
		{"check behind a lambda", "A.kt", fn("@RequestParam url: String", "    if (schemes.none { it == scheme } || isPrivate(url)) throw Bad()\n"+request), false},
		{"parameter without an annotation", "A.kt", fn("url: String", request), false},
		{"another parameter is annotated", "A.kt", fn("@RequestParam name: String, url: String", request), false},
		{"annotated in the function above", "A.kt", "class A {\n  fun a(@RequestParam url: String) {\n    log(url)\n  }\n  fun b(url: String): Any {\n    return restTemplate.getForObject(url, String::class.java)\n  }\n}\n", false},
		{"fixed address", "A.kt", fn("@RequestParam name: String", "    val url = \"https://api.example.com/v1\"\n"+request), false},
	}
}

// Which binding of a name counts, and which side of a default (#1425).
func TestSSRFWhichValue(t *testing.T) { runSSRF(t, whichValueCases()) }

func whichValueCases() []ssrfCase {
	two := func(second string) string {
		return "class A {\n  fun a(@RequestParam url: String) {\n    log(url)\n  }\n" + second + "}\n"
	}
	java := func(params, body string) string {
		return "class A {\n  void send(" + params + ") {\n" + body + "  }\n}\n"
	}
	const request = "    return b.uri(url)\n  }\n"
	return []ssrfCase{
		{"local below an annotated parameter", "A.kt", two("  fun b(): Any {\n    val url = settings.getUrl()\n" + request), false},
		{"typed local below an annotated parameter", "A.kt", two("  fun b(): Any {\n    val url: String = settings.getUrl()\n" + request), false},
		{"var below an annotated parameter", "A.kt", two("  fun b(): Any {\n    var url: String? = settings.getUrl()\n" + request), false},
		{"user's local below an annotated parameter", "A.kt", two("  fun b(hook: Hook): Any {\n    val url = hook.url\n" + request), true},
		{"user's typed local", "A.kt", "class A {\n  fun b(hook: Hook): Any {\n    val url: String = hook.url\n" + request + "}\n", true},
		{"annotated parameter below a local", "A.kt", "class A {\n  fun a() {\n    val url = settings.getUrl()\n  }\n  fun b(@RequestParam url: String): Any {\n" + request + "}\n", true},
		{"declaration in a comment", "A.kt", "class A {\n  fun b(@RequestParam url: String): Any {\n    // url: String is what the user typed\n" + request + "}\n", true},
		{"declaration in a text", "A.kt", "class A {\n  fun b(@RequestParam url: String): Any {\n    log(\"url: String\")\n" + request + "}\n", true},
		{"annotation in a comment", "A.kt", "class A {\n  // @RequestParam url: String\n  fun b(): Any {\n" + request + "}\n", false},
		{"local in a comment", "A.kt", "class A {\n  fun b(@RequestParam url: String): Any {\n    // val url = settings.getUrl()\n" + request + "}\n", true},

		{"var without a type below an annotated parameter", "A.kt", two("  fun b(): Any {\n    var url = settings.getUrl()\n" + request), false},
		{"class of the annotated parameter", "A.kt", "class A {\n  fun b(@RequestParam url: String): Any {\n    log(url::class)\n" + request + "}\n", true},
		{"assignment in a comment", "A.kt", "class A {\n  fun b(hook: Hook): Any {\n    val url = hook.url\n    // url = settings.getUrl()\n" + request + "}\n", true},
		{"annotation in a comment, Java", "A.java", java("", "    // @RequestParam String url\n    b.uri(url);\n"), false},
		{"record called config in a comment", "A.java", "class A {\n  // send(WebhookConfig config) {\n  void go() {\n    b.uri(config.getUrl());\n  }\n}\n", false},

		{"configured default for null", "A.java", java("String feedUrl", "    String target = feedUrl == null ? config.getBaseUrl() : feedUrl;\n    b.uri(URI.create(target));\n"), true},
		{"configured default for null, the other way", "A.java", java("String feedUrl", "    String target = feedUrl != null ? feedUrl : config.getBaseUrl();\n    b.uri(URI.create(target));\n"), true},
		{"configured address, default for null", "A.java", java("String feedUrl", "    String target = config.getFeedUrl() == null ? \"\" : config.getFeedUrl();\n    b.uri(URI.create(target));\n"), false},

		{"config of a function written as an expression above", "A.kt", "class A(val config: AppConfig) {\n  fun save(config: WebhookConfig) = store.put(config)\n  fun send() {\n    b.uri(config.url)\n  }\n}\n", false},
		{"config of a function written as an expression, two in a row", "A.kt", "class A(val config: AppConfig) {\n  fun save(config: WebhookConfig) = store.put(config)\n  fun send() = b.uri(config.url)\n}\n", false},
		{"config of a function written as an expression over lines", "A.kt", "class A {\n  fun send(config: WebhookConfig) =\n    b.uri(config.url)\n}\n", true},
		{"config of a function written as an expression with a block", "A.kt", "class A {\n  fun send(config: WebhookConfig) = client.run {\n    b.uri(config.url)\n  }\n}\n", true},
	}
}

// A request given something made of a parsed URL is judged with the checks of that
// URL before it (#1425).
func TestSSRFPartOfAParsedURL(t *testing.T) { runSSRF(t, parsedURLCases()) }

func parsedURLCases() []ssrfCase {
	java := func(body string) string {
		return "class A {\n  void send(String redirectUrl, String otherUrl) {\n" + body + "  }\n}\n"
	}
	const (
		parse = "    URL u = new URL(redirectUrl);\n"
		check = "    if (!ALLOWED_HOSTS.contains(u.getHost())) throw new X();\n"
	)
	return []ssrfCase{
		{"checked, with a path", "A.java", java(parse + check + "    b.uri(u + \"/x\");\n"), false},
		{"checked, as a text with a path", "A.java", java(parse + check + "    b.uri(u.toString() + \"/x\");\n"), false},
		{"checked, resolved", "A.java", java("    URI u = URI.create(redirectUrl);\n" + check + "    b.uri(u.resolve(\"/x\"));\n"), false},
		{"checked, two requests", "A.java", java(parse + check + "    b.uri(u + \"/x\");\n    b.uri(u + \"/y\");\n"), false},
		{"unchecked, with a path", "A.java", java(parse + "    b.uri(u + \"/x\");\n"), true},
		{"check that only logs", "A.java", java(parse + "    if (!ALLOWED_HOSTS.contains(u.getHost())) log.warn(u);\n    b.uri(u + \"/x\");\n"), true},
		{"check of another address", "A.java", java(parse + "    URL o = new URL(otherUrl);\n    if (!ALLOWED_HOSTS.contains(o.getHost())) throw new X();\n    b.uri(u + \"/x\");\n"), true},
		{"check after the request", "A.java", java(parse + "    b.uri(u + \"/x\");\n" + check), true},
		{"one request before the check, one after", "A.java", java(parse + "    b.uri(u + \"/x\");\n" + check + "    b.uri(u + \"/y\");\n"), true},
	}
}

// A request is reported at the line where its URL's parenthesis opens (#1425).
func TestSSRFLineOfTheURL(t *testing.T) {
	for _, tc := range []struct {
		name, path, src string
		line            int
	}{
		{"chain over lines", "A.java", "class A {\n  void send(Hook hook) {\n    var r = new Request.Builder()\n        .header(\"a\", \"b\")\n        .url(hook.getUrl())\n        .build();\n  }\n}\n", 5},
		{"call at the start of a line, JS", "a.js", "const hook = load();\n\nfetch(hook.url);\n", 3},
		{"call at the start of a line, Python", "a.py", "hook = load()\n\nurlopen(hook.url)\n", 3},
	} {
		got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src))
		if len(got) != 1 || got[0].Location.StartLine != tc.line {
			t.Errorf("%s: want one finding on line %d, got %+v", tc.name, tc.line, got)
		}
	}
}
