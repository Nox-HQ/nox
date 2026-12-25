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
