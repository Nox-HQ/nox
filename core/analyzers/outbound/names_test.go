package outbound

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// Forms of an address that were misread (#1440).
func TestWhichValueIsRequested(t *testing.T) {
	java := func(body string) string { return "class A {\n" + body + "\n}\n" }
	bound := "void a(@RequestParam String url) { log(url); }\n"
	kbound := "fun a(@RequestParam url: String) { log(url) }\n"
	for name, c := range map[string]struct {
		file, src string
		want      bool
	}{
		"python, the next time round": {"a.py", "def send(self):\n    target = DEFAULT\n    for hook in hooks:\n        current = target\n        target = hook.url\n        requests.post(current)\n", true},
		"python, set later":           {"a.py", "def send(self):\n    target = DEFAULT\n    current = target\n    target = hook.url\n    requests.post(current)\n", true}, // as before
		"js, the next time round":     {"a.js", "async function send() {\n  let target = DEFAULT;\n  for (const hook of hooks) {\n    const current = target;\n    target = hook.url;\n    await fetch(current);\n  }\n}\n", true},
		"js, set later":               {"a.js", "async function send() {\n  let target = DEFAULT;\n  const current = target;\n  target = hook.url;\n  await fetch(current);\n}\n", true}, // as before
		"java parameter":              {"A.java", java("void a(@RequestParam String url) {\n  b.uri(url);\n}"), true},
		"java two annotations":        {"A.java", java("void a(@RequestParam(\"u\") @NotBlank final String url) {\n  b.uri(url);\n}"), true},
		"java parameter, trimmed":     {"A.java", java("void a(@RequestParam String url) {\n  url = url.trim();\n  b.uri(url);\n}"), true},
		"java parameter, returned":    {"A.java", java("String a(@RequestParam String url) {\n  if (x) return url;\n  b.uri(url);\n}"), true},
		"java parameter, nested":      {"A.java", java("void a(@RequestParam String url) {\n  if (x) {\n    b.uri(url);\n  }\n}"), true},
		"java parameter, throws":      {"A.java", java("void a(@RequestParam String url) throws IOException {\n  b.uri(url);\n}"), true},
		"java field, then parameter":  {"A.java", java("String url;\nvoid a(@RequestParam String url) {\n  b.uri(url);\n}"), true},
		"java local from the request": {"A.java", java(bound + "void b() {\n  String url = hook.getUrl();\n  b.uri(url);\n}"), true},
		"java part, requested":        {"A.java", java("void a(@RequestParam String url) {\n  String t = new URL(url).getPath().substring(1);\n  b.uri(t);\n}"), true},
		"java longer condition":       {"A.java", java("void a(Hook endpoint, @RequestParam String other) {\n  String target = other != null && !other.isBlank() ? other : endpoint.getUrl();\n  b.uri(target);\n}"), true},
		"java condition or nothing":   {"A.java", java("void a(@RequestParam String other) {\n  String target = other != null && ok ? other : null;\n  b.uri(target);\n}"), true},
		"java handed on":              {"A.java", java("void a(@RequestParam String url) {\n  b(url);\n}\nvoid b(String url) {\n  c.uri(url);\n}"), true},
		"java handed on by name":      {"A.java", java("void a(@QueryValue String url) {\n  given(url).map(this::b);\n}\nvoid b(String url) {\n  c.uri(url);\n}"), true},
		"kotlin handed on":            {"A.kt", "class A {\nfun a(@RequestParam url: String) {\n  b(url)\n}\nfun b(url: String) {\n  c.uri(url)\n}\n}\n", true},
		"kotlin parameter":            {"A.kt", "class A {\nfun a(@RequestParam url: String) {\n  b.uri(url)\n}\n}\n", true},
		"kotlin expression":           {"A.kt", "class A {\nfun a(@RequestParam url: String) = b.uri(url)\n}\n", true},
		"kotlin URL":                  {"A.kt", "fun a(@RequestParam url: String) {\n  val s = URL(url).readText()\n}\n", true},
		"kotlin java.net.URL":         {"A.kt", "fun a(@RequestParam url: String) {\n  val s = java.net.URL(url).readText()\n}\n", true},
		"kotlin type argument":        {"A.kt", "fun a(@RequestParam url: String) {\n  restTemplate.getForObject<String>(url)\n}\n", true},
		"kotlin nested argument":      {"A.kt", "fun a(@RequestParam url: String) {\n  restTemplate.getForObject<List<String>>(url)\n}\n", true},
		"kotlin default":              {"A.kt", "fun a(hook: Hook) {\n  val u = hook.url ?: config.baseUrl\n  b.uri(u)\n}\n", true},
		"kotlin default, throws":      {"A.kt", "fun a(hook: Hook) {\n  b.uri(hook.url ?: throw Missing())\n}\n", true},
		"kotlin default is it":        {"A.kt", "fun a(hook: Hook) {\n  b.uri(config.baseUrl ?: hook.url)\n}\n", true},
		"kotlin null-safe":            {"A.kt", "fun a(hook: Hook?) {\n  b.uri(hook?.url!!)\n}\n", true},
		"python with underscores":     {"a.py", "def a(hook):\n    requests.post(hook.callback_url)\n", true},
		"python continued":            {"a.py", "def a(hook):\n    url = \\\n        hook.url\n    requests.get(url)\n", true},

		"java other method":             {"A.java", java(bound + "void b() {\n  String url = settings.getUrl();\n  b.uri(url);\n}"), false},
		"java other parameter":          {"A.java", java(bound + "void b(String url) {\n  b.uri(url);\n}"), false},
		"java handed another":           {"A.java", java("void a(@RequestParam String url) {\n  b(BASE);\n}\nvoid b(String url) {\n  c.uri(url);\n}"), false},
		"java local of the name":        {"A.java", java("void a(@RequestParam String url) {\n  b(url);\n}\nvoid b(String u) {\n  String url = settings.getUrl();\n  c.uri(url);\n}"), false},
		"java field":                    {"A.java", java("private String url;\n" + bound + "void b() {\n  b.uri(url);\n}"), false},
		"java part, not requested":      {"A.java", java("void a(@RequestParam String url) {\n  String t = new URL(url).getPath().substring(1);\n  log(t);\n}"), false},
		"java part behind a host":       {"A.java", java("void a(@RequestParam String url) {\n  String t = new URL(url).getPath();\n  b.uri(BASE + t);\n}"), false},
		"java part, checked":            {"A.java", java("void a(@RequestParam String url) {\n  String t = new URL(url).getHost();\n  if (!allowedHosts.contains(t)) throw new X();\n  b.uri(t);\n}"), false},
		"java condition, one fixed":     {"A.java", java("void a(@RequestParam String other) {\n  String target = local && ready ? other : settings.getUrl();\n  b.uri(settings.getUrl());\n}"), false},
		"java condition, fixed":         {"A.java", java("void a() {\n  String target = a != null && b ? config.getUrl() : settings.getUrl();\n  b.uri(target);\n}"), false},
		"kotlin property":               {"A.kt", "class A(\n  private val url: String,\n) {\n" + kbound + "fun b() {\n  b.uri(url)\n}\n}\n", false},
		"kotlin other parameter":        {"A.kt", "class A {\n" + kbound + "fun b(url: String) {\n  b.uri(url)\n}\n}\n", false},
		"kotlin URL, configured":        {"A.kt", "fun a() {\n  val s = URL(config.url).readText()\n}\n", false},
		"kotlin default, both set":      {"A.kt", "fun a() {\n  b.uri(settings.url ?: config.baseUrl)\n}\n", false},
		"kotlin other class":            {"A.kt", "fun a(@RequestParam url: String) {\n  val s = MyURL(url).text\n}\n", false},
		"python with underscores, base": {"a.py", "def a(settings):\n    requests.get(settings.base_url)\n", false},
		"python continued, set":         {"a.py", "def a(hook):\n    url = \\\n        settings.HOOK_URL\n    requests.get(url)\n", false},
	} {
		got := ScanFile(c.file, lexctx.LangFromPath(c.file), []byte(c.src))
		if (len(got) > 0) != c.want {
			t.Errorf("%s: %d findings, want %v", name, len(got), c.want)
		}
	}
}
