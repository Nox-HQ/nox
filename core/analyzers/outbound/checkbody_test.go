package outbound

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A method named like a check counts as one only if it does more than look at
// the address's form, where its body stands in the file (#1417).
func TestSSRFCheckBody(t *testing.T) { runSSRF(t, checkBodyCases()) }

func checkBodyCases() []ssrfCase {
	java := func(check string) string {
		return "class A {\n  void send(Webhook webhook) {\n    validateUrl(webhook.getUrl());\n    b.uri(webhook.getUrl());\n  }\n" + check + "}\n"
	}
	py := func(check string) string {
		return check + "\ndef send(hook):\n    validate_url(hook.url)\n    return requests.get(hook.url)\n"
	}
	js := func(check string) string {
		return check + "\nasync function send(hook) {\n  validateUrl(hook.url);\n  return fetch(hook.url);\n}\n"
	}
	return []ssrfCase{
		// The body looks only at the form.
		{"java scheme", "A.java", java("  void validateUrl(String url) {\n    if (!url.startsWith(\"http://\") && !url.startsWith(\"https://\")) throw new X();\n  }\n"), true},
		{"java scheme, host exists, length", "A.java", java("  void validateUrl(String url) {\n    if (url == null || url.isBlank() || url.length() > 300) {\n      throw new X(\"required\");\n    }\n    URI uri;\n    try {\n      uri = URI.create(url.trim());\n    } catch (IllegalArgumentException e) {\n      throw new X(\"not valid\");\n    }\n    if (!\"http\".equalsIgnoreCase(uri.getScheme()) && !\"https\".equalsIgnoreCase(uri.getScheme())) {\n      throw new X(\"scheme\");\n    }\n    if (uri.getHost() == null) {\n      throw new X(\"host\");\n    }\n  }\n"), true},
		{"java only parsed", "A.java", java("  void validateUrl(String url) {\n    new URL(url);\n  }\n"), true},
		{"java empty", "A.java", java("  void validateUrl(String url) {\n  }\n"), true},
		{"java checks named only in a comment and a text", "A.java", java("  void validateUrl(String url) {\n    // no isPrivate(url) yet\n    if (!url.startsWith(\"https://\")) throw new X(\"allowedHosts\");\n  }\n"), true},
		{"py scheme", "a.py", py("def validate_url(url):\n    if urlparse(url).scheme not in {'http', 'https'}:\n        raise ValueError('scheme')\n"), true},
		{"py scheme and host exists", "a.py", py("def validate_url(url):\n    parts = urlparse(url)\n    if parts.scheme != 'https' or not parts.netloc:\n        raise ValueError('bad')\n"), true},
		{"js scheme", "a.js", js("function validateUrl(url) {\n  const u = new URL(url);\n  if (u.protocol !== 'https:') throw new Error('scheme');\n}\n"), true},
		{"js scheme, arrow function", "a.js", js("const validateUrl = (url) => {\n  if (!/^https?:/.test(url)) throw new Error('scheme');\n};\n"), true},
		{"kotlin scheme", "A.kt", "class A {\n  fun send(webhook: Webhook) {\n    validateUrl(webhook.url)\n    b.uri(webhook.url)\n  }\n  fun validateUrl(url: String) {\n    require(url.startsWith(\"https://\")) { \"scheme\" }\n  }\n}\n", true},
		{"py result in a condition", "a.py", "def is_safe_url(url):\n    return url.startswith('https://')\n\ndef send(hook):\n    if not is_safe_url(hook.url):\n        raise ValueError('bad')\n    return requests.get(hook.url)\n", true},
		{"js result in a condition", "a.js", "function validateUrl(url) {\n  return url.startsWith('http://') || url.startsWith('https://');\n}\nasync function send(hook) {\n  if (!validateUrl(hook.url)) return;\n  return fetch(hook.url);\n}\n", true},
		{"js parse that may fail", "a.js", "function validateUrl(url) {\n  try {\n    const u = new URL(url);\n    return u.protocol === 'https:';\n  } catch (e) {\n    return false;\n  }\n}\nasync function send(hook) {\n  if (!validateUrl(hook.url)) throw new Error('bad');\n  return fetch(hook.url);\n}\n", true},
		{"java parse that rethrows", "A.java", java("  void validateUrl(String url) throws X {\n    try {\n      new URL(url).toURI();\n    } catch (MalformedURLException | URISyntaxException e) {\n      throw new X(e);\n    }\n  }\n"), true},
		{"py parse that may fail", "a.py", py("def validate_url(url: str) -> bool:\n    \"\"\"Check the url.\"\"\"\n    try:\n        parts = urllib.parse.urlparse(url)\n    except ValueError as e:\n        raise Bad('url') from e\n    return parts.scheme in ('http', 'https') and bool(parts.netloc)\n"), true},
		{"kotlin null and blank", "A.kt", "class A {\n  fun send(webhook: Webhook) {\n    validateUrl(webhook.url)\n    b.uri(webhook.url)\n  }\n  private fun validateUrl(url: String?) {\n    if (url.isNullOrBlank() || url?.startsWith(\"https://\") != true) throw Bad(\"url\")\n  }\n}\n", true},
		{"java defined above the request", "A.java", "class A {\n  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n  }\n  void send(Webhook webhook) {\n    this.validateUrl(webhook.getUrl());\n    b.uri(webhook.getUrl());\n  }\n}\n", true},
		{"java comments between", "A.java", java("  void validateUrl(String url) {\n    /* only\n       the scheme */\n    if (!url.startsWith(\"https://\")) throw new X(); // see isPrivate(url)\n  }\n"), true},
		{"py comments between", "a.py", py("def validate_url(url):\n    # is_private(url) is missing\n    if not re.match(r'^https?://', url):  # hooks.example.com\n        raise ValueError('scheme')\n"), true},
		{"js pattern with flags", "a.js", js("function validateUrl(url) {\n  if (!/^https?:\\/\\//i.test(url)) throw new Error('scheme');\n}\n"), true},
		{"py method of the same object", "a.py", "class A:\n    def validate_url(self, url):\n        if not url.startswith('https://'):\n            raise ValueError('scheme')\n\n    def send(self, hook):\n        self.validate_url(hook.url)\n        return requests.get(hook.url)\n", true},
		{"java result returned elsewhere", "A.java", java("  boolean validateUrl(String url) {\n    return url.startsWith(\"https://\");\n  }\n  boolean known(String url) {\n    return validateUrl(url);\n  }\n"), true},
		{"js destructured parameter", "a.js", "function validateUrl({ url }) {\n  if (!url.startsWith('https:')) throw new Error('scheme');\n}\nasync function send(hook) {\n  validateUrl({ url: hook.url });\n  return fetch(hook.url);\n}\n", true},
		{"ts typed parameter", "a.ts", "function validateUrl(url: string): void {\n  if (typeof url !== 'string' || !url.startsWith('https:')) throw new Error('scheme');\n}\nasync function send(hook: Hook) {\n  validateUrl(hook.url);\n  return fetch(hook.url);\n}\n", true},
		{"java address in a log line and in the error", "A.java", java("  void validateUrl(String url) {\n    log.info(\"{} {}\", url, url.length());\n    if (!url.startsWith(\"https://\")) throw new X(\"bad \" + url.trim(), status(400));\n  }\n"), true},
		{"java function passed on", "A.java", java("  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n  }\n  void all(List<String> urls) {\n    urls.forEach(this::validateUrl);\n  }\n"), true},
		{"js function exported", "a.js", js("function validateUrl(url) {\n  if (!url.startsWith('https:')) throw new Error('scheme');\n}\nmodule.exports.check = validateUrl;\n"), true},
		// The check #1417 started from, form by form as in the real project; only names and texts are ours.
		{"java as in the real project", "A.java", java("  private void validateUrl(String url) {\n    if (url == null || url.isBlank() || url.length() > 300) {\n      throw ApiException.badRequest(\"URL_INVALID\", \"An address is required\");\n    }\n    java.net.URI uri;\n    try {\n      uri = java.net.URI.create(url.trim());\n    } catch (IllegalArgumentException e) {\n      throw ApiException.badRequest(\"URL_INVALID\", \"The address is not valid\");\n    }\n    if (!\"http\".equalsIgnoreCase(uri.getScheme()) && !\"https\".equalsIgnoreCase(uri.getScheme())) {\n      throw ApiException.badRequest(\"URL_INVALID\",\n          \"The address must use http or https\");\n    }\n    if (uri.getHost() == null) {\n      throw ApiException.badRequest(\"URL_INVALID\", \"The address must have a host\");\n    }\n  }\n"), true},
		{"java lower case with a locale", "A.java", java("  void validateUrl(String url) {\n    String scheme = URI.create(url).getScheme() == null ? \"\" : URI.create(url).getScheme().toLowerCase(Locale.ROOT);\n    if (!scheme.equals(\"https\") && !scheme.equals(\"http\")) throw new X();\n  }\n"), true},
		{"java length against a constant", "A.java", java("  void validateUrl(String url) {\n    if (url.length() > MAX_LENGTH || url.length() <= 0) throw new X();\n  }\n"), true},
		{"java list of schemes", "A.java", java("  void validateUrl(String url) {\n    String scheme = URI.create(url).getScheme();\n    log.debug(\"checking {}\", url);\n    if (!scheme.equals(\"https\")) throw new X();\n  }\n"), true},
		{"py list of schemes", "a.py", py("def validate_url(url):\n    if urlparse(url).scheme not in ALLOWED_SCHEMES:\n        raise ValueError('scheme')\n"), true},
		{"py pattern of the scheme", "a.py", py("def validate_url(url):\n    if not url.lower().startswith(('http://', 'https://')):\n        raise ValueError('scheme')\n"), true},

		// It does more, or nox can't tell: the name counts, as today.
		{"java not in the file", "A.java", java(""), false},
		{"java private address", "A.java", java("  void validateUrl(String url) {\n    if (InetAddress.getByName(URI.create(url).getHost()).isSiteLocalAddress()) throw new X();\n  }\n"), false},
		{"java fixed host", "A.java", java("  void validateUrl(String url) {\n    if (!URI.create(url).getHost().equals(\"hooks.example.com\")) throw new X();\n  }\n"), false},
		{"java fixed host after the scheme", "A.java", java("  void validateUrl(String url) {\n    if (!url.startsWith(\"https://hooks.example.com/\")) throw new X();\n  }\n"), false},
		{"java host kept in a local", "A.java", java("  void validateUrl(String url) {\n    String host = URI.create(url).getHost();\n    if (host.endsWith(\".internal\")) throw new X();\n  }\n"), false},
		{"java list", "A.java", java("  void validateUrl(String url) {\n    if (!hosts.contains(URI.create(url).getHost())) throw new X();\n  }\n"), false},
		{"java internal addresses by their text", "A.java", java("  void validateUrl(String url) {\n    String lower = URI.create(url).getHost().toLowerCase(Locale.ROOT);\n    if (lower.equals(\"localhost\") || lower.startsWith(\"127.\") || lower.startsWith(\"169.254.\")) throw new X();\n  }\n"), false},
		{"java second method checks", "A.java", java("  void validateUrl(String url) {\n    if (url == null) throw new X();\n    checkTarget(url);\n  }\n"), false},
		{"java unknown library", "A.java", java("  void validateUrl(String url) {\n    guard.verify(url);\n  }\n"), false},
		{"java two methods of that name", "A.java", java("  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n  }\n  void validateUrl(URI uri) {\n    if (isPrivate(uri.getHost())) throw new X();\n  }\n"), false},
		{"java interface", "A.java", java("  interface V {\n    void validateUrl(String url);\n  }\n"), false},
		{"java another object's method", "A.java", "class A {\n  void send(Webhook webhook) {\n    guard.validateUrl(webhook.getUrl());\n    b.uri(webhook.getUrl());\n  }\n  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n  }\n}\n", false},
		{"java pattern", "A.java", java("  void validateUrl(String url) {\n    if (!SAFE.matcher(url).matches()) throw new X();\n  }\n"), false},
		{"py resolves", "a.py", py("def validate_url(url):\n    ip = socket.gethostbyname(urlparse(url).hostname)\n    if ipaddress.ip_address(ip).is_private:\n        raise ValueError('private')\n"), false},
		{"py library", "a.py", py("def validate_url(url):\n    validators.url(url, public=True)\n"), false},
		{"py imported", "a.py", py("from net import validate_url\n"), false},
		{"js list", "a.js", js("function validateUrl(url) {\n  if (!HOSTS.has(new URL(url).hostname)) throw new Error('host');\n}\n"), false},
		{"js awaited lookup", "a.js", js("async function validateUrl(url) {\n  const { address } = await dns.lookup(new URL(url).hostname);\n  if (address.startsWith('10.')) throw new Error('private');\n}\n"), false},
		{"java on the port", "A.java", java("  void validateUrl(String url) {\n    if (URI.create(url).getPort() != 443) throw new X();\n  }\n"), false},
		{"java override", "A.java", java("  @Override\n  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n  }\n"), false},
		{"java calls super", "A.java", java("  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n    super.validateUrl(url);\n  }\n"), false},
		{"java abstract", "A.java", java("  abstract void validateUrl(String url);\n"), false},
		{"kotlin open", "A.kt", "open class A {\n  fun send(webhook: Webhook) {\n    validateUrl(webhook.url)\n    b.uri(webhook.url)\n  }\n  open fun validateUrl(url: String) {\n    require(url.startsWith(\"https://\"))\n  }\n}\n", false},
		{"java given to a constructor", "A.java", java("  void validateUrl(String url) {\n    new SafeUrl(url);\n  }\n"), false},
		{"java kept in a field", "A.java", java("  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n    this.last = url;\n  }\n"), false},
		{"java kept in a field without this", "A.java", java("  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n    last = url;\n  }\n"), false},
		{"js given to a callback", "a.js", js("function validateUrl(url, check) {\n  if (!url.startsWith('https://')) throw new Error('scheme');\n  check(url);\n}\n"), false},
		{"java annotated parameter", "A.java", java("  void validateUrl(@SafeUrl String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n  }\n"), false},
		{"java annotation on its line", "A.java", java("  @Guarded void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n  }\n"), false},
		{"py decorator", "a.py", py("@validates\ndef validate_url(url):\n    if not url.startswith('https://'):\n        raise ValueError('scheme')\n"), false},
		{"py nested function", "a.py", py("def validate_url(url):\n    def inner(u):\n        return u.startswith('https://')\n    return inner(url)\n"), false},
		{"js nested function", "a.js", js("function validateUrl(url) {\n  const f = (u) => { return u.startsWith('https:'); };\n}\n"), false},
		{"py cut off", "a.py", "def send(hook):\n    validate_url(hook.url)\n    return requests.get(hook.url)\n\ndef validate_url(url):\n    if not url.startswith('https://'):\n        raise ValueError(", false},
		{"java cut off", "A.java", "class A {\n  void send(Webhook webhook) {\n    validateUrl(webhook.getUrl());\n    b.uri(webhook.getUrl());\n  }\n  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n", false},
		{"java second parameter is the list", "A.java", "class A {\n  void send(Webhook webhook) {\n    validateUrl(webhook.getUrl(), urls);\n    b.uri(webhook.getUrl());\n  }\n  void validateUrl(String url, List<String> known) {\n    if (!known.equals(url)) throw new X();\n  }\n}\n", false},
		{"java host against a constant", "A.java", java("  void validateUrl(String url) {\n    if (!URI.create(url).getHost().equals(HOST)) throw new X();\n  }\n"), false},
		{"java host against a constant, by sign", "A.java", java("  void validateUrl(String url) {\n    if (URI.create(url).getHost() != HOST) throw new X();\n  }\n"), false},
		{"java method that checks the scheme", "A.java", java("  void validateUrl(String url) {\n    checkScheme(url);\n  }\n"), false},
		{"java prefix from a constant", "A.java", java("  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\" + HOST)) throw new X();\n  }\n"), false},
		{"py stub", "a.py", py("def validate_url(url):\n    raise NotImplementedError\n"), false},
		{"js template", "a.js", js("function validateUrl(url) {\n  if (!url.startsWith(`https://${HOST}/`)) throw new Error('host');\n}\n"), false},
		{"js pattern with a host", "a.js", js("function validateUrl(url) {\n  if (!/^https:\\/\\/hooks\\.example\\.com\\//.test(url)) throw new Error('host');\n}\n"), false},
		{"js pattern with a host in a class", "a.js", js("function validateUrl(url) {\n  if (!/^https:[/][/]hooks/.test(url)) throw new Error('host');\n}\n"), false},
		{"js method of the function", "a.js", "function validateUrl(url) {\n  if (!url.startsWith('https:')) throw new Error('scheme');\n}\nasync function send(hook) {\n  if (!validateUrl.strict(hook.url)) return;\n  return fetch(hook.url);\n}\n", false},
		{"java overload in an interface", "A.java", java("  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n  }\n  interface V {\n    Optional<String> validateUrl(String url, int n);\n  }\n"), false},
		{"kotlin text compared in a block", "A.kt", "class A {\n  fun send(webhook: Webhook) {\n    if (!validateUrl(webhook.url)) return\n    b.uri(webhook.url)\n  }\n  fun validateUrl(url: String): Boolean {\n    return if (url.isNotEmpty()) { \"https://hooks.example.com\" == url } else { false }\n  }\n}\n", false},
		{"kotlin text compared in a block of known words", "A.kt", "class A {\n  fun send(webhook: Webhook) {\n    if (!validateUrl(webhook.url)) return\n    b.uri(webhook.url)\n  }\n  fun validateUrl(url: String): Boolean {\n    return if (url != null) { \"https://hooks.example.com\" == url } else { false }\n  }\n}\n", false},
		{"js division", "a.js", js("function validateUrl(url) {\n  if (url.length / https / 2 > 9) throw new Error('long');\n}\n"), false},
		{"java check in a log line", "A.java", java("  void validateUrl(String url) {\n    if (url == null) throw new X();\n    log.info(\"{}\", enforceAllowedHost(url));\n  }\n"), false},
		{"js check in a log line", "a.js", js("function validateUrl(url) {\n  console.log('checked', guard.check(url));\n}\n"), false},
		{"java check in the thrown error", "A.java", java("  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw reject(explain(url));\n  }\n"), false},
		{"py check in the raised error", "a.py", py("def validate_url(url):\n    if not url.startswith('https://'):\n        raise ValueError(lookup(url))\n"), false},
		{"js given as a parameter", "a.js", "function validateUrl(url) {\n  if (!url.startsWith('https:')) throw new Error('scheme');\n}\nasync function send(hook, validateUrl) {\n  validateUrl(hook.url);\n  return fetch(hook.url);\n}\n", false},
		{"py given as a parameter", "a.py", "def validate_url(url):\n    if not url.startswith('https:'):\n        raise ValueError('scheme')\n\ndef send(hook, validate_url=None):\n    validate_url(hook.url)\n    return requests.get(hook.url)\n", false},
		{"js given to an arrow function", "a.js", "function validateUrl(url) {\n  if (!url.startsWith('https:')) throw new Error('scheme');\n}\nconst send = async (hook, validateUrl) => {\n  validateUrl(hook.url);\n  return fetch(hook.url);\n};\n", false},
		{"py given as a plain parameter", "a.py", "def validate_url(url):\n    if not url.startswith('https:'):\n        raise ValueError('scheme')\n\ndef send(hook, validate_url):\n    validate_url(hook.url)\n    return requests.get(hook.url)\n", false},
		{"kotlin property", "A.kt", "class A(strict: Checks) {\n  val validateUrl: (String) -> Unit = strict.all\n  fun send(webhook: Webhook) {\n    validateUrl(webhook.url)\n    b.uri(webhook.url)\n  }\n  fun validateUrl(url: String) {\n    require(url.startsWith(\"https://\"))\n  }\n}\n", false},
		{"java check of a local in the thrown error", "A.java", java("  void validateUrl(String url) {\n    URI uri = URI.create(url);\n    if (uri.getHost() == null) throw reject(explain(uri));\n  }\n"), false},
		{"js destructured", "a.js", "function validateUrl(url) {\n  if (!url.startsWith('https:')) throw new Error('scheme');\n}\nasync function send(hook, deps) {\n  const { validateUrl } = deps;\n  validateUrl(hook.url);\n  return fetch(hook.url);\n}\n", false},
		{"kotlin given as a parameter", "A.kt", "class A {\n  fun validateUrl(url: String) {\n    require(url.startsWith(\"https://\"))\n  }\n  fun send(webhook: Webhook, validateUrl: (String) -> Unit) {\n    validateUrl(webhook.url)\n    b.uri(webhook.url)\n  }\n}\n", false},
		{"js set to another function", "a.js", js("function validateUrl(url) {\n  if (!url.startsWith('https:')) throw new Error('scheme');\n}\nvalidateUrl = strictCheck;\n"), false},
		{"py host in a list", "a.py", py("def validate_url(url):\n    if urlparse(url).netloc not in hosts:\n        raise ValueError('host')\n"), false},
		{"py host in a set", "a.py", py("def validate_url(url):\n    if urlparse(url).netloc not in {'hooks.example.com'}:\n        raise ValueError('host')\n"), false},
		{"kotlin block that is no message", "A.kt", "class A {\n  fun send(webhook: Webhook) {\n    validateUrl(webhook.url)\n    b.uri(webhook.url)\n  }\n  fun validateUrl(url: String) {\n    require(url.startsWith(\"https://\")) { check(url) }\n  }\n}\n", false},

		// The check's name takes part in another way.
		{"java weak check, a real one beside it", "A.java", "class A {\n  void send(Webhook webhook) {\n    validateUrl(webhook.getUrl());\n    if (isPrivate(webhook.getUrl())) throw new X();\n    b.uri(webhook.getUrl());\n  }\n  void validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n  }\n}\n", false},
		{"java cleaned address", "A.java", "class A {\n  void send(Webhook webhook) {\n    String target = validateUrl(webhook.getUrl());\n    b.uri(target);\n  }\n  String validateUrl(String url) {\n    if (!url.startsWith(\"https://\")) throw new X();\n    return url.trim();\n  }\n}\n", true},
	}
}

// A body too long to be read counts as a check, whatever is in it.
func TestSSRFCheckBodyLong(t *testing.T) {
	java := func(lines int) string {
		return "class A {\n  void send(Webhook webhook) {\n    validateUrl(webhook.getUrl());\n    b.uri(webhook.getUrl());\n  }\n  void validateUrl(String url) {\n" + strings.Repeat("    url = url.trim();\n", lines) + "  }\n}\n"
	}
	py := func(lines int) string {
		return "def validate_url(url):\n" + strings.Repeat("    pass\n", lines) + "\ndef send(hook):\n    validate_url(hook.url)\n    return requests.get(hook.url)\n"
	}
	runSSRF(t, []ssrfCase{
		{"java", "A.java", java(100), true},
		{"java, too long", "A.java", java(200), false},
		{"py", "a.py", py(400), true},
		{"py, too long", "a.py", py(500), false},
	})
}

// The finding says why the user's own check does not help.
func TestSSRFCheckBodyMessage(t *testing.T) {
	src := func(checked string) string {
		return "def validate_url(url):\n    if not url.startswith('https://'):\n        raise ValueError('scheme')\n\ndef send(hook, other):\n    validate_url(" + checked + ")\n    return requests.get(hook.url)\n"
	}
	for checked, want := range map[string]string{
		"hook.url":  "is requested, and validate_url only checks the form of the address, not where it leads, so the server",
		"other.url": "is requested with no allowlist or private-address check before it, so the server",
	} {
		got := ScanFile("a.py", lexctx.LangPython, []byte(src(checked)))
		if len(got) != 1 || !strings.Contains(got[0].Message, want) {
			t.Errorf("%s: want %q, got %+v", checked, want, got)
		}
	}
}
