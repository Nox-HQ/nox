package outbound

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func count(path, src string) int {
	return len(ScanFile(path, lexctx.LangFromPath(path), []byte(src)))
}

// The positives are the dev split's missed SSRF shapes: a saved webhook,
// callback or feed URL read back from its record, or a caller's URL field,
// requested with nothing checking the destination. The negatives are the same
// clients pointed at configuration, a constant, or a URL checked first.
func TestRequestToUserControlledURL(t *testing.T) {
	pos := []struct{ name, path, src string }{
		{"fetch webhook.url", "src/routes/webhooks.ts", "const r = await fetch(webhook.url, { method: 'POST' });\n"},
		{"fetch body.sourceUrl", "src/server/app.ts", "const r = await fetch(body.sourceUrl);\n"},
		{"fetch feedUrl", "server/import.ts", "const r = await fetch(feedUrl);\n"},
		{"axios callbackUrl", "server/notify.js", "await axios.post(callbackUrl, payload);\n"},
		{"requests hook.url", "app/webhooks.py", "requests.post(hook.url, json=body)\n"},
		{"urllib Request", "app/webhooks.py", "req = urllib.request.Request(hook.url, data=body)\n"},
		{"java getter", "WebhookService.java", "restTemplate.postForEntity(wh.getTargetUrl(), entity, String.class);\n"},
		{"java uri getter", "WebhookService.java", "client.post().uri(ep.getUrl()).retrieve();\n"},
		{"java URI.create", "DocumentService.java", "HttpRequest r = HttpRequest.newBuilder(URI.create(sourceUrl)).GET().build();\n"},
		{"java new URL", "IntegrationService.java", "var c = (HttpURLConnection) new URL(candidateUrl).openConnection();\n"},
		{"alias of a record's url", "WebhookService.java", "String target = hook.getUrl();\nclient.post().uri(target).retrieve();\n"},
		{"alias trimmed into URI.create", "MarketplaceService.java", "String source = req.getImageUrl();\nweb.get().uri(URI.create(source.trim())).retrieve();\n"},
		{"request parameter", "WorkflowController.java", "@GetMapping(\"/probe\") public Map<String,Object> probe(@RequestParam String url){\n  ResponseEntity<String> r=callbackClient.get().uri(url).retrieve().toEntity(String.class);\n"},
		{"alias of a request parameter", "PortalController.java", "@GetMapping(\"/check\")String check(@RequestParam String target){String destination=target;\n  String reply=partnerClient.get().uri(destination).retrieve().body(String.class);\n"},
		{"JAX-RS query parameter", "Res.java", "public Response probe(@QueryParam(\"u\") String url) {\n  return client.target(url).request().get();\n}\n"},
		{"endpointUrl", "FeedService.java", "restTemplate.postForObject(endpointUrl, payload, String.class);\n"},
		// An allowlist counts only where it checks the URL that is requested
		// (#1272 review): CORS origins and a check of another URL guard nothing.
		{"CORS origins nearby", "server/app.ts", "const trustedOrigins = process.env.ORIGINS.split(',');\napp.use(cors({ origin: trustedOrigins }));\napp.post('/notify', async (req, res) => {\n  const r = await fetch(req.body.callbackUrl);\n});\n"},
		{"allowlist checks a different URL", "server/a.ts", "if (!ALLOWED_HOSTS.includes(new URL(config.apiUrl).host)) throw err;\nawait fetch(webhook.url);\n"},
		{"allowlist checks another request field", "app/hooks.py", "if not is_private(req.form['mirror']):\n    pass\nrequests.post(hook.url)\n"},
		{"allowlist declared but not used", "server/routes.ts", "const allowedManifestFeedHosts = new Set([\"feeds.example\"]);\nconst feedUrl = cookies.preferred_manifest_source;\nconst response = await fetch(feedUrl);\n"},
		// #1279: the check must be on the value that is requested, and a check.
		{"allowlist checks req.query.url, fetch req.body.url", "server/a.ts", "if (!ALLOWED_HOSTS.includes(new URL(req.query.url).host)) throw err;\nawait fetch(req.body.url);\n"},
		{"allowlist checks the same field of another record", "server/a.ts", "if (!allowedHosts.has(new URL(other.url).host)) throw err;\nawait fetch(webhook.url);\n"},
		{"alias's source object, other field checked", "server/kb.ts", "const parsed = new URL(dto.sourceUrl);\nif (!ALLOWED_HOSTS.has(new URL(dto.mirrorUrl).hostname)) throw err;\nawait fetch(parsed.toString());\n"},
		{"log message names the allowlist", "server/a.ts", "console.log('allowlist check skipped for', webhook.url);\nawait fetch(webhook.url);\n"},
		{"log line passes the allowlist and the url", "server/a.ts", "logger.info(allowedHosts, webhook.url);\nawait fetch(webhook.url);\n"},
		{"python log message names validate_url", "app/hooks.py", "log.info(\"validate_url skipped: %s\", hook.url)\nrequests.post(hook.url)\n"},
		{"comment names the allowlist", "server/a.ts", "// TODO: allowlist webhook.url\nawait fetch(webhook.url);\n"},
	}
	for _, c := range pos {
		if got := count(c.path, c.src); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
	neg := []struct{ name, path, src string }{
		{"config url", "server/a.ts", "await fetch(config.webhookUrl);\n"},
		{"env url", "server/a.ts", "await fetch(process.env.FEED_URL);\n"},
		{"constant", "server/a.ts", "await fetch(FEED_URL);\n"},
		{"literal", "server/a.ts", "await fetch('https://api.example.com/feed');\n"},
		{"base url", "server/a.ts", "await fetch(this.baseUrl);\n"},
		{"plain url variable", "server/a.ts", "await fetch(url);\n"},
		{"approved hosts with a qualifier", "server/kb.ts", "const parsed = new URL(dto.sourceUrl);\nif (!APPROVED_REFERENCE_HOSTS.has(parsed.hostname)) throw err;\nconst r = await fetch(parsed.toString());\n"},
		{"allowed hosts with a qualifier", "server/docs.ts", "const parsed = new URL(sourceUrl)\nif (!ALLOWED_ARCHIVE_SOURCE_HOSTS.includes(parsed.hostname)) throw err\nconst r = await fetch(parsed)\n"},
		{"a connection's own URL", "ModuleUtil.java", "URL base = http.getURL();\nString loc = http.getHeaderField(\"Location\");\ntarget = new URL(base, loc);\n"},
		{"alias of configuration", "Svc.java", "String target = config.getWebhookUrl();\nclient.post().uri(target).retrieve();\n"},
		{"alias of a literal", "Svc.java", "String target = \"https://api.example.com\";\nclient.post().uri(target).retrieve();\n"},
		{"plain parameter, not request-bound", "Svc.java", "void send(String url) {\n  client.post().uri(url).retrieve();\n}\n"},
		{"request parameter checked", "Ctl.java", "String probe(@RequestParam String url){\n  if (!ALLOWED_HOSTS.contains(URI.create(url).getHost())) throw new X();\n  client.get().uri(url).retrieve();\n"},
		{"allowlist checked", "server/a.ts", "if (!ALLOWED_HOSTS.includes(new URL(webhook.url).host)) throw err;\nawait fetch(webhook.url);\n"},
		{"host derived from the URL checked", "server/a.ts", "const host = new URL(body.callbackUrl).hostname;\nif (!allowedHosts.has(host)) throw err;\nawait fetch(body.callbackUrl);\n"},
		{"private address checked", "app/hooks.py", "if is_private(hook.url):\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"python membership", "app/hooks.py", "if urlparse(hook.url).hostname not in ALLOWED_HOSTS:\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"python ipaddress", "app/hooks.py", "if ipaddress.ip_address(socket.gethostbyname(urlparse(hook.url).hostname)).is_private:\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"java receiver check", "Ctl.java", "String probe(@RequestParam String url){\n  if (InetAddress.getByName(URI.create(url).getHost()).isSiteLocalAddress()) throw new X();\n  client.get().uri(url).retrieve();\n"},
		{"validator call", "server/a.ts", "await validateUrl(req.body.callbackUrl);\nawait fetch(req.body.callbackUrl);\n"},
		{"browser code", "frontend/src/api.ts", "await fetch(item.imageUrl);\n"},
		{"test code", "src/hooks.test.ts", "await fetch(webhook.url);\n"},
		{"a fetch method of another object", "server/cache.ts", "const v = await cache.fetch(item.imageUrl);\n"},
		{"commented", "server/a.ts", "// await fetch(webhook.url);\n"},
	}
	for _, c := range neg {
		if got := count(c.path, c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
}

func TestOperatorPaths(t *testing.T) {
	for _, p := range []string{"scripts/sync.ts", "provider-mocks/src/Poster.java", "src/server/app.ts"} {
		if got, want := operatorPath(p), p != "src/server/app.ts"; got != want {
			t.Errorf("%s: operatorPath=%v, want %v", p, got, want)
		}
	}
}

// Review of #1327. A check counts when it consults the requested value as it
// is when requested, and its result decides something: an if, a ternary, a
// throw or raise, a return, a require or an assert, or a call whose name says
// it throws (validate…, assert…, require…, ensure…, verify…).
func TestSSRFCheckIsUsedAndCurrent(t *testing.T) {
	neg := []struct{ name, path, src string }{
		{"membership in an attribute", "app/hooks.py", "hostname = urlparse(hook.url).hostname\nif hostname not in self.allowed_hosts:\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"membership in settings", "app/hooks.py", "hostname = urlparse(hook.url).hostname\nif hostname not in settings.ALLOWED_HOSTS:\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"any() over a generator", "app/hooks.py", "host = urlparse(hook.url).hostname\nif not any(host.endswith(d) for d in ALLOWED_DOMAINS):\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"Set built from the allowlist", "server/a.ts", "const host = new URL(webhook.url).host;\nif (!new Set(ALLOWED_HOSTS).has(host)) throw err;\nawait fetch(webhook.url);\n"},
		{"python set() of the allowlist", "app/hooks.py", "host = urlparse(hook.url).hostname\nif host not in set(ALLOWED_HOSTS):\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"result assigned, then tested", "server/a.ts", "const ok = ALLOWED_HOSTS.includes(new URL(webhook.url).host);\nif (!ok) return res.status(400).end();\nawait fetch(webhook.url);\n"},
		{"ternary", "server/a.ts", "const target = ALLOWED_HOSTS.includes(new URL(webhook.url).host) ? webhook.url : FALLBACK;\nawait fetch(target);\n"},
		{"returned with the request", "server/a.ts", "return isAllowedHost(webhook.url) ? fetch(webhook.url) : null;\n"},
		{"assert", "app/hooks.py", "assert not is_private(hook.url)\nrequests.post(hook.url)\n"},
		{"require", "server/a.ts", "require(ALLOWED_HOSTS.includes(new URL(webhook.url).host));\nawait fetch(webhook.url);\n"},
		{"multi-line if", "server/a.ts", "if (\n  !ALLOWED_HOSTS.includes(new URL(webhook.url).host)\n) {\n  throw err;\n}\nawait fetch(webhook.url);\n"},
		{"inside an express handler", "server/a.ts", "router.get('/img', async (req, res) => {\n  const imageUrl = req.headers['x-src'];\n  let parsed: URL;\n  try {\n    parsed = new URL(imageUrl);\n  } catch {\n    throw badRequest('bad');\n  }\n  if (!ALLOWED_ASSET_HOSTS.has(parsed.hostname)) throw badRequest('host');\n  const response = await fetch(parsed.toString());\n});\n"},
		{"handler, guard after a plain statement", "server/a.ts", "app.post('/hook', async (req, res) => {\n  const parsed = new URL(req.body.callbackUrl);\n  if (!ALLOWED_HOSTS.has(parsed.hostname)) return res.status(400).end();\n  await fetch(parsed.toString());\n});\n"},
		{"void validator on a class", "Util.java", "void add(JSONObject content) throws Exception {\n  String imageUrl = content.getString(\"value\");\n  SsrfFileTypeFilter.checkSsrfHttpUrl(imageUrl);\n  imageUrl = imageUrl.replace(a, b);\n  URL url = new URL(imageUrl);\n}\n"},
		{"checked on every hop of a redirect loop", "Parser.java", "String parse(@RequestParam String url) throws IOException {\n  String currentUrl = url;\n  for (int hop = 0; hop < 5; hop++) {\n    SsrfFileTypeFilter.checkSsrfHttpUrl(currentUrl);\n    Response response = Jsoup.connect(currentUrl).execute();\n    String location = response.header(\"Location\");\n    currentUrl = new URL(response.url(), location).toString();\n  }\n}\n"},
		{"derived after the check", "server/a.ts", "if (!ALLOWED_HOSTS.includes(new URL(webhook.url).host)) throw err;\nconst u = new URL(webhook.url);\nawait fetch(u.toString());\n"},
	}
	for _, c := range neg {
		if got := count(c.path, c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
	pos := []struct{ name, path, src string }{
		{"result computed and ignored", "server/a.ts", "const ok = ALLOWED_HOSTS.includes(new URL(webhook.url).host);\nawait fetch(webhook.url);\n"},
		{"method on the value, another field checked", "server/a.ts", "const u = req.body.callbackUrl.trim();\nif (!ALLOWED_HOSTS.has(new URL(req.body.otherUrl).host)) throw err;\nawait fetch(u);\n"},
		{"bare predicate on a class", "Util.java", "void add(@RequestParam String imageUrl) throws Exception {\n  SsrfFilter.isSsrfSafe(imageUrl);\n  URL url = new URL(imageUrl);\n}\n"},
		{"bare predicate call", "server/a.ts", "isPrivate(webhook.url);\nawait fetch(webhook.url);\n"},
		{"python predicate ignored", "app/hooks.py", "is_private(hook.url)\nrequests.post(hook.url)\n"},
		{"alias reassigned after the check", "server/a.ts", "let target = req.body.callbackUrl;\nif (!ALLOWED_HOSTS.includes(new URL(req.body.callbackUrl).host)) throw err;\ntarget = req.body.redirectUrl;\nawait fetch(target);\n"},
		{"checked alias reassigned", "server/a.ts", "let target = req.body.callbackUrl;\nif (!ALLOWED_HOSTS.includes(new URL(target).host)) throw err;\ntarget = req.body.redirectUrl;\nawait fetch(target);\n"},
		{"check in a block comment", "server/a.ts", "/*\nif (!ALLOWED_HOSTS.includes(new URL(webhook.url).host)) throw err;\n*/\nawait fetch(webhook.url);\n"},
		{"python check in a docstring", "app/hooks.py", "def send(hook):\n    \"\"\"\n    if is_private(hook.url):\n        raise ValueError()\n    \"\"\"\n    requests.post(hook.url)\n"},
		{"commented-out check", "server/a.ts", "// if (!ALLOWED_HOSTS.includes(new URL(webhook.url).host)) throw err;\nawait fetch(webhook.url);\n"},
		{"bare local, other field checked", "server/a.ts", "const url = req.body.url;\nif (!ALLOWED_HOSTS.includes(new URL(req.query.url).host)) throw err;\nawait fetch(url);\n"},
	}
	for _, c := range pos {
		if got := count(c.path, c.src); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
}

// A method called on a value derives from it (imageUrl.replace(a, b) is
// imageUrl's value), unless the receiver names no particular value: the
// result of request.getParameter("url") is not all of request.
func TestFlowNamesTraceAMethodsReceiver(t *testing.T) {
	w := "String u = imageUrl.replace(a, b);\nString v = request.getParameter(\"url\");\n"
	f := flowNames("u", w, len(w))
	if !f.has("imageUrl", 0) {
		t.Errorf("imageUrl.replace(a, b) should trace to imageUrl: %v", f)
	}
	g := flowNames("v", w, len(w))
	if len(g["request"]) > 0 {
		t.Errorf("request.getParameter(...) must not put request on the flow: %v", g)
	}
}

// #1336: residual false negatives after #1327. A check counts only when it
// decides whether the request runs: on the value requested, before the
// request, with its own result as the condition.
func TestSSRFResidualsAfter1327(t *testing.T) {
	pos := []struct{ name, path, src string }{
		{"hop reassigned between the check and the request", "server/a.ts", "let target = req.body.callbackUrl;\nfor (let i = 0; i < 5; i++) {\n  if (!isAllowedHost(target)) throw err;\n  target = body.redirectUrl;\n  await fetch(target);\n}\n"},
		{"check nested under an unrelated if", "server/a.ts", "if (DEBUG) console.log(isPrivate(webhook.url));\nawait fetch(webhook.url);\n"},
		{"ternary whose result is only logged", "server/a.ts", "console.log(isPrivate(webhook.url) ? 'private' : 'public');\nawait fetch(webhook.url);\n"},
		{"check after the request on the same line", "server/a.ts", "await fetch(webhook.url); if (!isAllowedHost(webhook.url)) throw err;\n"},
		{"predicate as the then-statement of an unrelated if", "server/a.ts", "if (DEBUG) isPrivate(webhook.url);\nawait fetch(webhook.url);\n"},
		{"check returned inside a response body", "server/a.ts", "if (req.query.debug) {\n  return res.send(String(isPrivate(webhook.url)));\n}\nawait fetch(webhook.url);\n"},
		{"python: check in the body of an unrelated if", "app/hooks.py", "if DEBUG: is_private(hook.url)\nrequests.post(hook.url)\n"},
		{"alias reassigned before the check", "server/a.ts", "let host = new URL(webhook.url).hostname;\nhost = config.defaultHost;\nif (!ALLOWED_HOSTS.has(host)) throw err;\nawait fetch(webhook.url);\n"},
	}
	for _, c := range pos {
		if got := count(c.path, c.src); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
	neg := []struct{ name, path, src string }{
		{"each hop checked before its request", "server/a.ts", "let target = req.body.callbackUrl;\nfor (let i = 0; i < 5; i++) {\n  if (!isAllowedHost(target)) throw err;\n  const r = await fetch(target);\n  target = r.headers.get('location');\n}\n"},
		{"guard under an outer if", "server/a.ts", "if (webhook) {\n  if (!isAllowedHost(webhook.url)) throw err;\n}\nawait fetch(webhook.url);\n"},
		{"ternary picking the url", "server/a.ts", "const target = ALLOWED_HOSTS.includes(new URL(webhook.url).host) ? webhook.url : FALLBACK;\nawait fetch(target);\n"},
		{"else-if guard", "server/a.ts", "if (!webhook) return;\nelse if (isPrivate(webhook.url)) throw err;\nawait fetch(webhook.url);\n"},
		{"python guard on one line", "app/hooks.py", "if is_private(hook.url): raise ValueError()\nrequests.post(hook.url)\n"},
		{"any() of the allowlist", "app/hooks.py", "host = urlparse(hook.url).hostname\nif not any(host.endswith(d) for d in ALLOWED_DOMAINS):\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"guard and request on one line", "server/a.ts", "if (!isAllowedHost(webhook.url)) throw err; await fetch(webhook.url);\n"},
	}
	for _, c := range neg {
		if got := count(c.path, c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
}

// #1341: a ternary decides the value it assigns, not a request of another
// value; a Java URL parsed into a local is requested where the local is; a
// Django host check is a check.
func TestSSRFAfter1338Review(t *testing.T) {
	pos := []struct{ name, path, src string }{
		{"ternary picks target, the request uses the raw url", "server/a.ts", "const target = ALLOWED_HOSTS.includes(new URL(webhook.url).host) ? webhook.url : FALLBACK;\nawait fetch(webhook.url);\n"},
		{"java parse, request, no check", "Ctl.java", "String probe(@RequestParam String url){\n  URI uri = URI.create(url);\n  return rest.getForObject(uri, String.class);\n"},
		{"java parse, check of another value, request", "Ctl.java", "String probe(@RequestParam String url, @RequestParam String other){\n  URI uri = URI.create(url);\n  if (!ALLOWED_HOSTS.contains(URI.create(other).getHost())) throw new X();\n  return rest.getForObject(uri, String.class);\n"},
		{"java parse stored, a later request of something else", "Ctl.java", "String probe(@RequestParam String url){\n  URI uri = URI.create(url);\n  audit(uri);\n  return rest.getForObject(HEALTH_URL, String.class);\n"},
		{"java parse opened in one method, same local requested in another", "Ctl.java", "String a(@RequestParam String url) throws Exception {\n  URL u = new URL(url);\n  return read(u.openStream());\n}\nString b() throws Exception {\n  URL u = new URL(\"https://api.example.com\");\n  return rest.getForObject(u.toString(), String.class);\n}\n"},
		{"allowlist inside another argument of a guarded call", "app/hooks.py", "if not record(len(ALLOWED_HOSTS), hook.url):\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"allowlist passed to a log call as a keyword", "app/hooks.py", "log.info('x', allowed_hosts=ALLOWED_HOSTS, url=hook.url)\nrequests.post(hook.url)\n"},
		{"java new URL opened, never passed to a request", "Ctl.java", "String probe(@RequestParam String url){\n  URL u = new URL(url);\n  return read(u.openStream());\n"},
		{"django check of another field", "app/hooks.py", "if not url_has_allowed_host_and_scheme(hook.next, allowed_hosts=settings.ALLOWED_HOSTS):\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"django check result ignored", "app/hooks.py", "url_has_allowed_host_and_scheme(hook.url, allowed_hosts=settings.ALLOWED_HOSTS)\nrequests.post(hook.url)\n"},
	}
	for _, c := range pos {
		if got := count(c.path, c.src); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
	neg := []struct{ name, path, src string }{
		{"assigned ternary whose branch is the request", "server/a.ts", "const r = isAllowedHost(webhook.url) ? await fetch(webhook.url) : null;\n"},
		{"assigned ternary whose false branch is the request", "server/a.ts", "const r = isPrivate(webhook.url) ? null : await fetch(webhook.url);\n"},
		{"java parse and request in one method, another method after", "Ctl.java", "String a(@RequestParam String url){\n  URI uri = URI.create(url);\n  if (!ALLOWED_HOSTS.contains(uri.getHost())) throw new X();\n  return rest.getForObject(uri, String.class);\n}\nString b(){ return \"\"; }\n"},
		{"ternary result tested by a guard", "server/a.ts", "const ok = ALLOWED_HOSTS.includes(new URL(webhook.url).host) ? true : false;\nif (!ok) throw err;\nawait fetch(webhook.url);\n"},
		{"java URI.create, check, request", "Ctl.java", "String probe(@RequestParam String url){\n  URI uri = URI.create(url);\n  if (!ALLOWED_HOSTS.contains(uri.getHost())) throw new X();\n  return rest.getForObject(uri, String.class);\n"},
		{"java new URL, check, request", "Ctl.java", "String probe(@RequestParam String url){\n  URL u = new URL(url);\n  if (!ALLOWED_HOSTS.contains(u.getHost())) throw new X();\n  return rest.getForObject(u.toURI(), String.class);\n"},
		{"java final URI, check, uri()", "Ctl.java", "String probe(@RequestParam String url){\n  final URI target = URI.create(url.trim());\n  if (!ALLOWED_HOSTS.contains(target.getHost())) throw new X();\n  return client.get().uri(target).retrieve();\n"},
		{"django url_has_allowed_host_and_scheme", "app/hooks.py", "if not url_has_allowed_host_and_scheme(hook.url, allowed_hosts=settings.ALLOWED_HOSTS):\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"django is_safe_url", "app/hooks.py", "if not is_safe_url(hook.url, allowed_hosts={request.get_host()}):\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"keyword allowlist whose value is not named as one", "app/hooks.py", "if not host_ok(hook.url, allowed_hosts=HOSTS):\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"django positional allowlist", "app/hooks.py", "if not url_has_allowed_host_and_scheme(hook.url, {request.get_host()}):\n    raise ValueError()\nrequests.post(hook.url)\n"},
		{"own validator given allowed_hosts=", "app/hooks.py", "if not host_ok(hook.url, allowed_hosts=ALLOWED_HOSTS):\n    raise ValueError()\nrequests.post(hook.url)\n"},
	}
	for _, c := range neg {
		if got := count(c.path, c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
}

// #1344: a check that is the value of return, throw or raise leaves the
// function; it decides a request only in its own statement.
func TestSSRFReturnedCheck(t *testing.T) {
	pos := []struct{ name, path, src string }{
		{"returned from an unrelated branch", "server/a.ts", "if (x) {\n  return isPrivate(webhook.url);\n}\nawait fetch(webhook.url);\n"},
		{"returned on one line before", "server/a.ts", "if (x) return isPrivate(webhook.url);\nawait fetch(webhook.url);\n"},
		{"python: returned from an unrelated branch", "app/hooks.py", "if x:\n    return is_private(hook.url)\nrequests.post(hook.url)\n"},
		{"stored, then returned", "server/a.ts", "const bad = isPrivate(webhook.url);\nif (x) {\n  return bad;\n}\nawait fetch(webhook.url);\n"},
		{"returned inside a callback in the request's arguments", "server/a.ts", "await fetch(webhook.url, { signal: (() => { return isPrivate(webhook.url); })() });\n"},
		{"thrown", "server/a.ts", "if (x) {\n  throw isPrivate(webhook.url);\n}\nawait fetch(webhook.url);\n"},
	}
	for _, c := range pos {
		if got := count(c.path, c.src); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
	neg := []struct{ name, path, src string }{
		{"returned ternary holding the request", "server/a.ts", "return isAllowedHost(webhook.url) ? fetch(webhook.url) : null;\n"},
		{"returned short-circuit into the request", "server/a.ts", "return isAllowedHost(webhook.url) && fetch(webhook.url);\n"},
		{"stored, then returned with the request", "server/a.ts", "const ok = isAllowedHost(webhook.url);\nreturn ok ? fetch(webhook.url) : null;\n"},
		{"assert still guards", "app/hooks.py", "assert not is_private(hook.url)\nrequests.post(hook.url)\n"},
		{"require still guards", "server/a.ts", "require(ALLOWED_HOSTS.includes(new URL(webhook.url).host));\nawait fetch(webhook.url);\n"},
	}
	for _, c := range neg {
		if got := count(c.path, c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
}

// A request accessor read with a key that names a URL is a URL the user
// supplies; any other key, or a value combined into a URL, is not (#1335).
func TestSSRFRequestAccessorSources(t *testing.T) {
	pos := []struct{ name, path, src string }{
		{"flask args.get", "app/views.py", "requests.get(request.args.get('url'))\n"},
		{"flask json.get", "app/views.py", "requests.get(request.json.get('url'))\n"},
		{"flask json subscript", "app/views.py", "requests.get(request.json['url'])\n"},
		{"flask local from json", "app/views.py", "url = request.json['url']; requests.get(url)\n"},
		{"flask form callback_url", "app/views.py", "target = request.form.get(\"callback_url\")\nrequests.post(target, json=body)\n"},
		{"flask get_json webhook", "app/views.py", "requests.post(request.get_json()['webhook'])\n"},
		{"django GET redirect", "app/views.py", "r = requests.get(request.GET.get('redirect'))\n"},
		{"drf query_params endpoint", "app/views.py", "requests.get(request.query_params['endpoint'])\n"},
		{"servlet getParameter", "ProxyServlet.java", "String target = request.getParameter(\"url\");\nclient.get().uri(target).retrieve();\n"},
		{"servlet imageUrl", "ProxyServlet.java", "restTemplate.getForObject(req.getParameter(\"imageUrl\"), byte[].class);\n"},
		{"express query subscript", "server/proxy.js", "const r = await fetch(req.query['url']);\n"},
		{"express body target", "server/proxy.js", "await axios.get(req.body[\"target\"]);\n"},
		{"a suffix after the user's URL", "app/views.py", "requests.get(request.args.get('url') + \"/status\")\n"},
	}
	for _, c := range pos {
		if got := count(c.path, c.src); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
	neg := []struct{ name, path, src string }{
		{"a non-URL key", "app/views.py", "requests.get(request.args.get('page'))\n"},
		{"a path joined to a base", "app/views.py", "requests.get(BASE + request.args.get('page'))\n"},
		{"a URL key joined to a base", "app/views.py", "requests.get(API_BASE + request.args.get('url'))\n"},
		{"servlet non-URL key", "ProxyServlet.java", "String id = request.getParameter(\"id\");\nclient.get().uri(id).retrieve();\n"},
		{"a key that only contains url", "app/views.py", "requests.get(request.args.get('curly'))\n"},
		{"checked against an allowlist", "app/views.py", "url = request.args.get('url')\nif urlparse(url).hostname not in ALLOWED_HOSTS:\n    abort(400)\nrequests.get(url)\n"},
		{"a dict that is not the request", "app/views.py", "requests.get(settings.get('url'))\n"},
	}
	for _, c := range neg {
		if got := count(c.path, c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
}
