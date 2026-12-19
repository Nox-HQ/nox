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
