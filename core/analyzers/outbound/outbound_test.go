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
		{"allowlist checked", "server/a.ts", "if (!ALLOWED_HOSTS.includes(new URL(webhook.url).host)) throw err;\nawait fetch(webhook.url);\n"},
		{"private address checked", "app/hooks.py", "if is_private(hook.url):\n    raise ValueError()\nrequests.post(hook.url)\n"},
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
