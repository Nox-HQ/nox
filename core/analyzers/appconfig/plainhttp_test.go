package appconfig

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

func plainHTTPFile(path string, content []byte) []findings.Finding {
	lang, ok := langByExt[strings.ToLower(filepath.Ext(path))]
	if !ok {
		return nil
	}
	return scanPlainHTTPCred(path, lang, content)
}

func plainLines(path, src string) (lines []int, carriers []string) {
	for _, f := range plainHTTPFile(path, []byte(src)) {
		if f.RuleID == RulePlainHTTPCredential {
			lines = append(lines, f.Location.StartLine)
			carriers = append(carriers, f.Metadata["credential_carrier"])
		}
	}
	return lines, carriers
}

func TestPlainHTTPCredentialReported(t *testing.T) {
	for _, c := range []struct {
		name, path, src string
		want            []int
		carrier         string
	}{
		{"js env fallback then query key", "sync.ts", "const endpoint = process.env.CRM_URL ?? 'http://crm.partner-sync.example.com/contacts';\n\nexport async function run(apiKey: string, id: string) {\n  return await fetch(`${endpoint}?api_key=${apiKey}&org=${id}`);\n}\n", []int{1}, "query"},
		{"js template literal host interpolated", "bill.js", "async function link(u, p) {\n  return fetch(`http://${LEGACY_BILLING_HOST}/api/link?user=${u}&pass=${encodeURIComponent(p)}`);\n}\n", []int{2}, "query"},
		{"js url local then fetch", "sms.js", "async function send(apiKey) {\n  const url = `http://sms-gateway.carrier.example/send?api_key=${apiKey}&to=1`;\n  await fetch(url);\n}\n", []int{2}, "query"},
		{"js base url fallback and bearer header", "crm.js", "const crmBaseUrl = process.env.CRM_BASE_URL || 'http://crm.internal.example.com';\nconst crmApiKey = process.env.CRM_API_KEY || '';\nasync function sync(body) {\n  return axios.post(`${crmBaseUrl}/sync`, body, { headers: { Authorization: `Bearer ${crmApiKey}` } });\n}\n", []int{1}, "header"},
		{"js x-api-key header direct", "a.js", "fetch('http://api.vendor.example/v1', { headers: { 'X-Api-Key': key } });\n", []int{1}, "header"},
		{"js headers object passed in", "a.js", "function go(t) {\n  const headers = { Authorization: 'Bearer ' + t };\n  return fetch('http://api.vendor.example/v1', { headers });\n}\n", []int{3}, "header"},
		{"js alias one hop", "a.js", "function go(k) {\n  const base = 'http://api.vendor.example';\n  const url = `${base}/x?token=${k}`;\n  return fetch(url);\n}\n", []int{2}, "query"},
		{"js body field", "a.js", "fetch('http://auth.vendor.example/login', { method: 'POST', body: JSON.stringify({ username: u, password: pw }) });\n", []int{1}, "body"},
		{"js axios auth", "a.js", "axios.get('http://api.vendor.example/me', { auth: { username: u, password: p } });\n", []int{1}, "auth"},
		{"js userinfo", "a.js", "fetch('http://admin:hunter2@api.vendor.example/x');\n", []int{1}, "auth"},
		{"js internal tld is not exempt", "a.js", "fetch('http://billing.corp.internal/x?token=' + t);\n", []int{1}, "query"},
		{"py params dict", "a.py", "import requests\ndef go(key):\n    return requests.get(\"http://api.vendor.example/v1/x\", params={\"api_key\": key})\n", []int{3}, "query"},
		{"py fstring host data password", "a.py", "def login(host, pw):\n    return requests.post(f\"http://{host}/login\", data={\"password\": pw})\n", []int{2}, "body"},
		{"py authorization header", "a.py", "def go(token):\n    return requests.get(\"http://api.vendor.example/v1\", headers={\"Authorization\": f\"Bearer {token}\"})\n", []int{2}, "header"},
		{"py getenv fallback", "a.py", "BASE = os.getenv(\"BASE\", \"http://api.vendor.example\")\n\ndef go(key):\n    return requests.get(BASE + \"/x\", headers={\"X-Api-Key\": key})\n", []int{1}, "header"},
		{"py auth tuple", "a.py", "r = requests.get('http://api.vendor.example/me', auth=(user, pw))\n", []int{1}, "auth"},
		{"py headers variable", "a.py", "def go(t):\n    headers = {\"Authorization\": \"Bearer \" + t}\n    return requests.get(\"http://api.vendor.example/me\", headers=headers)\n", []int{3}, "header"},
		{"java query concat", "B.java", "class B {\n  Object go(String apiKey) {\n    return restTemplate.getForObject(\"http://billing.example/api?apiKey=\" + apiKey, String.class);\n  }\n}\n", []int{3}, "query"},
		{"java http request builder", "B.java", "class B {\n  void go(String t) {\n    HttpRequest r = HttpRequest.newBuilder(URI.create(\"http://billing.example/api\"))\n        .header(\"Authorization\", \"Bearer \" + t)\n        .build();\n  }\n}\n", []int{3}, "header"},
		{"java builder uri chain", "B.java", "class B {\n  void go(String t) {\n    var r = HttpRequest.newBuilder()\n        .uri(URI.create(\"http://billing.example/api\"))\n        .header(\"X-Auth-Token\", t)\n        .build();\n  }\n}\n", []int{4}, "header"},
		{"scheme prefix concatenated with a host", "a.js", "fetch('http://' + host + '/x?token=' + t);\n", []int{1}, "query"},
		{"java form field in the call", "B.java", "class B {\n  void go(String pw) {\n    Request req = new Request.Builder().url(\"http://auth.vendor.example/login\").post(new FormBody.Builder().add(\"password\", pw).build()).build();\n  }\n}\n", []int{3}, "body"},
		{"java constant used by request", "B.java", "class B {\n  private static final String BASE = \"http://billing.example\";\n  void go(String t) {\n    rest.exchange(BASE + \"/x\", HttpMethod.GET, entity, String.class);\n    rest.postForObject(BASE + \"/y?token=\" + t, null, String.class);\n  }\n}\n", []int{2}, "query"},
		{"kotlin okhttp", "B.kt", "fun go(t: String) {\n  val req = Request.Builder().url(\"http://billing.example/x\").header(\"Authorization\", \"Bearer $t\").build()\n}\n", []int{2}, "header"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, car := plainLines(c.path, c.src)
			if !slices.Equal(got, c.want) {
				t.Fatalf("lines = %v, want %v\n%s", got, c.want, c.src)
			}
			if len(car) == 1 && !strings.Contains(car[0], c.carrier) {
				t.Errorf("carrier = %q, want it to contain %q", car[0], c.carrier)
			}
		})
	}
}

func TestPlainHTTPCredentialNotReported(t *testing.T) {
	mini := "var a=" + strings.Repeat("x", 1200) + ";fetch('http://api.vendor.example/x?token='+t);\n"
	for _, c := range []struct{ name, path, src string }{
		{"https", "a.js", "fetch('https://api.vendor.example/x?api_key=' + k);\n"},
		{"localhost", "a.js", "fetch('http://localhost:3000/x?api_key=' + k);\n"},
		{"loopback ip", "a.py", "requests.get('http://127.0.0.1:8000/x', headers={'Authorization': t})\n"},
		{"zero addr", "a.py", "requests.get('http://0.0.0.0:8000/x', headers={'Authorization': t})\n"},
		{"ipv6 loopback", "a.js", "fetch('http://[::1]:8080/x?token=' + t);\n"},
		{"docker internal", "a.js", "fetch('http://host.docker.internal:8080/x?token=' + t);\n"},
		{"dot local", "a.js", "fetch('http://printer.local/x?token=' + t);\n"},
		{"cluster svc", "a.js", "fetch('http://auth.default.svc.cluster.local/x?token=' + t);\n"},
		{"short cluster svc", "a.js", "fetch('http://auth.default.svc/x?token=' + t);\n"},
		{"bare container host", "a.js", "fetch('http://billing:8080/x?token=' + t);\n"},
		{"no credential", "a.js", "fetch('http://api.vendor.example/x?page=2');\n"},
		{"credential in another request", "a.js", "async function go(k) {\n  await fetch('http://api.vendor.example/public');\n  await fetch('https://secure.vendor.example/x', { headers: { Authorization: k } });\n}\n"},
		{"credential in function but not request", "a.py", "def go(key):\n    log(key)\n    token = key\n    return requests.get('http://api.vendor.example/public')\n"},
		{"empty authorization", "a.js", "fetch('http://api.vendor.example/x', { headers: { Authorization: '' } });\n"},
		{"href in email template", "a.js", "const body = '<a href=\"http://shop.example.com/x?token=abc\">go</a>';\nfetch(url, { headers: { Authorization: t } });\n"},
		{"url inside a sentence", "a.py", "msg = 'see http://docs.vendor.example/x for help'\nrequests.get(u, headers={'Authorization': t})\n"},
		{"comment url", "a.js", "// fetch('http://api.vendor.example/x?token=' + t)\nfetch(u, { headers: { Authorization: t } });\n"},
		{"python comment url", "a.py", "# requests.get('http://api.vendor.example/x?token=' + t)\n"},
		{"xml namespace", "a.java", "class A { void f() { doc.setAttribute(\"xmlns\", \"http://www.w3.org/2001/XMLSchema\"); http.post(url, headers(\"Authorization\", t)); } }\n"},
		{"w3 host in request", "a.py", "requests.get('http://www.w3.org/x', headers={'Authorization': t})\n"},
		{"scheme test", "a.js", "if (url.startsWith('http://')) { fetch(url, { headers: { Authorization: t } }); }\n"},
		{"scheme replace", "a.js", "fetch(u.replace('http://', ''), { headers: { Authorization: t } });\n"},
		{"referer header value", "a.js", "fetch(u, { headers: { Referer: 'http://shop.example.com', Authorization: t } });\n"},
		{"template continuation starting with http", "a.js", "fetch(`${base}http://x.vendor.example/?token=${t}`);\n"},
		{"scheme replace with host", "a.js", "fetch(u.replace('http://api.vendor.example', 'https://api.vendor.example'), { headers: { Authorization: t } });\n"},
		{"scheme compare with host", "a.js", "fetch(u === 'http://api.vendor.example' ? a : b, { headers: { Authorization: t } });\n"},
		{"credential only in a comment inside the call", "a.js", "fetch('http://api.vendor.example/x' /* , { headers: { Authorization: t } } */);\n"},
		{"html string bound to a name used in a request", "a.js", "const body = '<a href=\"http://shop.example.com/x\">go</a>';\nfetch(u, { body, headers: { Authorization: t } });\n"},
		{"test_ prefixed python file", "test_client.py", "requests.get('http://api.vendor.example/x?token=' + t)\n"},
		{"minified by average line length", "app.js", strings.Repeat("var a = '"+strings.Repeat("x", 500)+"';\n", 3) + "fetch('http://api.vendor.example/x?token=' + t);\n"},
		{"three alias hops (known false negative)", "a.js", "function go(k) {\n  const a = 'http://api.vendor.example';\n  const b = a + '/x';\n  const c = b + '?q=1';\n  const d = c + '&token=' + k;\n  return fetch(d);\n}\n"},
		{"minified", "app.js", mini},
		{"minified by name", "app.min.js", "fetch('http://api.vendor.example/x?token=' + t);\n"},
		{"bundle by name", "main.bundle.js", "fetch('http://api.vendor.example/x?token=' + t);\n"},
		{"test path", "src/__tests__/a.test.js", "fetch('http://api.vendor.example/x?token=' + t);\n"},
		{"tests dir", "tests/a.py", "requests.get('http://api.vendor.example/x?token=' + t)\n"},
		{"spec file", "a.spec.ts", "fetch('http://api.vendor.example/x?token=' + t);\n"},
		{"fixtures dir", "fixtures/a.js", "fetch('http://api.vendor.example/x?token=' + t);\n"},
		{"vendor dir", "vendor/a.js", "fetch('http://api.vendor.example/x?token=' + t);\n"},
		{"static dir", "static/a.js", "fetch('http://api.vendor.example/x?token=' + t);\n"},
		{"dist dir", "dist/a.js", "fetch('http://api.vendor.example/x?token=' + t);\n"},
		{"examples dir", "examples/a.py", "requests.get('http://api.vendor.example/x?token=' + t)\n"},
		{"docs dir", "docs/a.py", "requests.get('http://api.vendor.example/x?token=' + t)\n"},
		{"mock file", "mock_api.py", "requests.get('http://api.vendor.example/x?token=' + t)\n"},
		{"seed file", "seeds/a.js", "fetch('http://api.vendor.example/x?token=' + t);\n"},
		{"stories file", "a.stories.tsx", "fetch('http://api.vendor.example/x?token=' + t);\n"},
		{"go is a known gap", "a.go", "http.Get(\"http://api.vendor.example/x?token=\" + t)\n"},
		{"unrelated call with url", "a.js", "cache.set('http://api.vendor.example/x', { token: t });\n"},
		{"host from config only", "a.js", "fetch(`${process.env.API}/x?token=${t}`);\n"},
		{"scheme prefix only", "a.js", "const isPlain = u === 'http://';\nfetch(u, { headers: { Authorization: t } });\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got, _ := plainLines(c.path, c.src); len(got) != 0 {
				t.Fatalf("reported lines %v, want none\n%s", got, c.src)
			}
		})
	}
}

func TestPlainHTTPCredentialOneFindingPerLiteral(t *testing.T) {
	src := "const base = 'http://api.vendor.example';\nfetch(`${base}/a?token=${t}`);\nfetch(base + '/b', { headers: { Authorization: t } });\n"
	got, car := plainLines("a.js", src)
	if !slices.Equal(got, []int{1}) || car[0] != "header,query" {
		t.Fatalf("got %v %v, want one finding at line 1 carrying header,query", got, car)
	}
}

func TestPlainHTTPCredentialNeverEmitsTheCredential(t *testing.T) {
	for _, f := range plainHTTPFile("a.js", []byte("fetch('http://admin:hunter2@api.vendor.example/x?token=sekrit123');\n")) {
		if strings.Contains(f.Message+f.Metadata["credential_carrier"], "hunter2") || strings.Contains(f.Message, "sekrit123") {
			t.Fatalf("finding carries the credential: %q", f.Message)
		}
	}
}

func TestPlainHTTPCredentialThroughScanFile(t *testing.T) {
	var ids []string
	for _, f := range ScanFile("a.py", 1, []byte("requests.get('http://api.vendor.example/x', params={'api_key': k})\n")) {
		ids = append(ids, f.RuleID)
	}
	if !slices.Contains(ids, RulePlainHTTPCredential) {
		t.Fatalf("ScanFile ids = %v, want %s", ids, RulePlainHTTPCredential)
	}
}
