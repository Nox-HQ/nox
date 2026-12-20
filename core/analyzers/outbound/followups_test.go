package outbound

import "testing"

// #1368: the #1366 review's follow-ups. Each positive is a user's URL that
// reaches a request; each negative is a guarded or non-URL value.
func TestSSRFRequestAccessorFollowUps(t *testing.T) {
	pos := []struct{ name, path, src string }{
		// 3. more URL-naming keys, and any case
		{"key link", "app/views.py", "requests.get(request.args.get('link'))\n"},
		{"key href", "app/views.py", "requests.get(request.args['href'])\n"},
		{"key src", "app/views.py", "requests.get(request.form.get('src'))\n"},
		{"key source", "app/views.py", "requests.get(request.json['source'])\n"},
		{"key feed", "app/views.py", "requests.get(request.args.get('feed'))\n"},
		{"key image", "app/views.py", "requests.get(request.json.get('image'))\n"},
		{"key proxy", "app/views.py", "requests.get(request.args.get('proxy'))\n"},
		{"key location", "server/proxy.js", "await fetch(req.query['location']);\n"},
		{"key next", "app/views.py", "requests.get(request.GET.get('next'))\n"},
		{"upper-case key", "app/views.py", "requests.get(request.args.get('URL'))\n"},
		{"servlet link", "ProxyServlet.java", "restTemplate.getForObject(request.getParameter(\"link\"), byte[].class);\n"},
		{"a host into a URL", "app/views.py", "requests.get('http://' + request.args.get('host') + '/x')\n"},
		{"a host into an f-string", "app/views.py", "requests.get(f\"http://{request.args.get('host')}/x\")\n"},
		// 4. accessor forms
		{"get_json with arguments", "app/views.py", "requests.get(request.get_json(force=True)['url'])\n"},
		{"a key in a constant", "app/views.py", "KEY = 'url'\nrequests.get(request.args.get(KEY))\n"},
		{"express destructuring", "server/proxy.js", "const { url } = req.query;\nawait fetch(url);\n"},
		{"express destructuring from body", "server/proxy.js", "const { callbackUrl, id } = req.body;\nawait axios.post(callbackUrl, data);\n"},
		// 5. an accessor inside an f-string
		{"accessor in an f-string", "app/views.py", "requests.get(f\"{request.args.get('url')}/health\")\n"},
		// 6. a default
		{"get with a default", "app/views.py", "requests.get(request.args.get(\"url\", DEFAULT_URL))\n"},
		{"get with a literal default", "app/views.py", "requests.get(request.args.get('url', 'https://example.com'))\n"},
	}
	for _, c := range pos {
		if got := count(c.path, c.src); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
	neg := []struct{ name, path, src string }{
		// 1. a prefix check whose literal ends the host with a slash
		{"startswith with the path slash", "app/views.py", "url = request.args.get('url')\nif not url.startswith('https://api.example.com/'):\n    abort(400)\nrequests.get(url)\n"},
		{"js startsWith with the path slash", "server/proxy.js", "const url = req.query['url'];\nif (!url.startsWith('https://api.example.com/')) throw new Error('no');\nawait fetch(url);\n"},
		// 2. an inline getHost inside the guard
		{"inline URI.create(u).getHost()", "ProxyServlet.java", "String u = request.getParameter(\"url\");\nif (!ALLOWED_HOSTS.contains(URI.create(u).getHost())) throw new IllegalArgumentException();\nnew URL(u).openStream();\n"},
		{"the issue's ALLOWED set", "ProxyServlet.java", "String u = request.getParameter(\"url\");\nif (!ALLOWED.contains(URI.create(u).getHost())) throw new IllegalArgumentException();\nnew URL(u).openStream();\n"},
		{"a host read and logged", "ProxyServlet.java", "String u = request.getParameter(\"url\");\nString h = URI.create(u).getHost();\nlog.info(h);\n"},
		// keys that do not name a URL, and look-alikes
		{"key next_page", "app/views.py", "requests.get(BASE + request.args.get('next_page'))\n"},
		{"key hostname joined to a base path", "app/views.py", "requests.get(API_BASE + '/hosts/' + request.args.get('host'))\n"},
		{"destructured from options", "server/proxy.js", "const { url } = options;\nawait fetch(url);\n"},
		{"destructured id from the request", "server/proxy.js", "const { id } = req.params;\nawait fetch(id);\n"},
		{"a path-only f-string", "app/views.py", "requests.get(f\"/proxy/{request.args.get('url')}\")\n"},
		{"an f-string with the user's value in the path", "app/views.py", "requests.get(f\"{API_BASE}/items/{request.args.get('url')}\")\n"},
	}
	for _, c := range neg {
		if got := count(c.path, c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
	// A prefix with no slash after the host lets https://api.example.com.evil
	// through: it is not a guard.
	if got := count("app/views.py", "url = request.args.get('url')\nif not url.startswith('https://api.example.com'):\n    abort(400)\nrequests.get(url)\n"); got != 1 {
		t.Errorf("startswith without the slash: %d findings, want 1", got)
	}
}
