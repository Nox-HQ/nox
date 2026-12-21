package outbound

import "testing"

// #1373: a guard counts only when its failing branch exits before the
// request, or the request is inside the branch the check allows; and three
// more ways the user's host reaches a request.
func TestSSRFGuardsThatExitAndHostForms(t *testing.T) {
	pos := []struct{ name, path, src string }{
		// 1. a check whose branch only logs
		{"prefix check that only logs", "app/views.py", "url = request.args.get('url')\nif not url.startswith('https://api.example.com/'):\n    log.warning('x')\nrequests.get(url)\n"},
		{"allowlist that only logs", "app/views.py", "url = request.args.get('url')\nif urlparse(url).hostname not in ALLOWED_HOSTS:\n    log.warning('x')\nrequests.get(url)\n"},
		{"validator that only logs", "app/views.py", "url = request.args.get('url')\nif not validate_url(url):\n    logger.info('bad url')\nrequests.get(url)\n"},
		{"js check that only logs", "server/proxy.js", "const url = req.query['url'];\nif (!isSafeUrl(url)) { console.warn('x'); }\nawait fetch(url);\n"},
		{"java check that only logs", "ProxyServlet.java", "String u = request.getParameter(\"url\");\nif (!ALLOWED_HOSTS.contains(URI.create(u).getHost())) { log.warn(\"x\"); }\nnew URL(u).openStream();\n"},
		{"js one-line check, request indented after it", "server/proxy.js", "const url = req.query['url'];\nif (!isSafeUrl(url)) console.warn('x')\n    await fetch(url);\n"},
		{"js check that logs, request in a later block", "server/proxy.js", "const url = req.query['url'];\nif (!isSafeUrl(url)) console.warn('x');\nif (retry) {\n  await fetch(url);\n}\n"},
		// 2. a scheme prefix before a local
		{"java scheme before a local", "ProxyServlet.java", "String h = request.getParameter(\"host\");\nnew URL(\"http://\" + h + \"/\").openStream();\n"},
		{"python scheme before a local", "app/views.py", "h = request.args.get('host')\nrequests.get('http://' + h + '/x')\n"},
		// 3. a destructured name inside a template
		{"express template host", "server/proxy.js", "const { host } = req.params;\nawait fetch(`http://${host}/x`);\n"},
		{"python f-string local", "app/views.py", "h = request.args.get('host')\nrequests.get(f\"http://{h}/x\")\n"},
		// 4. the Host header
		{"flask Host header in an f-string", "app/views.py", "requests.get(f\"https://{request.headers.get('Host')}/api\")\n"},
		{"flask Host header subscript", "app/views.py", "requests.get('https://' + request.headers['Host'] + '/api')\n"},
		{"express host header", "server/proxy.js", "await fetch(`https://${req.headers.host}/api`);\n"},
		{"servlet Host header", "ProxyServlet.java", "new URL(\"https://\" + request.getHeader(\"Host\") + \"/api\").openStream();\n"},
	}
	for _, c := range pos {
		if got := count(c.path, c.src); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
	neg := []struct{ name, path, src string }{
		// guards that exit, or that hold the request inside
		{"prefix check that aborts", "app/views.py", "url = request.args.get('url')\nif not url.startswith('https://api.example.com/'):\n    abort(400)\nrequests.get(url)\n"},
		{"allowlist that raises", "app/views.py", "url = request.args.get('url')\nif urlparse(url).hostname not in ALLOWED_HOSTS:\n    raise ValueError('host')\nrequests.get(url)\n"},
		{"validator that returns", "app/views.py", "url = request.args.get('url')\nif not validate_url(url):\n    return 'bad', 400\nrequests.get(url)\n"},
		{"request inside the allowed branch", "app/views.py", "url = request.args.get('url')\nif validate_url(url):\n    requests.get(url)\n"},
		{"request inside, inline", "app/views.py", "url = request.args.get('url')\nif validate_url(url): requests.get(url)\n"},
		{"js check that returns", "server/proxy.js", "const url = req.query['url'];\nif (!isSafeUrl(url)) { return res.status(400).end(); }\nawait fetch(url);\n"},
		{"js check that throws without braces", "server/proxy.js", "const url = req.query['url'];\nif (!isSafeUrl(url)) throw new Error('no');\nawait fetch(url);\n"},
		{"js request inside the allowed block", "server/proxy.js", "const url = req.query['url'];\nif (isSafeUrl(url)) {\n  await fetch(url);\n}\n"},
		{"java check that throws", "ProxyServlet.java", "String u = request.getParameter(\"url\");\nif (!ALLOWED_HOSTS.contains(URI.create(u).getHost())) { throw new IllegalArgumentException(); }\nnew URL(u).openStream();\n"},
		{"a non-request header", "app/views.py", "requests.get(f\"https://{request.headers.get('X-Trace')}/api\")\n"},
		{"a configured host in a template", "server/proxy.js", "const { host } = config;\nawait fetch(`http://${host}/x`);\n"},
	}
	for _, c := range neg {
		if got := count(c.path, c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
}
