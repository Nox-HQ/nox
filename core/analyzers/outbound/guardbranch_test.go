package outbound

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A check in an if decides the request only when the request stands in one of
// its branches, or one of them always leaves (#1379).
func TestSSRFGuardBranches(t *testing.T) {
	py := func(body string) string {
		return "def go(cache, strict):\n    url = request.args.get('url')\n" + body
	}
	js := func(body string) string {
		return "app.get('/', async (req, res) => {\n  const { url } = req.query;\n" + body + "});\n"
	}
	for _, tc := range []struct {
		name, path, src string
		reported        bool
	}{
		// The exit belongs to something else.
		{"py log only, then an unrelated exit", "a.py", py("    if is_private(url):\n        log.warn('private')\n    if cache.hit(url):\n        return cache.get(url)\n    return requests.get(url)\n"), true},
		{"py exit under a condition", "a.py", py("    if is_private(url):\n        if strict:\n            abort(400)\n    return requests.get(url)\n"), true},
		{"py exit under a condition on one line", "a.py", py("    if is_private(url):\n        if strict: abort(400)\n    return requests.get(url)\n"), true},
		{"py exit in an elif", "a.py", py("    if is_private(url):\n        log.warn('p')\n    elif strict:\n        return None\n    return requests.get(url)\n"), true},
		{"py exit in the else of another if", "a.py", py("    if strict:\n        if is_private(url):\n            log.warn('p')\n    else:\n        return None\n    return requests.get(url)\n"), true},
		{"py exit in the else of another if, on its line", "a.py", py("    if strict:\n        if is_private(url): log.warn(url)\n    else: return None\n    return requests.get(url)\n"), true},
		{"js log only, then an unrelated exit", "a.js", js("  if (isPrivate(url)) {\n    log(url);\n  }\n  if (cache.has(url)) return res.send(cache.get(url));\n  await fetch(url);\n"), true},
		{"js exit under a condition", "a.js", js("  if (isPrivate(url)) {\n    if (strict) return res.sendStatus(400);\n  }\n  await fetch(url);\n"), true},
		{"js exit under a condition on the next line", "a.js", js("  if (isPrivate(url)) {\n    if (strict)\n      return res.sendStatus(400);\n  }\n  await fetch(url);\n"), true},
		{"js exit in a callback", "a.js", js("  if (isPrivate(url)) {\n    audit(url, () => { return 1; });\n  }\n  await fetch(url);\n"), true},
		{"js exit in the else of another if", "a.js", js("  if (strict) {\n    if (isPrivate(url)) {\n      log(url);\n    }\n  } else {\n    return;\n  }\n  await fetch(url);\n"), true},
		{"js exit in an else if", "a.js", js("  if (isPrivate(url)) {\n    log(url);\n  } else if (strict) {\n    return;\n  }\n  await fetch(url);\n"), true},
		{"js request in the outer else, on one line", "a.js", js("  if (strict) { if (isPrivate(url)) { log(url); } } else { await fetch(url); }\n"), true},
		{"js exit in the outer else, on one line", "a.js", js("  if (strict) { if (isPrivate(url)) log(url); } else { return; }\n  await fetch(url);\n"), true},
		{"js log only without braces", "a.js", js("  if (isPrivate(url)) log(url);\n  if (strict) return;\n  await fetch(url);\n"), true},
		{"py exit after an and", "a.py", py("    if is_private(url):\n        audit(url)\n        strict and abort(400)\n    return requests.get(url)\n"), true},
		// The guard's own branch leaves.
		{"py exit", "a.py", py("    if is_private(url):\n        log.warn('p')\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py exit on one line", "a.py", py("    if is_private(url): abort(400)\n    return requests.get(url)\n"), false},
		{"py a set in the condition", "a.py", py("    if is_private(url) or urlparse(url).hostname not in {'a.example', 'b.example'}:\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py a dict in the condition", "a.py", py("    if is_private(url) or urlparse(url).hostname not in {'a.example': 1}:\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py a set and more in the condition", "a.py", py("    if is_private(url) or urlparse(url).hostname not in {'a.example'} and strict:\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py a set on one line", "a.py", py("    if is_private(url) or urlparse(url).hostname not in {'a.example'}: abort(400)\n    return requests.get(url)\n"), false},
		{"py a set over lines", "a.py", py("    if is_private(url) or urlparse(url).hostname not in {\n        'a.example',\n        'b.example',\n    }:\n        abort(400)\n    return requests.get(url)\n"), false},
		{"py a set, request in the branch", "a.py", py("    if validate_url(url) and urlparse(url).hostname in {'a.example'}:\n        log.info('ok')\n        requests.get(url)\n"), false},
		{"py a set, log only", "a.py", py("    if is_private(url) or urlparse(url).hostname not in {'a.example'}:\n        log.warn('p')\n    if strict:\n        return None\n    return requests.get(url)\n"), true},
		{"py a set, exit under a condition", "a.py", py("    if is_private(url) or urlparse(url).hostname not in {'a.example'}:\n        if strict:\n            abort(400)\n    return requests.get(url)\n"), true},
		{"py exit after a condition over lines", "a.py", py("    if (strict or\n            is_private(url)):\n        raise ValueError('p')\n    return requests.get(url)\n"), false},
		{"py condition grouped in part", "a.py", py("    if (is_private(url)) or strict:\n        return None\n    return requests.get(url)\n"), false},
		{"py one result or the other", "a.py", py("    if is_private(url):\n        return a if strict else b\n    return requests.get(url)\n"), false},
		{"py blank line and comment first", "a.py", py("    if is_private(url):\n\n        # no\n        return None\n    return requests.get(url)\n"), false},
		{"js nested block, then the exit", "a.js", js("  if (isPrivate(url)) {\n    if (strict) { log(url); }\n    return;\n  }\n  await fetch(url);\n"), false},
		{"py exit in the else", "a.py", py("    if validate_url(url):\n        log.info('ok')\n    else:\n        return None\n    return requests.get(url)\n"), false},
		{"py exit in the else after an elif", "a.py", py("    if validate_url(url):\n        log.info('ok')\n    elif strict:\n        log.info('strict')\n    else:\n        return None\n    return requests.get(url)\n"), false},
		{"py exit after a nested if", "a.py", py("    if is_private(url):\n        if strict:\n            log.warn('p')\n        return None\n    return requests.get(url)\n"), false},
		{"js exit", "a.js", js("  if (isPrivate(url)) {\n    res.status(400).json({ error: 'no' });\n    return;\n  }\n  await fetch(url);\n"), false},
		{"js exit without braces", "a.js", js("  if (isPrivate(url)) return res.sendStatus(400);\n  await fetch(url);\n"), false},
		{"js exit on the next line", "a.js", js("  if (isPrivate(url))\n    throw new Error('no');\n  await fetch(url);\n"), false},
		{"js exit in the else", "a.js", js("  if (validateUrl(url)) {\n    log(url);\n  } else {\n    return;\n  }\n  await fetch(url);\n"), false},
		{"js an object in the condition", "a.js", js("  if (!validateUrl(url, { strict: true })) {\n    return;\n  }\n  await fetch(url);\n"), false},
		{"js exit in the else, without braces", "a.js", js("  if (validateUrl(url)) log(url); else return;\n  await fetch(url);\n"), false},
		{"js process exit", "a.js", js("  if (isPrivate(url)) {\n    process.exit(1);\n  }\n  await fetch(url);\n"), false},
		{"js exit in the else after an else if", "a.js", js("  if (validateUrl(url)) {\n    log(url);\n  } else if (strict) {\n    log(url);\n  } else {\n    return;\n  }\n  await fetch(url);\n"), false},
		{"js a choice in the condition", "a.js", js("  if (isPrivate(url, strict ? 1 : 2)) {\n    return;\n  }\n  await fetch(url);\n"), false},
		{"js first statement on the condition's line", "a.js", js("  if (isPrivate(url)) { log(url);\n    return;\n  }\n  await fetch(url);\n"), false},
		{"js brace on its own line", "a.js", js("  if (isPrivate(url))\n  {\n    return;\n  }\n  await fetch(url);\n"), false},
		// The request stands in a branch.
		{"py in the branch", "a.py", py("    if validate_url(url):\n        log.info('ok')\n        if strict:\n            requests.get(url)\n"), false},
		{"py on the condition's line", "a.py", py("    if validate_url(url): requests.get(url)\n"), false},
		{"js in the branch, below a statement", "a.js", js("  if (validateUrl(url)) {\n    log(url);\n    if (strict) {\n      await fetch(url);\n    }\n  }\n"), false},
		{"js in the branch on one line", "a.js", js("  if (validateUrl(url)) fetch(url);\n"), false},
		{"js in the branch right after the condition", "a.js", js("  if (validateUrl(url))fetch(url);\n"), false},
		{"js in the branch right after its brace", "a.js", js("  if (validateUrl(url)) {fetch(url);}\n"), false},
		{"js in the else on one line", "a.js", js("  if (isPrivate(url)) { log(url); } else { await fetch(url); }\n"), false},
		{"js in the else", "a.js", js("  if (isPrivate(url)) {\n    log(url);\n  } else {\n    await fetch(url);\n  }\n"), false},
		// The host headers.
		{"js forwarded host by key", "a.js", "app.get('/', async (req, res) => {\n  await fetch(`https://${req.headers['x-forwarded-host']}/x`);\n});\n", true},
		{"js host by key", "a.js", "app.get('/', async (req, res) => {\n  await fetch('https://' + req.headers['host'] + '/x');\n});\n", true},
		{"js another header by key", "a.js", "app.get('/', async (req, res) => {\n  await fetch(`https://${req.headers['x-request-id']}/x`);\n});\n", false},
		{"py get_host", "a.py", "def go(request):\n    return requests.get(f'https://{request.get_host()}/x')\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src))
			if (len(got) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v\n%s", len(got) > 0, tc.reported, tc.src)
			}
		})
	}
}
