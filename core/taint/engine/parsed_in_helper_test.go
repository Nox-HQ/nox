package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// An address that a function parses out of its parameter is still that of the caller, as
// with new URL(link) (#1614).
func TestAnAddressParsedInAFunctionIsHandedOn(t *testing.T) {
	js := func(body string) string {
		return "function load(link) {\n  " + body + "\n}\napp.post('/a', (req) => { load(req.body.link) })\n"
	}
	py := func(body string) string {
		return "import requests\nfrom urllib.parse import urlparse, urlsplit, urlunparse\nfrom flask import request\ndef load(link):\n    " + body + "\n\ndef show():\n    load(request.args['link'])\n"
	}
	for _, c := range []struct {
		name, file, src string
		reported        bool
	}{
		{"new URL", "a.js", js("const u = new URL(link)\n  fetch(u.href)"), true},
		{"URL.parse", "a.js", js("const u = URL.parse(link)\n  fetch(u.href)"), true},
		{"URL.parse as a whole", "a.js", js("const u = URL.parse(link)\n  fetch(u)"), true},
		{"url.parse", "a.js", "const url = require('url')\n" + js("const u = url.parse(link)\n  fetch(u.href)"), true},
		{"urlparse", "a.py", py("p = urlparse(link)\n    requests.get(p.geturl())"), true},
		{"urlsplit", "a.py", py("p = urlsplit(link)\n    requests.get(p.geturl())"), true},
		{"urlparse in one", "a.py", py("requests.get(urlparse(link).geturl())"), true},
		{"of a module", "a.py", "import urllib.parse\n" + py("p = urllib.parse.urlparse(link)\n    requests.get(p.geturl())"), true},

		{"what a function returns, in new URL", "a.js", "function link() {\n  return process.argv[2]\n}\napp.post('/a', () => {\n  fetch(new URL(link()))\n})\n", true},
		{"what a function returns, in URL.parse", "a.js", "function link() {\n  return process.argv[2]\n}\napp.post('/a', () => {\n  fetch(URL.parse(link()))\n})\n", true},
		{"what it returns, in another parse", "a.js", "function link() {\n  return process.argv[2]\n}\napp.post('/a', () => {\n  fetch(tools.parse(link()))\n})\n", false},
		{"new URL beside another call", "a.js", js("const u = new URL(link).href + suffix()\n  fetch(u)"), true},
		{"URL.parse beside another call", "a.js", js("const u = URL.parse(link).href + suffix()\n  fetch(u)"), true},
		{"another parse beside another call", "a.js", js("const u = tools.parse(link).href + suffix()\n  fetch(u)"), false},

		{"a fixed address", "a.js", strings.Replace(js("const u = URL.parse(link)\n  fetch(u.href)"), "req.body.link", "'https://a.example/'", 1), false},
		{"a fixed address in Python", "a.py", strings.Replace(py("p = urlparse(link)\n    requests.get(p.geturl())"), "request.args['link']", "'https://a.example/'", 1), false},
		{"a checked host", "a.js", js("const u = URL.parse(link)\n  if (u.hostname !== 'a.example') return\n  fetch(u.href)"), false},
		{"a checked host in Python", "a.py", py("p = urlparse(link)\n    if p.hostname != 'a.example':\n        return\n    requests.get(p.geturl())"), false},
		{"only its path", "a.js", js("const u = URL.parse(link)\n  fetch('https://a.example/' + u.pathname)"), false},
		{"its path as with new URL", "a.js", js("const u = new URL(link)\n  fetch('https://a.example' + u.pathname)"), true},
		{"only its path in Python", "a.py", py("p = urlparse(link)\n    requests.get('https://a.example/' + p.path)"), false},
		{"a path that goes on in the host", "a.py", py("p = urlparse(link)\n    requests.get('https://a.example' + p.path)"), true}, // .evil.com
		{"only its path in a text", "a.py", py("p = urlparse(link)\n    requests.get(f'https://a.example/{p.path}')"), false},
		{"the parse of something else", "a.js", js("const u = tools.parse(link)\n  fetch(u)"), false},
	} {
		lang := lexctx.LangPython
		if strings.HasSuffix(c.file, ".js") {
			lang = lexctx.LangJavaScript
		}
		got := slices.ContainsFunc(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(c.file, lang, []byte(c.src))), func(f taint.Flow) bool {
			return f.Sink.RuleID == "TAINT-006"
		})
		if got != c.reported {
			t.Errorf("%s: reported %v, want %v\n%s", c.name, got, c.reported, c.src)
		}
	}
}
