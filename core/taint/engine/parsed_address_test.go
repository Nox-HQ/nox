package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// The host of a variable says something only if every value it can have is new URL(…): an
// object of the caller's own may name an allowed host beside any other address.
func TestAddressIsAlwaysParsed(t *testing.T) {
	const (
		set   = "const HOSTS = new Set(['a.example'])\n"
		check = "  if (!HOSTS.has(u.hostname)) return\n"
		call  = "app.post('/x', (req) => load(req.body.link))\n"
	)
	for _, c := range []struct {
		name, src string
		reported  bool
	}{
		{"declared", "function load(l) {\n  const u = new URL(l)\n" + check + "  fetch(u.href)\n}\n" + call, false},
		{"declared, then set", "function load(l) {\n  let u\n  try { u = new URL(l) } catch (e) { return }\n" + check + "  fetch(u.href)\n}\n" + call, false},
		{"one of two addresses", "function load(l) {\n  let u = new URL(l)\n  if (u.port) {\n    u = new URL(l, 'https://a.example')\n  }\n" + check + "  fetch(u.href)\n}\n" + call, false},
		{"with a type", "function load(l: string) {\n  const u: URL = new URL(l);\n" + check + "  fetch(u.href)\n}\n" + call, false},
		{"asked before", "function load(l) {\n  const u = URL.parse(l)\n  if (!u) return\n  log(u.port)\n" + check + "  fetch(u.href)\n}\n" + call, false},
		{"another function's parameter", "function load(l) {\n  const u = new URL(l)\n" + check + "  fetch(u.href)\n}\nconst ids = (users) => users.map(u => u.id)\nfunction other(u) { u = 1 }\n" + call, false},
		{"handed to a callback behind it", "function load(l) {\n  const u = new URL(l)\n" + check + "  fetch(u.href)\n  if (u) {\n    log(u, () => u.port)\n  }\n}\n" + call, false},

		{"a parameter, parsed if it is text", "function load(u) {\n  if (typeof u === 'string') u = new URL(u)\n" + check + "  fetch(u.href)\n}\n" + call, true},
		{"in a block", "function load(u) {\n  if (typeof u === 'string') {\n    u = new URL(u)\n  }\n" + check + "  fetch(u.href)\n}\n" + call, true},
		{"with var", "function load(u) {\n  if (typeof u === 'string') var u = new URL(u)\n" + check + "  fetch(u.href)\n}\n" + call, true},
		{"with var, a line below", "function load(u) {\n  if (typeof u === 'string')\n    var u = new URL(u)\n" + check + "  fetch(u.href)\n}\n" + call, true},
		{"with a default", "function load(u = new URL('https://a.example')) {\n" + check + "  fetch(u.href)\n}\n" + call, true},
		{"an arrow function", "const load = (u) => {\n  if (!u.href) u = new URL(u)\n" + check + "  fetch(u.href)\n}\n" + call, true},
		{"without parentheses", "const load = u => {\n  if (!u.href) u = new URL(u)\n" + check + "  fetch(u.href)\n}\n" + call, true},
		{"taken out of an object", "app.post('/x', (req) => {\n  let { u } = req.body\n  if (!u.href) u = new URL(u)\n" + check + "  fetch(u.href)\n})\n", true},
		{"with a default in it", "app.post('/x', (req) => {\n  let { u = new URL('https://a.example') } = req.body\n  if (!u.href) u = new URL(u)\n" + check + "  fetch(u.href)\n})\n", true},
		{"out of a list", "app.post('/x', (req) => {\n  let [u] = req.body.links\n  if (!u.href) u = new URL(u)\n" + check + "  fetch(u.href)\n})\n", true},
		{"a loop variable", "app.post('/x', (req) => {\n  for (let u of req.body.links) {\n    if (!u.href) {\n      u = new URL(req.body.link)\n    }\n  " + check + "    fetch(u.href)\n  }\n})\n", true},
		{"a value of the file", "let u\napp.use((req) => { u = req.body })\napp.post('/x', (req) => {\n  if (req.body.link) u = new URL(req.body.link)\n" + check + "  fetch(u.href)\n})\n", true},
		{"named in no declaration", "app.post('/x', (req) => {\n  if (req.body.link) u = new URL(req.body.link)\n" + check + "  fetch(u.href)\n})\n", true},

		{"set by a function above it", "app.post('/x', (req) => {\n  const swap = () => { u = req.body }\n  let u = new URL(req.body.link)\n  swap()\n" + check + "  fetch(u.href)\n})\n", true},
		{"by one above it, out of an object", "app.post('/x', (req) => {\n  const swap = () => { ({ u } = req.body) }\n  let u = new URL(req.body.link)\n  swap()\n" + check + "  fetch(u.href)\n})\n", true},
		{"by one below the check", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  swap()\n" + check + "  fetch(u.href)\n  function swap() { u = req.body }\n})\n", true},
		{"by one between", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  const swap = () => { u = req.body }\n  swap()\n" + check + "  fetch(u.href)\n})\n", true},
		{"asked by a function above it", "app.post('/x', (req) => {\n  const port = () => u.port\n  const u = new URL(req.body.link)\n" + check + "  fetch(u.href)\n})\n", false},
		{"hidden by a parameter", "const u = new URL(BASE)\napp.post('/x', (req) => {\n  const go = (u) => {\n    if (!u.href) u = new URL(req.body.link)\n  " + check + "    fetch(u.href)\n  }\n  go(req.body)\n})\n", true},
		{"hidden by a parameter with a default", "const u = new URL(BASE)\napp.post('/x', (req) => {\n  const go = (u = new URL(BASE)) => {\n    if (!u.href) u = new URL(req.body.link)\n  " + check + "    fetch(u.href)\n  }\n  go(req.body)\n})\n", true},
		{"a parameter of that name behind it", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  req.body.links.forEach(u => fetch(u))\n})\n", true},
		{"and in parentheses", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  req.body.links.forEach((u, i) => fetch(u))\n})\n", true},
		{"and of a function", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  req.body.links.forEach(function (u) { fetch(u) })\n})\n", true},
		{"set again in a loop", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  while (u) {\n  " + check + "    fetch(u.href)\n    u = req.body.next\n  }\n})\n", true},
		{"set in a loop out of an object", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  while (u) {\n  " + check + "    fetch(u.href);\n    ({ next: u } = req.body)\n  }\n})\n", true},
		{"set only if it is empty", "app.post('/x', (req) => {\n  let u = URL.parse(req.body.link)\n  u ??= req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"an address or else", "app.post('/x', (req) => {\n  const u = URL.parse(req.body.link) || req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"or else in the next line", "app.post('/x', (req) => {\n  const u = URL.parse(req.body.link)\n    || req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"a URL of its own", "class URL { constructor(o) { return o } }\napp.post('/x', (req) => {\n  const u = new URL(req.body)\n" + check + "  fetch(u.href)\n})\n", true},
		{"another text, parsed only sometimes", "app.post('/x', (req) => {\n  const b = req.body.b\n  let u = new URL(req.body.a)\n  if (b) {\n    u = new URL(b)\n  }\n" + check + "  fetch(b)\n})\n", true},
		{"another text by then", "app.post('/x', (req) => {\n  let l = req.body.a\n  const u = new URL(l)\n  l = req.body.b\n" + check + "  fetch(l)\n})\n", true},
	} {
		file := "a.js"
		if strings.Contains(c.src, "l: string") {
			file = "a.ts"
		}
		if got := ssrfLines(t, file, lexctx.LangJavaScript, set+c.src); (len(got) > 0) != c.reported {
			t.Errorf("%s: reported on %v, want reported %v\n%s", c.name, got, c.reported, set+c.src)
		}
	}
}

func TestParsedAddressesAreLinear(t *testing.T) {
	for _, line := range []string{"  if (!HOSTS.has(u.hostname)) return\n", "  { ({ a: [u.b] })\n", "  u = new URL(l)\n"} {
		testenv.Linear(t, 300, func(n int) func() {
			src := []byte("const HOSTS = new Set(['a.example'])\nfunction load(l) {\n  let u = new URL(l)\n" + strings.Repeat(line, n) +
				"  if (!HOSTS.has(u.hostname)) return\n  fetch(u)\n}\n")
			return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
		})
	}
}
