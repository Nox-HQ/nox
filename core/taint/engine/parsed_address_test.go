package engine

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// jsCheck is a check with its branch. What stays silent has to be reported without it.
var jsCheck = regexp.MustCompile(`(?m)^ *if \(.*u\.hostname.*\) return\n`)

// The host of a variable says something only if every value it can have is new URL(…): an
// object of the caller's own may name an allowed host beside any other address.
func TestAddressIsAlwaysParsed(t *testing.T) {
	const (
		set   = "const HOSTS = new Set(['a.example'])\n"
		check = "  if (!HOSTS.has(u.hostname)) return\n"
		call  = "app.post('/x', (req) => load(req.body.link))\n"
	)
	far := strings.Repeat("why ", 20)
	for _, c := range []struct {
		name, src string
		reported  bool
	}{
		{"declared", "function load(l) {\n  const u = new URL(l)\n" + check + "  fetch(u.href)\n}\n" + call, false},
		{"declared, then set", "function load(l) {\n  let u\n  try { u = new URL(l) } catch (e) { return }\n" + check + "  fetch(u.href)\n}\n" + call, false},
		{"one of two addresses", "function load(l) {\n  let u = new URL(l)\n  if (u.port) {\n    u = new URL(l, 'https://a.example')\n  }\n" + check + "  fetch(u.href)\n}\n" + call, false},
		{"with a type", "function load(l: string) {\n  const u: URL = new URL(l);\n" + check + "  fetch(u.href)\n}\n" + call, false},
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
		{"set again in a loop", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  for (;;) {\n  " + check + "    fetch(u.href)\n    u = req.body.next\n  }\n})\n", true},
		{"set in a loop out of an object", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  for (;;) {\n  " + check + "    fetch(u.href);\n    ({ next: u } = req.body)\n  }\n})\n", true},
		{"set only if it is empty", "app.post('/x', (req) => {\n  let u = URL.parse(req.body.link)\n  u ??= req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"an address or else", "app.post('/x', (req) => {\n  const u = URL.parse(req.body.link) || req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"or else in the next line", "app.post('/x', (req) => {\n  const u = URL.parse(req.body.link)\n    || req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"another host after the check", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  u.hostname = req.body.host\n  fetch(u.href)\n})\n", true},
		{"by its name", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  u['host'] = req.body.host\n  fetch(u.href)\n})\n", true},
		{"by a copy", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  Object.assign(u, req.body)\n  fetch(u.href)\n})\n", true},
		{"another path after the check", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  u.pathname = '/v2'\n  fetch(u.href)\n})\n", false},
		{"another host by a helper", "function set(u, h) {\n  u.host = h\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  set(u, req.body.host)\n  fetch(u.href)\n})\n", true},
		{"by a helper below, by a copy", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  set(u, req.body)\n  fetch(u.href)\n})\nfunction set(u, o) {\n  Object.assign(u, o)\n}\n", true},
		{"another path by a helper", "function set(u, p) {\n  u.pathname = p\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  set(u, '/v2')\n  fetch(u.href)\n})\n", false},
		{"set again behind a comment", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  for (;;) {\n  " + check + "    fetch(u.href)\n    u /* " + far + " */ = req.body.next\n  }\n})\n", true},
		{"out of an object, behind a comment", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  for (;;) {\n  " + check + "    fetch(u.href);\n    ({ u } /* " + far + " */ = req.body)\n  }\n})\n", true},
		{"with a default behind a comment", "app.post('/x', (req) => {\n  const u = new URL(BASE)\n  const go = (/* " + far + " */{ u = new URL(BASE) }) => {\n    if (!u.href) u = new URL(req.body.link)\n  " + check + "    fetch(u.href)\n  }\n  go(req.body)\n})\n", true},
		{"of a generic type", "app.post('/x', (req: Request) => {\n  const u: Partial<URL> = req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"of a type in braces", "app.post('/x', (req: Request) => {\n  let u: { hostname: string } = req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"of two types", "app.post('/x', (req: Request) => {\n  let u: URL & Extra = req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"of a function type", "app.post('/x', (req: Request) => {\n  let u: () => URL = req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"of a very long type", "app.post('/x', (req: Request) => {\n  let u: " + strings.Repeat("Abcdefgh | ", 30) + "URL = req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"of a type, set below", "app.post('/x', (req: Request) => {\n  let u: URL | null\n  u = new URL(req.body.link)\n" + check + "  fetch(u.href)\n})\n", false},
		{"its parts in a loop", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  for (const [k, v] of u.searchParams) {\n    log(k)\n  }\n  fetch(u.href)\n})\n", false},
		{"one of two calls", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  const r = ok ? log(u) : null\n  fetch(u.href)\n})\n", false},
		{"a key of another", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  cache[u] = 1\n  fetch(u.href)\n})\n", false},
		{"in a list", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  const all = [u, 1]\n  fetch(u.href)\n})\n", false},
		{"in an object", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  const o = { url: u }\n  fetch(u.href)\n})\n", false},
		{"its part as a default", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  const f = (a = u.port) => a\n  fetch(u.href)\n})\n", false},
		{"a parameter with a type behind it", "app.post('/x', (req: Request) => {\n  const u = new URL(req.body.link)\n" + check + "  const go = (u: string): Promise<Response> => fetch(u)\n  go(req.body.other)\n})\n", true},
		{"out of a list, behind a condition", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  for (;;) {\n  " + check + "    fetch(u.href)\n    if (more) [u] = req.body.links\n  }\n})\n", true},
		{"or else", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  for (;;) {\n  " + check + "    fetch(u.href)\n    if (more) log(1); else [u] = req.body.links\n  }\n})\n", true},
		{"in a loop of one", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  for (;;) {\n  " + check + "    fetch(u.href)\n    do [u] = req.body.links; while (more)\n  }\n})\n", true},
		{"for each", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  for (;;) {\n  " + check + "    fetch(u.href)\n    for (const l of links) [u] = l\n  }\n})\n", true},
		{"behind a list", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  for (;;) {\n  " + check + "    fetch(u.href)\n    more = [1]; [u] = req.body.links\n  }\n})\n", true},
		{"asked beside another", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  if (!u || disabled) return;\n" + check + "  fetch(u.href)\n})\n", false},
		{"and the other way round", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  if (disabled || !u) return;\n" + check + "  fetch(u.href)\n})\n", false},
		{"asked first", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  if (u && debug) log(1)\n" + check + "  fetch(u.href)\n})\n", false},
		{"given in a question", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  if (u &&= req.body.other) log(1)\n" + check + "  fetch(u.href)\n})\n", true},
		{"a URL of its own", "class URL { constructor(o) { return o } }\napp.post('/x', (req) => {\n  const u = new URL(req.body)\n" + check + "  fetch(u.href)\n})\n", true},
		{"another text, parsed only sometimes", "app.post('/x', (req) => {\n  const b = req.body.b\n  let u = new URL(req.body.a)\n  if (b) {\n    u = new URL(b)\n  }\n" + check + "  fetch(b)\n})\n", true},
		{"another text by then", "app.post('/x', (req) => {\n  let l = req.body.a\n  const u = new URL(l)\n  l = req.body.b\n" + check + "  fetch(l)\n})\n", true},
	} {
		file := "a.js"
		if strings.Contains(c.src, "l: string") || strings.Contains(c.src, "req: Request") {
			file = "a.ts"
		}
		one := strings.ReplaceAll(c.src, "!HOSTS.has(u.hostname)", "u.hostname !== 'a.example'") // #1613
		for _, src := range []string{set + c.src, one} {
			if got := ssrfLines(t, file, lexctx.LangJavaScript, src); (len(got) > 0) != c.reported {
				t.Errorf("%s: reported on %v, want reported %v\n%s", c.name, got, c.reported, src)
			}
			if bare := jsCheck.ReplaceAllString(src, ""); !c.reported && (bare == src || len(ssrfLines(t, file, lexctx.LangJavaScript, bare)) == 0) {
				t.Errorf("%s: not reported without the check either\n%s", c.name, bare)
			}
		}
	}
}

// Which functions count. Not all are followed by the engine, so only the rule itself is asked.
func TestAddressIsParsedByAnotherFunction(t *testing.T) {
	for src, want := range map[string]int{
		"const u = URL.parse(l)\nif (!u) return\nlog(u.port)\nif (u.hostname !== 'a.example') return\n":                     1,
		"const url = require('url')\nconst u = url.parse(l)\nif (u.hostname !== 'a.example') return\n":                      0,
		"import url from 'node:url'\nconst u = url.parse(l)\nif (u.hostname !== 'a.example') return\n":                      0,
		"import * as url from \"url\"\nconst u = url.parse(l)\nif (u.hostname !== 'a.example') return\n":                    0,
		"import { URL } from 'node:url'\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                    1,
		"const { URL } = require('url')\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                    1,
		"const u = url.parse(l)\nif (u.hostname !== 'a.example') return\n":                                                  0,
		"const url = { parse: (o) => o }\nconst u = url.parse(l)\nif (u.hostname !== 'a.example') return\n":                 0,
		"import url from './url'\nconst u = url.parse(l)\nif (u.hostname !== 'a.example') return\n":                         0,
		"const v = w as URL\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                1,
		"const URL = require('url').URL\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                    1,
		"const URL = require('tools')\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                      0,
		"log('const URL = 1, import URL from x')\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":           1,
		"log(\"import { URL } from 'tools'\")\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":              1,
		"const URL = require('url').Url\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                    0,
		"const URL = require('url').URL || Mine\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":            0,
		"const URL = require('url').URL\n  || Mine\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":         0,
		"function f(l, URL) {\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n}\n":                           0,
		"const f = (URL) => {\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n}\n":                           0,
		"const f = ({ URL, l }) => {\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n}\n":                    0,
		"function f(l: URL, m: Map<string, URL>): URL {\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n}\n": 1,
		"const f = (l = new URL(BASE)) => {\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n}\n":             1,
		"let URL = require('node:url').URL\nURL = Mine\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":     0,
		"let { URL } = require('node:url')\nURL = Mine\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":     0,
		"URL = Mine\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                        0,
		"window.URL = window.URL || window.webkitURL\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":       1,
		"let last: string | URL = ''\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                       1,
		"class Page<T extends URL = URL> {}\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                1,
		"const u = query.parse(l)\nif (u.hostname !== 'a.example') return\n":                                                0,
		"import { URL } from './address'\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                   0,
		"import { a, Address as URL } from 'tools'\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":         0,
		"const { URL } = require('./address')\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":              0,
		"import URL from 'tools'\nconst u = URL.parse(l)\nif (u.hostname !== 'a.example') return\n":                         0,
	} {
		if got := len(hostAllowlistsFor(lexctx.LangJavaScript, []byte(src))); got != want {
			t.Errorf("%d checks count, want %d\n%s", got, want, src)
		}
	}
}

// space is a blank that grows with the file, and numbered a line for each of n names: no
// check may read the whole blank again.
func space(n int) string { return strings.Repeat(" ", 200*n) }

func numbered(n int, line string) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(strings.ReplaceAll(line, "#", strconv.Itoa(i)))
	}
	return b.String()
}

func TestParsedAddressesAreLinear(t *testing.T) {
	for _, line := range []string{"  if (!HOSTS.has(u.hostname)) return\n", "  { ({ a: [u.b] })\n", "  u = new URL(l)\n"} {
		testenv.Linear(t, 300, func(n int) func() {
			src := []byte("const HOSTS = new Set(['a.example'])\nfunction load(l) {\n  let u = new URL(l)\n" + strings.Repeat(line, n) +
				"  if (!HOSTS.has(u.hostname)) return\n  fetch(u)\n}\n")
			return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
		})
	}
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte(strings.Repeat("f([URL, ", 4*n) + strings.Repeat("])", 4*n) + "\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n")
		return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
	})
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte("f(" + strings.Repeat("[", 20*n) + strings.Repeat("]", 20*n) + strings.Repeat(", URL", 20*n) + ")\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n")
		return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
	})
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte("function load(l) /*" + space(n) + "*/ {\n" + numbered(n, "  const u# = new URL(l)\n  if (u#.hostname !== 'a.example') return\n") + "}\n")
		return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
	})
}

// A file may end anywhere, and is read all the same.
func TestCutOffAddressesAreRead(t *testing.T) {
	js := "const { URL } = require('url')\nconst u = new URL(l)\nif (!u || !['a.example'].includes(u.hostname)) return\nif (u.host !== 'a.example') return\n" +
		"const f = ({ URL, a: [u] }, x = new URL(`${b}`)) => { ({ u } = x) }\nfunction g(URL, l[u]) { u = URL.parse(l) }\n"
	py := "from urllib.parse import (\n  urlparse as a,\n)\np = a(l, scheme='x')\nif p.hostname not in ('a.example',):\n  exit()\nif p.host != 'a.example': raise X\n" +
		"def f(p, a=1): return [p, (a)]\n(n, p[a(1)]) = a(\n  l)\na = a(l)\nfor a, p in x: q = \"\"\"a\n\"\"\"; p = a(l)\n"
	guard := map[lexctx.Lang]string{
		lexctx.LangJavaScript: "const u = new URL(l)\nif (u.hostname !== 'a.example') return\n",
		lexctx.LangPython:     "from urllib.parse import urlparse as a\np = a(l)\nif p.hostname != 'a.example':\n  raise X\n",
	}
	for lang, src := range map[lexctx.Lang]string{lexctx.LangJavaScript: js, lexctx.LangPython: py} {
		for i := range src {
			hostAllowlistsFor(lang, []byte(src[:i]))
			hostAllowlistsFor(lang, []byte(guard[lang]+src[:i]))
			hostAllowlistsFor(lang, []byte(guard[lang]+src[i:]))
		}
	}
}
