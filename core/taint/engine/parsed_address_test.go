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
		{"a key of another", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  cache[u] = 1\n  fetch(u.href)\n})\n", true},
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
		{"declared with var", "app.post('/x', (req) => {\n  var u = new URL(req.body.link)\n" + check + "  fetch(u.href)\n})\n", false},
		{"with var in a function", "function load(l) {\n  var u = new URL(l)\n" + check + "  fetch(u.href)\n}\n" + call, false},
		{"with var in a block", "app.post('/x', (req) => {\n  try {\n    var u = new URL(req.body.link)\n  } catch (e) { return }\n" + check + "  fetch(u.href)\n})\n", false},
		{"with var under a condition", "app.post('/x', (req) => {\n  if (req.body.link) {\n    var u = new URL(req.body.link)\n  }\n" + check + "  fetch(u.href)\n})\n", false},
		{"with var, first without a value", "app.post('/x', (req) => {\n  var u\n  u = new URL(req.body.link)\n" + check + "  fetch(u.href)\n})\n", false},
		{"with var, beside another function's", "function other(u) {\n  var u = 1\n}\napp.post('/x', (req) => {\n  var u = new URL(req.body.link)\n" + check + "  fetch(u.href)\n})\n", false},
		{"with var, set again in a branch", "app.post('/x', (req) => {\n  var u = new URL(req.body.link)\n  if (req.body.other) {\n    var u = req.body.other\n  }\n" + check + "  fetch(u.href)\n})\n", true},
		{"with var, in a function inside", "app.post('/x', (req) => {\n  var u = new URL(req.body.link)\n  function swap() {\n    u = req.body.other\n  }\n  swap()\n" + check + "  fetch(u.href)\n})\n", true},
		{"with var, out of an object", "app.post('/x', (req) => {\n  var u = new URL(req.body.link)\n  var { u } = req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"with var, a parameter in a block", "function load(u) {\n  if (!u.href) {\n    var u = new URL(u)\n  }\n" + check + "  fetch(u.href)\n}\n" + call, true},
		{"with var, a parameter of an arrow", "const load = u => {\n  if (!u.href) {\n    var u = new URL(u)\n  }\n" + check + "  fetch(u.href)\n}\n" + call, true},
		{"with var, in another function", "app.post('/x', (req) => {\n  const make = () => {\n    var u = new URL(BASE)\n  }\n  u = req.body\n" + check + "  fetch(u.href)\n})\n", true},
		{"logged before it", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  console.log(u)\n" + check + "  fetch(u.href)\n})\n", false},
		{"in a text before it", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  console.log(`asked for ${u}`)\n" + check + "  fetch(u.href)\n})\n", false},
		{"handed on before it", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const known = cache.get(u, 1)\n" + check + "  fetch(u.href)\n})\n", false},
		{"kept before it", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  req.address = u\n" + check + "  fetch(u.href)\n})\n", false},
		{"compared before it", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  if (u instanceof URL) log(1)\n" + check + "  fetch(u.href)\n})\n", false},
		{"in a loop that asks for it", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  while (u) {\n  " + check + "    fetch(u.href)\n  }\n})\n", false},
		{"a key of the same name", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  log({ a: 1, u: u.port })\n" + check + "  fetch(u.href)\n})\n", false},
		{"handed to one that reads it", "function show(x) {\n  log(x.host)\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  show(u)\n" + check + "  fetch(u.href)\n})\n", false},
		{"let, set in between", "app.post('/x', (req) => {\n  let u = new URL(req.body.link)\n  u = pick(u)\n" + check + "  fetch(u.href)\n})\n", true},
		{"its host defined anew", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  Object.defineProperty(u, 'hostname', { value: 'a.example' })\n" + check + "  fetch(u.href)\n})\n", true},
		{"many of its parts", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  Object.defineProperties(u, parts)\n" + check + "  fetch(u.href)\n})\n", true},
		{"handed to one that changes the host", "function set(x, h) {\n  x.host = h\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  set(u, req.body.host)\n" + check + "  fetch(u.href)\n})\n", true},
		{"and after the check", "function set(x, h) {\n  x.host = h\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  set(u, req.body.host)\n  fetch(u.href)\n})\n", true},
		{"to an arrow function that does", "const set = (x, h) => { x.hostname = h }\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  set(u, req.body.host)\n  fetch(u.href)\n})\n", true},
		{"to a method that does", "const tools = {\n  set(x, h) {\n    x.href = h\n  }\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  tools.set(u, req.body.host)\n  fetch(u.href)\n})\n", true},
		{"to one that reads it, beside one that changes another", "function show(x) {\n  log(x.port)\n}\nfunction move(x) {\n  x.host = 'b.example'\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  show(u)\n  fetch(u.href)\n})\n", true},
		{"to one that changes another", "function show(x) {\n  log(x.port)\n  link.href = '/'\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  show(u)\n  fetch(u.href)\n})\n", true},
		{"to one that copies into it", "function set(x, h) {\n  Object.assign(x, { hostname: h })\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  set(u, req.body.host)\n" + check + "  fetch(u.href)\n})\n", true},
		{"to one that defines it anew", "const set = function (x, h) {\n  Object.defineProperty(x, 'hostname', { value: h })\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  set(u, req.body.host)\n" + check + "  fetch(u.href)\n})\n", true},
		{"to one that sets it by name", "function set(x, h) {\n  x['host'] = h\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  set(u, req.body.host)\n  fetch(u.href)\n})\n", true},
		{"to one that does so inside", "async function set(x, h) {\n  list.forEach(() => { x.host = h })\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  set(u, req.body.host)\n  fetch(u.href)\n})\n", true},
		{"to one of a single expression", "const set = (x, h) => x.host = h\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  set(u, req.body.host)\n  fetch(u.href)\n})\n", true},
		{"with var, in a block behind a call", "app.post('/x', (req) => {\n  u = req.body\n  log()\n  {\n    var u = new URL(req.body.link)\n  " + check + "    fetch(u.href)\n  }\n})\n", true},
		{"to one with types", "function set(x: URL, h: string): void {\n  x.host = h\n}\napp.post('/x', (req: Request) => {\n  const u = new URL(req.body.link)\n" + check + "  set(u, req.body.host)\n  fetch(u.href)\n})\n", true},
		{"with var, in a function with types", "app.post('/x', (req: Request): Promise<void> => {\n  if (req.body.link) {\n    var u = new URL(req.body.link)\n  }\n" + check + "  fetch(u.href)\n})\nfunction other(u) {}\n", false},
		{"to one behind another call", "function set(h, x) {\n  x.host = h\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  set(pick(req.body, 1), u)\n  fetch(u.href)\n})\n", true},
		{"its text to one that changes another", "function set(x, h) {\n  x.href = h\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  set(other, u.href)\n  fetch(u.href)\n})\n", false},
		{"one of two behind a question", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  ready ? u : other = 1\n  fetch(u.href)\n})\n", false},
		{"to one that changes the other one", "function link(x, y) {\n  x.href = y.pathname\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  link(a, u)\n  fetch(u.href)\n})\n", true},
		{"to one that changes the second", "function link(x, y) {\n  y.host = x[0]\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  link([a, b], u)\n  fetch(u.href)\n})\n", true},
		{"to one that changes the third, with types", "function link(x: Map<A, B>, h: { a: A, b: B }, y: URL): void {\n  y.host = h.a\n}\napp.post('/x', (req: Request) => {\n  const u = new URL(req.body.link)\n" + check + "  link(a, b, u)\n  fetch(u.href)\n})\n", true},
		{"and only the first, with types", "function link(x: Map<A, B>, y: URL): void {\n  x['a'] = y\n}\napp.post('/x', (req: Request) => {\n  const u = new URL(req.body.link)\n" + check + "  link(a, u)\n  fetch(u.href)\n})\n", true},
		{"to either of two", "const a = { set(h, x) { x.host = h } }\nconst b = { set(x, h) { x.host = h } }\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  a.set(u, 1)\n  fetch(u.href)\n})\n", true},
		{"another path by Reflect", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  Reflect.set(u, 'pathname', '/v2')\n  fetch(u.href)\n})\n", true},
		{"changed by another name, taken before", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = u\n" + check + "  v.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"and taken after the check", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  const v = u;\n  Object.assign(v, req.body)\n  fetch(u.href)\n})\n", true},
		{"its text by another name", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  let v = u.href\n" + check + "  v.host = 1\n  fetch(u.href)\n})\n", false},
		{"another path by another name", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = u\n" + check + "  v.pathname = '/v2'\n  fetch(u.href)\n})\n", false},
		{"to one that changes a part of another", "function show(x) {\n  settings.x.host = x.port\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  show(u)\n  fetch(u.href)\n})\n", true},
		{"to one that changes the first of a comparison", "function link(x, y) {\n  x.href = y.pathname\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  link(a < b ? a : b, u)\n  fetch(u.href)\n})\n", true},
		{"changed as a part of another", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  state.url = u\n" + check + "  state.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"in an object, changed there", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { a: 1, url: u }\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"in a returned object, changed there", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const f = () => { return { url: u } }\n" + check + "  f().url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"in a list, changed there", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = [u, 1]\n" + check + "  s[0].host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"put into a list, changed there", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  s.push(u)\n" + check + "  s[0].hostname = req.body.host\n  fetch(u.href)\n})\n", true},
		{"in an object, another path there", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  s.url.pathname = '/v2'\n  fetch(u.href)\n})\n", false},
		{"in an object, and the page goes elsewhere", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  window.location.href = '/'\n  fetch(u.href)\n})\n", false},
		{"logged, and a part of another changed", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  console.log(u)\n" + check + "  this.link.href = '/'\n  fetch(u.href)\n})\n", false},
		{"stored in an object", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored by its name in an object", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { a: 1, u }\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored in a list", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = [u]\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored in a list in a call", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  keep([1, u])\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored as a part", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  s[0] = u\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored as a named part", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  s.url = u\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored as another name", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  v = u\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored behind another value", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = x || u\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored in front of another", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = u || x\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored as a default", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = x ?? u\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored one of two", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = x ? u : y\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored or the other", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = x ? y : u\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored in brackets", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = (u)\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored in brackets behind another", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = (x || u)\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored in a call, as another name", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  log(v = u)\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored as what a function returns", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const f = () => u\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored behind another in a function", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  all.map(x => x || u)\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored returned in a block", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const f = () => { return u }\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored yielded", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  function* f() { yield u }\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored put into a list", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  s.push(u)\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored put into a map", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  s.set('a', u)\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored copied", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { ...u }\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored with a type", "app.post('/x', (req: Request) => {\n  const u = new URL(req.body.link)\n  const v: URL = u\n" + check + "  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"changed by a text as key", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  s.url['hostname'] = 'b.example'\n  fetch(u.href)\n})\n", true},
		{"changed by a computed key", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  s.url[part] = 1\n  fetch(u.href)\n})\n", true},
		{"changed by a computed key, added to", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  s.url[part] += 1\n  fetch(u.href)\n})\n", true},
		{"changed by a copy", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  Object.assign(s.url, req.body)\n  fetch(u.href)\n})\n", true},
		{"changed by a new property", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  Object.defineProperty(s.url, 'hostname', {})\n  fetch(u.href)\n})\n", true},
		{"changed by another prototype", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  Object.setPrototypeOf(s.url, x)\n  fetch(u.href)\n})\n", true},
		{"changed by the whole address", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  s.url.href = req.body.link\n  fetch(u.href)\n})\n", true},
		{"changed by a second name of it", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  const w = s.url; w.host = 1\n  fetch(u.href)\n})\n", true},
		{"changed by only if it is empty", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  s.url.host ||= 1\n  fetch(u.href)\n})\n", true},
		{"changed by what a call gives", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  get(s).hostname = 1\n  fetch(u.href)\n})\n", true},
		{"stored after the check", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  const s = { url: u }\n  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"only logged", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  console.log(u)\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only in a text", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  console.log(`asked for ${u}`)\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only looked up", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const known = cache.get(u)\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", true},
		{"only behind another in a call", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  log(x || u)\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", true},
		{"only compared", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  if (u === last) log(1)\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only asked for its kind", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  if (u instanceof URL) log(1)\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only asked", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  if (x && u) log(1)\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only asked in front of a value", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = u ? 1 : 2\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only and in front of another", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = u && 1\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only negated", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = !u\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only as text", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = '' + u\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only as a key", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  cache[u] = 1\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", true},
		{"only its part", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = u.port\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only its part in an object", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const o = { url: u.href }\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only a key of the same name", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  log({ u: 1 })\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"changed by a list with a computed key", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  [u[part]] = [1]\n  fetch(u.href)\n})\n", true},
		{"changed by a list", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  [a, s.url.host] = parts\n  fetch(u.href)\n})\n", true},
		{"changed by an object", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  ({ a: s.url.hostname } = req.body)\n  fetch(u.href)\n})\n", true},
		{"changed by an object with a computed key", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  ({ a: { b: s.url[part] = 1 } } = req.body)\n  fetch(u.href)\n})\n", true},
		{"read with a default out of a list", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  const [a = parts[0], { b = c.host }] = parts\n  fetch(u.href)\n})\n", false},
		{"other parts set by a list", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  [a, s.url.port] = parts\n  fetch(u.href)\n})\n", false},
		{"beside a list with a type", "const ids: string[] = []\napp.post('/x', (req: Request) => {\n  const u = new URL(req.body.link)\n" + check + "  audit(u)\n  fetch(u.href)\n})\n", false},
		{"beside a type taken out of another", "const id: Row['id'] = 1\napp.post('/x', (req: Request) => {\n  const u = new URL(req.body.link)\n" + check + "  audit(u)\n  fetch(u.href)\n})\n", false},
		{"beside a list of pairs with a type", "let all: [string, number][] = []\napp.post('/x', (req: Request) => {\n  const u = new URL(req.body.link)\n" + check + "  audit(u)\n  fetch(u.href)\n})\n", false},
		{"changed by a loop", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  for (s.url.host of parts) {}\n  fetch(u.href)\n})\n", true},
		{"changed by a loop with a computed key", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  for (s.url[part] of parts) {}\n  fetch(u.href)\n})\n", true},
		{"beside a loop over a list", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  for (const [a, b] of parts) {}\n  fetch(u.href)\n})\n", false},
		{"changed by a loop over keys", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  for (u['hostname'] in req.body) {}\n  fetch(u.href)\n})\n", true},
		{"changed by a loop over keys, by name", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  for (u.host in req.body) {}\n  fetch(u.href)\n})\n", true},
		{"changed by a loop, by name", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  for (u.host of req.body) {}\n  fetch(u.href)\n})\n", true},
		{"asked for in an object, beside a write", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  if (u.host in all) other.host = 1\n  fetch(u.href)\n})\n", false},
		{"changed by a loop that waits", "app.post('/x', async (req) => {\n  const u = new URL(req.body.link)\n" + check + "  for await (u.host of parts) {}\n  fetch(u.href)\n})\n", true},
		{"changed by a computed key and a rare operator", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  u[part] **= 2\n  fetch(u.href)\n})\n", true},
		{"changed by a key behind brackets", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  (u)['host'] = req.body.host\n  fetch(u.href)\n})\n", true},
		{"changed by a key behind a call", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  pick(u)[key] = 1\n  fetch(u.href)\n})\n", true},
		{"changed by a list behind a call", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  [pick(u)[key]] = [1]\n  fetch(u.href)\n})\n", true},
		{"changed below a variable with a type", "app.post('/x', (req: Request) => {\n  const u = new URL(req.body.link)\n" + check + "  let unused: string\n  u[part] = 1\n  fetch(u.href)\n})\n", true},
		{"beside a part asked for in a list", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { url: u }\n" + check + "  if (parts[0] in all) log(1)\n  fetch(u.href)\n})\n", false},
		{"stored, and nothing changed", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = [u, { url: u }]\n" + check + "  s.url.pathname = 1; window.location.href = 1; const [a] = s\n  fetch(u.href)\n})\n", false},
		{"only declared, then set", "app.post('/x', (req) => {\n  let u\n  u = new URL(req.body.link)\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"stored as location", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const location = u\n" + check + "  location.hostname = 'b.example'\n  fetch(u.href)\n})\n", true},
		{"stored as a part called location", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  s.location = u\n" + check + "  s.location.hostname = 'b.example'\n  fetch(u.href)\n})\n", true},
		{"stored, and only the page goes elsewhere", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = [u]\n" + check + "  location.href = '/'; document.location.href = '/'; window.location.hostname = 'b.example'\n  fetch(u.href)\n})\n", false},
		{"stored in a call without a space", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  log(v=u)\n" + check + "  v.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored in a condition", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  if (v = x || u) log(1)\n" + check + "  v.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored while it is set", "app.post('/x', (req) => {\n  let v\n  let u = new URL(req.body.link)\n  v = u = new URL(req.body.link)\n" + check + "  v.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored in a text", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  log(`${v = u}`)\n" + check + "  v.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored in console", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  console.log(v = u)\n" + check + "  v.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"changed by Reflect.set", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  Reflect.set(u, 'hostname', req.body.host)\n  fetch(u.href)\n})\n", true},
		{"changed as a parameter called location", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const all = [u]\n" + check + "  all.forEach(location => { location.hostname = req.body.host })\n  fetch(u.href)\n})\n", true},
		{"changed as a part called location", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const s = { location: u }\n" + check + "  const { location } = s\n  location.hostname = req.body.host\n  fetch(u.href)\n})\n", true},
		{"kept by a function", "function keep(x) { state.url = x }\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  keep(u)\n" + check + "  state.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"given back by a function", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = pick(u)\n" + check + "  v.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"given back by a method", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = Object.freeze(u)\n" + check + "  v.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"made into another", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = new Page(u)\n" + check + "  v.link.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"changed by a function with a type", "const set: Setter = (x, h) => { x.host = h }\napp.post('/x', (req: Request) => {\n  const u = new URL(req.body.link)\n" + check + "  set(u, req.body.host)\n  fetch(u.href)\n})\n", true},
		{"changed by a generic function", "function set<T>(x: T, h: string) { x.host = h }\napp.post('/x', (req: Request) => {\n  const u = new URL(req.body.link)\n" + check + "  set(u, req.body.host)\n  fetch(u.href)\n})\n", true},
		{"changed in brackets", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  (u).host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored behind a type", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  v = <URL>u\n" + check + "  v.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored by a choice of two", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  v = ok ? x || u : y\n" + check + "  v.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"stored by a choice that waits", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  v = ok ? await u : y\n" + check + "  v.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"kept by a function that is asked", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  if (keep(u)) log(1)\n  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"kept out of a list that is asked", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  if ([u].some(keep)) log(1)\n  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"changed in brackets, and asked", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  if ((u).host = req.body.host) log(1)\n  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"changed by a key in brackets, and asked", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  if ((u)['host'] = req.body.host) log(1)\n  s.url.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"changed in a loop over a list of it", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  for (const v of [u]) v.host = req.body.host\n  fetch(u.href)\n})\n", true},
		{"only asked in brackets", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  if (x && (u || y)) log(1)\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only compared in front", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  if (last === u) log(1)\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only warned about", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  console.warn('asked', u)\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"only added to a text", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  log('asked for ' + u)\n" + check + "  link.host = 1\n  fetch(u.href)\n})\n", false},
		{"handed on, and nothing changed", "app.post('/x', (req) => {\n  const u = new URL(req.body.link)\n  const v = pick(u)\n" + check + "  keep(u)\n  v.pathname = 1; location.href = 1\n  fetch(u.href)\n})\n", false},
		{"beside a page that goes elsewhere", "function show(x) {\n  log(x.port)\n}\nfunction go() {\n  window.location.href = '/'\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  show(u)\n  fetch(u.href)\n})\n", false},
		{"URL is a parameter elsewhere", "function show(URL) {\n  return URL\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  fetch(u.href)\n})\n", false},
		{"URL is a parameter of an arrow elsewhere", "const show = (URL) => {\n  return URL\n}\napp.post('/x', (req) => {\n  const u = new URL(req.body.link)\n" + check + "  fetch(u.href)\n})\n", false},
		{"URL is a parameter here", "app.post('/x', (req, URL) => {\n  const u = new URL(req.body.link)\n" + check + "  fetch(u.href)\n})\n", true},
		{"URL is a parameter around it", "app.post('/x', (req, URL) => {\n  const go = () => {\n    const u = new URL(req.body.link)\n  " + check + "    fetch(u.href)\n  }\n  go()\n})\n", true},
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
		"const u = URL.parse(l)\nif (!u) return\nlog(u.port)\nif (u.hostname !== 'a.example') return\n":                                                                                                          1,
		"const url = require('url')\nconst u = url.parse(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                           0,
		"import url from 'node:url'\nconst u = url.parse(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                           0,
		"import * as url from \"url\"\nconst u = url.parse(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                         0,
		"import { URL } from 'node:url'\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                         1,
		"const { URL } = require('url')\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                         1,
		"const u = url.parse(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                                                       0,
		"const url = { parse: (o) => o }\nconst u = url.parse(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                      0,
		"import url from './url'\nconst u = url.parse(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                              0,
		"const v = w as URL\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                                     1,
		"const URL = require('url').URL\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                         1,
		"const URL = require('tools')\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                           0,
		"log('const URL = 1, import URL from x')\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                1,
		"log(\"import { URL } from 'tools'\")\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                   1,
		"const URL = require('url').Url\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                         0,
		"const URL = require('url').URL || Mine\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                 0,
		"const URL = require('url').URL\n  || Mine\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                              0,
		"function f(l, URL) {\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n}\n":                                                                                                                0,
		"const f = (URL) => {\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n}\n":                                                                                                                0,
		"const f = ({ URL, l }) => {\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n}\n":                                                                                                         0,
		"function f(l: URL, m: Map<string, URL>): URL {\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n}\n":                                                                                      1,
		"const f = (l = new URL(BASE)) => {\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n}\n":                                                                                                  1,
		"let URL = require('node:url').URL\nURL = Mine\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                          0,
		"let { URL } = require('node:url')\nURL = Mine\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                          0,
		"URL = Mine\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                                             0,
		"window.URL = window.URL || window.webkitURL\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                            1,
		"let last: string | URL = ''\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                            1,
		"class Page<T extends URL = URL> {}\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                     1,
		"const u = new URL(BASE)\nfunction f(l) {\n  if (u.hostname !== 'a.example') return\n}\n":                                                                                                                1,
		"const f = (URL) => (0, load)((l) => {\n  const u = new URL(l)\n  if (u.hostname !== 'a.example') return\n})\n":                                                                                          0,
		"const u = new URL(BASE)\nfunction f(l) {\n  class u { static hostname = l }\n  if (u.hostname !== 'a.example') return\n}\n":                                                                             0,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: URL = new URL(l)\n  if (u.hostname !== 'a.example') return\n}\n":                                                                              1,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: { hostname: string, href: string } = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                        0,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: Array<{ href: string }> = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                   0,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: Address<A, Map<B, C>, D> = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                  0,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: () => URL = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                                 0,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: Abcdefgh | Abcdefgh | Abcdefgh | Abcdefgh | Abcdefgh | Abcdefgh | Abcdefgh | Abcdefgh | X = l\n  if (u.hostname !== 'a.example') return\n}\n": 0,
		"const u = new URL(BASE)\nfunction f(l) {\n  const { u }: { u: Partial } = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                             0,
		"const u = new URL(BASE)\nfunction f(l) {\n  log({ a: 1, u: { b: 1 } })\n  if (u.hostname !== 'a.example') return\n}\n":                                                                                  1,
		"const u = new URL(BASE)\nfunction f(l) {\n  log({ a: 1, u: () => 1 })\n  if (u.hostname !== 'a.example') return\n}\n":                                                                                   1,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: Partial = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                                   0,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: Address\n    | Other = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                      0,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: Address |\n    Other = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                      0,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: Address\n    & Other = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                      0,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: Address\n    = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                              0,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: Address /* why */\n\n    | Other\n    | Third\n    = l\n  if (u.hostname !== 'a.example') return\n}\n":                                        0,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u: Map<Address,\n    Other> = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                  0,
		"const u = new URL(BASE)\nfunction f(l) {\n  log({ a: 1,\n    u: b\n  })\n  b = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                        1,
		"const u = new URL(BASE)\nfunction f(l) {\n  let a = 1, u:\n    Partial = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                              0,
		"const u = new URL(BASE)\nfunction f(l) {\n  const { u }: Partial = l\n  if (u.hostname !== 'a.example') return\n}\n":                                                                                    0,
		"const u = query.parse(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                                                     0,
		"import { URL } from './address'\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                        0,
		"import { a, Address as URL } from 'tools'\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                              0,
		"const { URL } = require('./address')\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                   0,
		"import URL from 'tools'\nconst u = URL.parse(l)\nif (u.hostname !== 'a.example') return\n":                                                                                                              0,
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

// A var at the top of a script is a property of the global object, too, so it does not count.
func TestVarAtTheTopOfAScript(t *testing.T) {
	for src, want := range map[string]int{
		"var u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                         0,
		"let u = new URL(l)\nif (u.hostname !== 'a.example') return\n":                         1,
		"class A { static { var u = new URL(l) } }\nif (u.hostname !== 'a.example') return\n":  0,
		"function f(l) {\n  var u = new URL(l)\n  if (u.hostname !== 'a.example') return\n}\n": 1,
	} {
		if got := len(hostAllowlistsFor(lexctx.LangJavaScript, []byte(src))); got != want {
			t.Errorf("%s: %d, want %d", src, got, want)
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
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte(strings.Repeat("f([URL, ", 4*n) + strings.Repeat("])", 4*n) + "\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n")
		return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
	})
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte("f(" + strings.Repeat("[", 20*n) + strings.Repeat("]", 20*n) + strings.Repeat(", URL", 20*n) + ")\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n")
		return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
	})
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte(strings.Repeat("function f(URL) { x.host = 1 }\n", 4*n) + strings.Repeat("{ ", 4*n) + "var u = new URL(l); f(u" + strings.Repeat(", u", 4*n) + ")\nif (u.hostname !== 'a.example') return\n" + strings.Repeat("} ", 4*n))
		return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
	})
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte("x.host = 1\n" + strings.Repeat("f(a, ", 4*n) + strings.Repeat(")", 4*n) + "\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n" + strings.Repeat("var a = (b, c)", 4*n))
		return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
	})
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte("function f(" + strings.Repeat("a, ", 10*n) + "x) { " + strings.Repeat("x.host = 1; ", 10*n) + "}\nconst u = new URL(l)\nlog({ u: " + strings.Repeat("a + ", 10*n) + "1" + strings.Repeat(", u: a", 10*n) + " })\nif (u.hostname !== 'a.example') return\n")
		return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
	})
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte("const o = { set(x) " + space(20*n) + "{ " + strings.Repeat("x.host = 1; ", 10*n) + "} }\nconst u = new URL(l)\nif (u.hostname !== 'a.example') return\n")
		return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
	})
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte("const u = new URL(l)\n" + strings.Repeat("v = u; v.port = 1; ", 10*n) + "\nif (u.hostname !== 'a.example') return\n")
		return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
	})
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte("const u = new URL(l)\n" + strings.Repeat("[", 5*n) + strings.Repeat("a] = 1;", 5*n) + "\nif (u.hostname !== 'a.example') return\n")
		return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
	})
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte("const u = new URL(l)\nconst s = [u]\n" + strings.Repeat("location.href = 1; ", 20*n) + "\nif (u.hostname !== 'a.example') return\n")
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
		"const f = ({ URL, a: [u] }, x = new URL(`${b}`)) => { ({ u } = x) }\nfunction g(URL, l[u]) { u = URL.parse(l) }\n" +
		"const set = (x: URL<A, B>): void => { x.host = 1 }\nfunction put(x) { return (y) => x['host'] = y }\nlet a = 1, u: { b: C } = { u: () => 1 }\nObject.assign(u, {})\n{ var u = set(u) }\n"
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
