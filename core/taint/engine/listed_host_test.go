package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// A host that is checked against a list of the file (#1604).
func TestHostCheckedAgainstAList(t *testing.T) {
	const (
		set   = "const HOSTS = new Set(['a.example', 'b.example'])\n"
		check = "  if (!HOSTS.has(u.hostname)) {\n    throw new Error('no')\n  }\n"
		get   = "  const r = await fetch(u.toString())\n"
	)
	route := func(before, body string) string {
		return before + "app.post('/x', async (req, res) => {\n  const u = new URL(req.body.link)\n" + body + "})\n"
	}
	for _, c := range []struct {
		name, src string
		reported  bool
	}{
		{"a set", route(set, check+get), false},
		{"u.href", route(set, check+"  await fetch(u.href)\n"), false},
		{"the address itself", route(set, check+"  await fetch(u)\n"), false},
		{"return", route(set, "  if (!HOSTS.has(u.hostname)) return res.status(400).end()\n"+get), false},
		{"an array", route("const HOSTS = ['a.example', 'b.example']\n", "  if (!HOSTS.includes(u.host)) return\n"+get), false},
		{"an array, indexOf", route("const HOSTS = ['a.example']\n", "  if (HOSTS.indexOf(u.host) === -1) return\n"+get), false},
		{"a list in the check", route("", "  if (!['a.example', 'b.example'].includes(u.hostname)) return\n"+get), false},
		{"with a dollar", route("const $HOSTS = ['a.example']\n", "  if (!$HOSTS.includes(u.hostname)) return\n"+get), false},
		{"a set in the check", route("", "  if (!new Set(['a.example']).has(u.hostname)) return\n"+get), false},
		{"declared before it is parsed", set + "app.post('/y', async (req, res) => {\n  let u\n  try {\n    u = new URL(req.body.link)\n  } catch {\n    return\n  }\n" + check + "  await fetch(u)\n})\n", false},
		{"frozen, typed", route("const HOSTS: readonly string[] = Object.freeze(['a.example'])\n", "  if (!HOSTS.includes(u.hostname)) return\n"+get), false},
		{"with the protocol", route(set, "  if (u.protocol !== 'https:' || !HOSTS.has(u.hostname)) return\n"+get), false},
		{"in a function", set + "async function load(link) {\n  const u = new URL(link)\n" + check + get + "}\napp.post('/x', async (req, res) => { await load(req.body.link) })\n", false},
		{"declared behind it", route("", check+get) + set, false},
		{"its size is read", route(set+"console.log(HOSTS.size)\n", check+get), false},

		{"another path after the check", route(set, check+"  u.pathname = '/v2'\n"+get), false},
		{"named in the answer", route(set, "  if (!HOSTS.has(u.hostname)) {\n    throw new Error(`not one of ${[...HOSTS].join(', ')}`)\n  }\n"+get), false},
		{"the text that was parsed", route("", "") + set + "app.post('/y', async (req, res) => {\n  const link = req.body.link\n  const u = new URL(link)\n" + check + "  await fetch(link)\n})\n", false},

		{"a field beside the one that was parsed", set + "app.post('/y', async (req, res) => {\n  const body = req.body\n  const u = new URL(body.link)\n" + check + "  await fetch(body.other)\n})\n", true},
		{"an address only sometimes", set + "app.post('/y', async (req, res) => {\n  let u = req.body\n  if (u.link) {\n    u = new URL(u.link)\n  }\n" + check + "  await fetch(u.other)\n})\n", true},
		{"an object, not an address", set + "app.post('/y', async (req, res) => {\n  const u = req.body\n" + check + "  await fetch(u.link)\n})\n", true},
		{"the base of the address", set + "app.post('/y', async (req, res) => {\n  const base = req.body.base\n  const u = new URL(req.body.path, base)\n" + check + "  await fetch(base)\n})\n", true},
		{"no check", route(set, get), true},
		{"the text is read again", route(set, check+"  await fetch(req.body.link)\n"), true},
		{"another variable", route(set, "  const w = new URL(req.body.other)\n"+check+"  await fetch(w)\n"), true},
		{"used before the check", route(set, get+check), true},
		{"the branch goes on", route(set, "  if (!HOSTS.has(u.hostname)) {\n    console.log('no')\n  }\n"+get), true},
		{"the wrong way round", route(set, "  if (HOSTS.has(u.hostname)) return\n"+get), true},
		{"the path", route(set, "  if (!HOSTS.has(u.pathname)) return\n"+get), true},
		{"the protocol alone", route("const HOSTS = new Set(['https:'])\n", "  if (!HOSTS.has(u.protocol)) return\n"+get), true},
		{"with another condition", route(set, "  if (strict && !HOSTS.has(u.hostname)) return\n"+get), true},
		{"a part of the host", route(set, "  if (!HOSTS.has(u.hostname.split('.')[0])) return\n"+get), true},
		{"changed after the check", route(set, check+"  u.hostname = req.body.host\n"+get), true},
		{"changed by its name", route(set, check+"  u['host'] = req.body.host\n"+get), true},
		{"changed by a copy", route(set, check+"  Object.assign(u, req.body)\n"+get), true},
		{"changed to the whole", route(set, check+"  u.href = req.body.other\n"+get), true},
		{"another address after the check", route(set, check+"  u = new URL(req.body.other)\n"+get), true},

		{"filled by the request", route(set, "  HOSTS.add(req.body.host)\n"+check+get), true},
		{"an array, filled", route("const HOSTS = ['a.example']\n", "  HOSTS.push(req.body.host)\n  if (!HOSTS.includes(u.hostname)) return\n"+get), true},
		{"an array, a place set", route("const HOSTS = ['a.example']\n", "  HOSTS[0] = req.body.host\n  if (!HOSTS.includes(u.hostname)) return\n"+get), true},
		{"an array, spliced", route("const HOSTS = ['a.example']\n", "  HOSTS.splice(0, 0, req.body.host)\n  if (!HOSTS.includes(u.hostname)) return\n"+get), true},
		{"handed over", route(set+"fill(HOSTS)\n", check+get), true},
		{"handed over, with a dollar", route("const $HOSTS = ['a.example']\nfill($HOSTS)\n", "  if (!$HOSTS.includes(u.hostname)) return\n"+get), true},
		{"handed over, a dollar behind", route("const HOSTS$ = ['a.example']\nfill(HOSTS$)\n", "  if (!HOSTS$.includes(u.hostname)) return\n"+get), true},
		{"of an object", route(set+"fill(HOSTS)\n", "  if (!this.HOSTS.has(u.hostname)) return\n"+get), true},
		{"of the request", route(set, "  if (!req.body.HOSTS.has(u.hostname)) return\n"+get), true},
		{"handed over behind another", route(set+"fill(1, HOSTS, 2)\n", check+get), true},
		{"under another name", route(set+"const all = HOSTS\nall.add(process.env.HOST)\n", check+get), true},
		{"in an object", route(set+"const all = { HOSTS }\n", check+get), true},
		{"its method taken", route(set+"const add = HOSTS.add.bind(HOSTS)\n", check+get), true},
		{"exported", route(set+"export { HOSTS }\n", check+get), true},
		{"exported where it is made", route("export "+set, check+get), true},
		{"made of variables", route("const HOSTS = new Set([process.env.HOST])\n", check+get), true},
		{"made of a call", route("const HOSTS = new Set(hosts())\n", check+get), true},
		{"with another list in it", route("const HOSTS = new Set(['a.example', ...more])\n", check+get), true},
		{"a template", route("const HOSTS = new Set([`${host}`])\n", check+get), true},
		{"set again", route("let HOSTS = new Set(['a.example'])\nHOSTS = load()\n", check+get), true},
		{"not in the file", route("import { HOSTS } from './hosts'\n", check+get), true},
		{"a parameter", set + "async function load(link, HOSTS) {\n  const u = new URL(link)\n" + check + get + "}\napp.post('/x', async (req, res) => { await load(req.body.link, req.body.hosts) })\n", true},
		{"one text", route("const HOSTS = 'a.example b.example'\n", "  if (!HOSTS.includes(u.hostname)) return\n"+get), true},
		{"a Set of its own", route("class Set { has() { return true } }\n"+set, check+get), true},
		{"in a comment", route("// "+set, check+get), true},
	} {
		file := "a.js"
		if strings.Contains(c.src, "readonly") {
			file = "a.ts"
		}
		if got := ssrfLines(t, file, lexctx.LangJavaScript, c.src); (len(got) > 0) != c.reported {
			t.Errorf("%s: reported on %v, want reported %v\n%s", c.name, got, c.reported, c.src)
		}
	}
}

// A check in every route is read in a time that grows with the file.
func TestListedHostsAreLinear(t *testing.T) {
	testenv.Linear(t, 300, func(n int) func() {
		route := "app.post('/x', async (req, res) => {\n  const u = new URL(req.body.link)\n  if (!HOSTS.has(u.hostname)) return\n  await fetch(u)\n})\n"
		src := []byte("const HOSTS = new Set(['a.example'])\n" + strings.Repeat(route, n))
		return func() { hostAllowlistsFor(lexctx.LangJavaScript, src) }
	})
}
