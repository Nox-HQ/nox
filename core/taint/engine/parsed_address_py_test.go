package engine

import (
	"regexp"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// pyCheck is a check with its branch. What stays silent has to be reported without it.
var pyCheck = regexp.MustCompile(`(?m)^ *if p\.host.*:\n +(?:return|sys\.exit\(1\))\n`)

// The same for Python (#1613): p.hostname says something only about a parsed address.
func TestPythonAddressIsAlwaysParsed(t *testing.T) {
	const (
		check = "    if p.hostname != 'a.example':\n        return\n"
		get   = "    requests.get(p.geturl())\n"
		call  = "def show():\n    load(request.args['link'])\n"
	)
	far := strings.Repeat(" ", 60)
	for _, c := range []struct {
		name, src string
		reported  bool
	}{
		{"parsed", "def show():\n    l = request.args['link']\n    p = urlparse(l)\n" + check + get, false},
		{"the text that was parsed", "def show():\n    l = request.args['link']\n    p = urlparse(l)\n" + check + "    requests.get(l)\n", false},
		{"handed on by name", "def show():\n    l = request.args['link']\n    p = urlparse(url=l)\n" + check + "    requests.get(l)\n", false},
		{"its text, under another name", "from urllib.parse import urlparse as parse_address\ndef show():\n    l = request.args['link']\n    p = parse_address(l)\n" + check + "    requests.get(l)\n", false},
		{"with an option", "def show():\n    l = request.args['link']\n    p = urlparse(l, allow_fragments=False)\n" + check + "    requests.get(l)\n", false},
		{"in the line of a condition", "def show():\n    l = request.args['link']\n    if l: p = urlparse(l)\n    else: return\n" + check + get, false},
		{"by urlsplit, with its module", "def show():\n    l = request.args['link']\n    p = urllib.parse.urlsplit(l)\n" + check + get, false},
		{"over two lines", "def show():\n    l = request.args['link']\n    p = urlparse(\n        l,\n    )\n" + check + get, false},
		{"with a type", "def show():\n    l = request.args['link']\n    p: ParseResult = urlparse(l)\n" + check + get, false},
		{"in a try", "def show():\n    l = request.args['link']\n    try:\n        p = urlparse(l)\n    except ValueError:\n        return\n" + check + get, false},
		{"another kind of address", "def show():\n    l = request.args['link']\n    p = httpx.URL(l)\n    if p.host != 'a.example':\n        return\n    requests.get(str(p))\n", false},
		{"handed on by its name", "def show():\n    l = request.args['link']\n    p = urlparse(l)\n    log(p=p, port=p.port)\n" + check + get, false},
		{"with a text over lines", "def show():\n    l = request.args['link']\n    \"\"\"Loads\nit.\"\"\"\n    p = urlparse(l)\n    q = \"\"\"\na\n\"\"\".strip()\n" + check + get, false},
		{"beside a constant of that name", "URL = 'https://a.example'\ndef show():\n    l = request.args['link']\n    p = urlparse(l)\n" + check + get, false},
		{"a module under that name", "import urllib.parse as urlparse\ndef show():\n    l = request.args['link']\n    p = urlparse.urlparse(l)\n" + check + "" + get, false},
		{"and from its package", "from urllib import parse as urlparse\ndef show():\n    l = request.args['link']\n    p = urlparse.urlparse(l)\n" + check + "" + get, false},
		{"a key of another", "def show():\n    l = request.args['link']\n    p = urlparse(l)\n" + check + "    cache[p] = 1\n" + get, false},
		{"a call on the left", "def show():\n    l = request.args['link']\n    p = urlparse(l)\n" + check + "    cache(p)[0] = 1\n" + get, false},
		{"asked in the line of another", "def show():\n    l = request.args['link']\n    p = urlparse(l)\n" + check + "    if p: port = 80\n" + get, false},
		{"asked twice", "def show():\n    l = request.args['link']\n    p = urlparse(l)\n" + check + "    if port and p: port = 80\n" + get, false},
		{"under another name", "from urllib.parse import quote, urlparse as parse_address\ndef show():\n    l = request.args['link']\n    p = parse_address(l)\n" + check + get, false},
		{"its module under another name", "import urllib.parse as up\ndef show():\n    l = request.args['link']\n    p = up.urlsplit(l)\n" + check + get, false},
		{"from a list over lines", "from urllib.parse import (\n    quote,\n    urlsplit,\n)\ndef show():\n    l = request.args['link']\n    p = urlsplit(l)\n" + check + get, false},
		{"everything of the module", "from urllib.parse import *\ndef show():\n    l = request.args['link']\n    p = urlsplit(l)\n" + check + get, false},
		{"of an older Python", "try:\n    from urlparse import urlsplit\nexcept ImportError:\n    from urllib.parse import urlsplit\ndef show():\n    l = request.args['link']\n    p = urlsplit(l)\n" + check + get, false},
		{"of urllib3", "from urllib3.util import parse_url\ndef show():\n    l = request.args['link']\n    p = parse_url(l)\n" + check + get, false},
		{"another function's parameter", "def other(p):\n    p = 1\ndef show():\n    l = request.args['link']\n    p = urlparse(l)\n" + check + get, false},
		{"asked in one line", "def show():\n    l = request.args['link']\n    p = urlparse(l)\n    if p.port: log(p)\n" + check + get, false},
		{"in the module", "link = os.environ['LINK']\np = urlparse(link)\nif p.hostname != 'a.example':\n    sys.exit(1)\nrequests.get(p.geturl())\ndef other(p):\n    p = 1\n", false},

		{"a parameter, parsed if it is text", "def load(p):\n    if isinstance(p, str):\n        p = urlparse(p)\n" + check + get + call, true},
		{"in one line", "def load(p):\n    if isinstance(p, str): p = urlparse(p)\n" + check + get + call, true},
		{"with a default", "def load(p=None):\n    if not p.scheme:\n        p = urlparse(p)\n" + check + get + call, true},
		{"over several lines", "def load(\n    p,\n):\n    if not p.scheme:\n        p = urlparse(p)\n" + check + get + call, true},
		{"never parsed", "def show():\n    p = request.json\n" + check + "    requests.get(p['link'])\n", true},
		{"one or the other", "def show():\n    p = request.json\n    if p.link:\n        p = urlparse(p.link)\n" + check + get, true},
		{"an address or else", "def show():\n    p = urlparse(request.args['a']) if request.args else request.json\n" + check + get, true},
		{"set again in a loop", "def show():\n    p = urlparse(request.args['a'])\n    while True:\n        if p.hostname != 'a.example':\n            return\n        requests.get(p.geturl())\n        p = request.json\n", true},
		{"a loop variable", "def show():\n    p = urlparse(request.args['a'])\n    for p in request.json:\n        if p.hostname != 'a.example':\n            return\n        p = urlparse(request.args['b']) if p.b else p\n        requests.get(p.geturl())\n", true},
		{"one of two", "def show():\n    p = urlparse(request.args['a'])\n    n, p = request.json\n" + check + get, true},
		{"one of two in brackets", "def show():\n    p = urlparse(request.args['a'])\n    (n, p) = request.json\n" + check + get, true},
		{"named by with", "def show():\n    p = urlparse(request.args['a'])\n    with request.json as p:\n        pass\n" + check + get, true},
		{"in an expression", "def show():\n    p = urlparse(request.args['a'])\n    if (p := request.json):\n        pass\n" + check + get, true},
		{"set by a function in it", "def show():\n    p = urlparse(request.args['a'])\n    def swap():\n        nonlocal p\n        p = request.json\n    swap()\n" + check + get, true},
		{"of the module, set elsewhere", "p = None\ndef swap():\n    global p\n    p = request.json\ndef show():\n    global p\n    if request.args:\n        p = urlparse(request.args['a'])\n" + check + get, true},
		{"far to the right", "if True:\n" + far + "def load(p):\n" + far + "    if not p.scheme:\n" + far + "        p = urlparse(p)\n" + far + "    if p.hostname != 'a.example':\n" + far + "        return\n" + far + "    requests.get(p.geturl())\n" + far + "load(request.args['link'])\n", true},
		{"one of very many", "def show():\n    p = urlparse(request.args['a'])\n    for " + strings.Repeat("abcdefgh, ", 30) + "p in request.json:\n        pass\n" + check + get, true},
		{"far behind its name", "def show():\n    p = urlparse(request.args['a'])\n    p" + strings.Repeat(" ", 300) + "+= request.json\n" + check + get, true},
		{"of the module, in one line", "def swap(): global p; p = request.json\np = urlparse(os.environ['A'])\nswap()\nif p.hostname != 'a.example':\n    sys.exit(1)\nrequests.get(p.geturl())\n", true},
		{"below a text over lines", "class C:\n   def load(p):\n    q = \"\"\"\nselect\n\"\"\".strip()\n    if not p.scheme:\n        p = urlparse(p)\n" + check + get + "load(request.args['link'])\n", true},
		{"below one that is filled in", "class C:\n   def load(p):\n    q = f\"\"\"\nselect {p}\nx\"\"\".format(1)\n    if not p.scheme:\n        p = urlparse(p)\n" + check + get + "load(request.args['link'])\n", true},
		{"set over two lines", "def show():\n    p = urlparse(request.args['a'])\n    p \\\n        = request.json\n" + check + get, true},
		{"a function of its own", "def urlparse(o):\n    return o\ndef show():\n    p = urlparse(request.json)\n" + check + get, true},
		{"a name of its own for it", "urlparse = make()\ndef show():\n    p = urlparse(request.json)\n" + check + get, true},
		{"with a type in the line of another", "def show():\n    p = urlparse(request.args['a'])\n    if 1: p: dict = request.json\n" + check + get, true},
		{"in a list on the left", "def show():\n    p = urlparse(request.args['a'])\n    [n, p] = request.json\n" + check + get, true},
		{"the rest of a list", "def show():\n    p = urlparse(request.args['a'])\n    n, *p = request.json\n" + check + get, true},
		{"behind a call", "def show():\n    p = urlparse(request.args['a'])\n    n[f(1)], p = request.json\n" + check + get, true},
		{"before another one in its line", "def show():\n    p = urlparse(request.args['a'])\n    n, p = request.json; q: int = 1\n" + check + get, true},
		{"from elsewhere", "from tools import read as urlparse\ndef show():\n    p = urlparse(request.json)\n" + check + get, true},
		{"of a module of its own", "from tools import urlsplit\ndef show():\n    l = request.args['link']\n    p = urlsplit(l)\n" + check + get, true},
		{"of an object of its own", "import tools\ndef show():\n    l = request.args['link']\n    p = tools.urlparse(l)\n" + check + get, true},
		{"imported nowhere", "x = 1\ndef show():\n    l = request.args['link']\n    p = urlsplit(l)\n" + check + get, true},
		{"a function of another library", "from urllib.parse import unquote as urlsplit\ndef show():\n    l = request.args['link']\n    p = urlsplit(l)\n" + check + get, true},
		{"by a parameter of that name", "def load(l, urlparse):\n    p = urlparse(l)\n" + check + "    requests.get(l)\ndef show():\n    load(request.args['link'], read)\n", true},
		{"by a module that is a parameter", "def load(l, urllib):\n    p = urllib.urlparse(l)\n" + check + "    requests.get(l)\ndef show():\n    load(request.args['link'], tools)\n", true},
		{"by one of a list", "def show():\n    for urlparse in readers:\n        pass\n    p = urlparse(request.args['link'])\n" + check + get, true},
		{"the text, with another host set", "def show():\n    l = request.args['link']\n    p = httpx.URL(l, host='a.example')\n    if p.host != 'a.example':\n        return\n    requests.get(l)\n", true},
		{"by another part of a library", "def show():\n    p = urllib.custom.urlparse(request.args['link'])\n" + check + get, true},
		{"by its full name", "def show():\n    p = urllib.parse.urlparse(request.args['link'])\n" + check + get, false},
		{"imported behind another statement", "import json; from urllib.parse import urlsplit as cut\ndef show():\n    p = cut(request.args['link'])\n" + check + get, false},
		{"another text by then", "def show():\n    l = request.args['a']\n    p = urlparse(l)\n    l = request.args['b']\n" + check + "    requests.get(l)\n", true},
		{"another text, parsed only sometimes", "def show():\n    b = request.args['b']\n    p = urlparse(request.args['a'])\n    if b:\n        p = urlparse(b)\n" + check + "    requests.get(b)\n", true},
	} {
		list := strings.ReplaceAll(c.src, "!= 'a.example'", "not in ('a.example', 'b.example')")
		for _, src := range []string{c.src, list} {
			src = "import requests, httpx, os, sys, urllib.parse\nfrom urllib.parse import urlparse\nfrom flask import request\n" + src
			if got := ssrfLines(t, "a.py", lexctx.LangPython, src); (len(got) > 0) != c.reported {
				t.Errorf("%s: reported on %v, want reported %v\n%s", c.name, got, c.reported, src)
			}
			if bare := pyCheck.ReplaceAllString(src, ""); !c.reported && (bare == src || len(ssrfLines(t, "a.py", lexctx.LangPython, bare)) == 0) {
				t.Errorf("%s: not reported without the check either\n%s", c.name, bare)
			}
		}
	}
}

func TestPythonParsedAddressesAreLinear(t *testing.T) {
	check := "    if p.hostname != 'a.example':\n        return\n"
	for _, line := range []string{check, "    p = urlparse(l)\n", "    log(p, (p, [p]))\n", "def g(l):\n    p = urlparse(l)\n" + check} {
		testenv.Linear(t, 300, func(n int) func() {
			src := []byte("def load(l):\n    p = urlparse(l)\n" + strings.Repeat(line, n) + check + "    requests.get(p)\n")
			return func() { hostAllowlistsFor(lexctx.LangPython, src) }
		})
	}
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte("from urllib.parse import urlparse\ndef load(l):\n    log(" + strings.Repeat("urlparse, ", 10*n) + ")\n    p = urlparse(l)\n" + check)
		return func() { hostAllowlistsFor(lexctx.LangPython, src) }
	})
	testenv.Linear(t, 300, func(n int) func() {
		src := []byte("def load(l):\n    log(" + space(n) + numbered(n, "u#, ") + ")\n" + numbered(n, "    u# = urlparse(l)\n    if u#.hostname != 'a.example':\n        return\n"))
		return func() { hostAllowlistsFor(lexctx.LangPython, src) }
	})
}
