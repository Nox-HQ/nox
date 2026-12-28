package hardening

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
)

// #1519: a connection to 127.0.0.1 never leaves the machine, so nobody on the
// network can pose as the server.
func TestAContextThatStaysOnThisMachine(t *testing.T) {
	const ctx = "    ctx = ssl.create_default_context()\n    ctx.check_hostname = False\n    ctx.verify_mode = ssl.CERT_NONE\n"
	const imports = "import ssl, urllib.request, http.client\n\n"
	fn := func(sig, body string) string {
		return imports + "def local" + sig + ":\n" + strings.ReplaceAll(body, "CTX", ctx)
	}
	for _, c := range []struct {
		name, src string
		want      int
	}{
		{"address in a name", fn("(port)", "CTX    url = f\"https://127.0.0.1:{port}\"\n    return urllib.request.urlopen(url, context=ctx)\n"), 0},
		{"address in the call", fn("()", "CTX    with urllib.request.urlopen(\"https://127.0.0.1:8443/health\", context=ctx) as r:\n        return r.read()\n"), 0},
		{"IPv6", fn("()", "CTX    return urllib.request.urlopen('https://[::1]:8443/', context=ctx)\n"), 0},
		{"HTTPSConnection", fn("(port)", "CTX    return http.client.HTTPSConnection(\"127.0.0.1\", port, context=ctx)\n"), 0},
		{"over several lines", fn("(\n    port,\n)", "CTX\n    return urllib.request.urlopen(\n        f\"https://127.0.0.1:{port}/x\",\n        context=ctx,\n    )\n"), 0},

		{"the port of a server object", fn("(srv)", "CTX    return urllib.request.urlopen(f\"https://127.0.0.1:{srv.server_address[1]}/\", context=ctx)\n"), 0},
		{"a text with lines of its own", fn("()", "CTX    body = \"\"\"\n{}\n\"\"\"\n    return urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n"), 0},

		{"another address after such a text", fn("(u)", "CTX    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n    body = \"\"\"\n{}\n\"\"\"\n    urllib.request.urlopen(u, context=ctx)\n"), 2},
		{"perhaps a shared context", fn("(a)", strings.Replace(ctx, "context()", "context() if a else shared", 1)+"    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n"), 2},
		{"address set in one case", fn("(url, a)", "CTX    if a:\n        url = \"https://127.0.0.1\"\n    return urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"address of an inner function's caller", fn("()", "CTX    url = \"https://127.0.0.1\"\n    return lambda url: urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"address by default", fn("(\n    url=\"https://127.0.0.1\",\n)", "CTX    return urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"any text for a port", fn("(x)", "CTX    return urllib.request.urlopen(f\"https://127.0.0.1:{x}/\", context=ctx)\n"), 2},
		{"a choice on the next line", fn("(a, u)", "CTX    return urllib.request.urlopen(\"https://127.0.0.1\"\n        if a else u, context=ctx)\n"), 2},
		{"another address after an unindented list", fn("(u)", "CTX    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n    x = [\n1,\n]\n    urllib.request.urlopen(u, context=ctx)\n"), 2},
		{"address set in an inner function", fn("()", "CTX    def g():\n        url = \"https://127.0.0.1\"\n        return url\n    return urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"the name of a comprehension", fn("(us)", "CTX    url = \"https://127.0.0.1\"\n    return [urllib.request.urlopen(url, context=ctx) for url in us]\n"), 2},
		{"one of two names of a loop", fn("(us)", "CTX    url = \"https://127.0.0.1\"\n    for (a, url) in us:\n        urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"set by a with statement", fn("(p)", "CTX    url = \"https://127.0.0.1\"\n    with opened(p) as url:\n        urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"one of three names set together", fn("(v)", "CTX    url = \"https://127.0.0.1\"\n    a, url, b = v\n    urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"set in a condition", fn("(u)", "CTX    url = \"https://127.0.0.1\"\n    if (url := u):\n        urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"the name of an argument on its own line", fn("()", "CTX    configure(\n        url=\"https://127.0.0.1\"\n    )\n    urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"another address after a line that goes on", fn("(u)", "CTX    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n    x = 1 + \\\n2\n    urllib.request.urlopen(u, context=ctx)\n"), 2},
		{"an address a pattern sets", fn("(r)", "CTX    url = \"https://127.0.0.1\"\n    match r:\n        case Request(url):\n            pass\n    urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"a case that has nothing to do with it", fn("(r)", "CTX    url = \"https://127.0.0.1\"\n    match r:\n        case 200:\n            pass\n    urllib.request.urlopen(url, context=ctx)\n"), 0},
		{"a setting from a call with a named argument", fn("()", "    ctx = ssl.create_default_context()\n    ctx.minimum_version = pick(strict=True)\n    ctx.verify_mode = ssl.CERT_NONE\n    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n"), 0},
		{"a connection that gets another host", fn("(h)", "CTX    c = http.client.HTTPSConnection(\"127.0.0.1\", context=ctx)\n    c.host = h\n    c.request(\"GET\", \"/\")\n"), 2},
		{"another object's host, in another function", fn("()", "CTX    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n") + "\ndef g(o, h):\n    o.host = h\n", 0},
		{"a connection whose caller sets another host", fn("()", "CTX    return http.client.HTTPSConnection(\"127.0.0.1\", context=ctx)\n") + "\ndef g(h):\n    c = local()\n    c.host = h\n", 2},
		{"a context kept elsewhere too, over two lines", fn("(self)", "    self.ctx = \\\n    ctx = ssl.create_default_context()\n    ctx.check_hostname = False\n    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n"), 1},
		{"a function of its own called urlopen", fn("(u)", "CTX    urlopen(\"https://127.0.0.1\", context=ctx)\n"), 2},
		{"urlopen by its imported name", "from urllib.request import (\n    Request,\n    urlopen,\n)\n" + fn("()", "CTX    urlopen(\"https://127.0.0.1\", context=ctx)\n"), 0},
		{"a loop over several lines sets the address", fn("(p)", "CTX    url = \"https://127.0.0.1\"\n    for(\n        url, x\n    ) in p:\n        urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"a list made before, and a word looked for after", fn("(xs, k)", "CTX    url = \"https://127.0.0.1\"\n    ids = [x for x in xs]\n    urllib.request.urlopen(url, context=ctx)\n    if k in ids:\n        pass\n"), 0},
		{"urlopen handed over", "from urllib.request import urlopen\n" + fn("(urlopen)", "CTX    urlopen(\"https://127.0.0.1\", context=ctx)\n"), 2},
		{"urlopen defined again", "from urllib.request import urlopen\n" + fn("()", "CTX    urlopen(\"https://127.0.0.1\", context=ctx)\n") + "\ndef urlopen(u, context):\n    pass\n", 2},
		{"urllib handed over", fn("(urllib)", "CTX    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n"), 2},
		{"urllib of another package", "import ssl\nfrom mylib import urllib\n" + strings.TrimPrefix(fn("()", "CTX    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n"), imports), 2},
		{"another function under that name", "from mylib import fetch as urlopen\n" + fn("()", "CTX    urlopen(\"https://127.0.0.1\", context=ctx)\n"), 2},
		{"urlopen replaced", fn("()", "CTX    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n") + "\nurllib.request.urlopen = fetch\n", 2},
		{"a context of a function of its own", "def create_default_context():\n    return shared\n\n" + fn("()", "    ctx = create_default_context()\n    ctx.check_hostname = False\n    ctx.verify_mode = ssl.CERT_NONE\n    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n"), 2},
		{"a host set together with the port", fn("(h)", "CTX    c = http.client.HTTPSConnection(\"127.0.0.1\", context=ctx)\n    c.host, c.port = h, 443\n    c.request(\"GET\", \"/\")\n"), 2},
		{"one constructor replaced, the other used first", fn("()", localCall("SSLContext(ssl.PROTOCOL_TLS_CLIENT)")) + "\n" + fn("()", localCall("create_default_context()")) + "\nssl.create_default_context = shared\n", 2},
		{"handed out by locals()", fn("()", "CTX    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n    return locals()[\"ctx\"]\n"), 2},
		{"a setting shared with another context", fn("()", "    ctx = ssl.create_default_context()\n    ctx.verify_mode = remote.verify_mode = ssl.CERT_NONE\n    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n"), 1},
		{"a tunnel through it", fn("()", "CTX    c = http.client.HTTPSConnection(\"127.0.0.1\", 8443, context=ctx)\n    c.set_tunnel(\"example.org\", 443)\n    return c\n"), 2},
		{"a function too long to read", fn("()", "CTX    x = 1\n"+strings.Repeat("    x += 1\n", 2000)+"    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n"), 2},
		{"host from a parameter", fn("(host)", "CTX    return urllib.request.urlopen(f\"https://{host}/\", context=ctx)\n"), 2},
		{"address from a parameter", fn("(url)", "CTX    return urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"address set twice", fn("(u)", "CTX    url = \"https://127.0.0.1\"\n    if u:\n        url = u\n    return urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"address added to", fn("(u)", "CTX    url = \"https://127.0.0.1\"\n    url += u\n    return urllib.request.urlopen(url, context=ctx)\n"), 2},
		{"address continued", fn("(u)", "CTX    return urllib.request.urlopen(\"https://127.0.0.1\" + u, context=ctx)\n"), 2},
		{"only begins like it", fn("()", "CTX    return urllib.request.urlopen(\"https://127.0.0.1.example.com/\", context=ctx)\n"), 2},
		{"user part of another host", fn("()", "CTX    return urllib.request.urlopen(\"https://127.0.0.1:80@example.com/\", context=ctx)\n"), 2},
		{"localhost is looked up", fn("()", "CTX    return urllib.request.urlopen(\"https://localhost:8443/\", context=ctx)\n"), 2},
		{"another address too", fn("(u)", "CTX    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n    return urllib.request.urlopen(u, context=ctx)\n"), 2},
		{"the context is returned", fn("()", "CTX    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n    return ctx\n"), 2},
		{"the context is stored", fn("(self)", "CTX    self.ctx = ctx\n    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n"), 2},
		{"the context is global", imports + "def local():\n    global ctx\n" + ctx + "    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n", 2},
		{"never used", fn("()", "CTX    return 1\n"), 2},
		{"a context from outside", fn("(ctx)", "    ctx.check_hostname = False\n    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n"), 1},
		{"of the module", imports + strings.ReplaceAll(ctx, "    ", "") + "urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n", 2},
	} {
		n := 0
		for _, f := range scanSource(t, "tools/check.py", c.src) {
			if f.RuleID == ruleInsecureSkipVerify {
				n++
			}
		}
		if n != c.want {
			t.Errorf("%s: HARDEN-001 %d times, want %d", c.name, n, c.want)
		}
	}
}

// What concerns the whole file is read once, however many settings it has.
func TestAFileIsReadOnceForAllItsSettings(t *testing.T) {
	one := "def f():\n    ctx = ssl.create_default_context()\n    ctx.check_hostname = False\n    urlopen(\"https://127.0.0.1\", context=ctx)\n"
	code := "import ssl\nfrom urllib.request import urlopen\n" + strings.Repeat(one, 50)
	f := pyFile{content: []byte(code), code: code}
	settings := 0
	for at := 0; ; settings++ {
		i := strings.Index(code[at:], "ctx.check_hostname")
		if i < 0 {
			break
		}
		if !f.staysLocal(at + i) {
			t.Fatalf("the setting at %d is not local", at+i)
		}
		at += i + 1
	}
	if settings != 50 || f.reads != 1 {
		t.Errorf("read the file %d times for %d settings", f.reads, settings)
	}
}

// localCall makes a context with that constructor and uses it for this machine only.
func localCall(constructor string) string {
	return "    ctx = ssl." + constructor + "\n    ctx.check_hostname = False\n    ctx.verify_mode = ssl.CERT_NONE\n    urllib.request.urlopen(\"https://127.0.0.1\", context=ctx)\n"
}

// A function with as many settings and calls as fit is read once for them, not once for
// each of them with all the others.
func TestManySettingsOfOneContextAreReadOnce(t *testing.T) {
	code := "import ssl\nfrom urllib.request import urlopen\n\ndef f():\n ctx = ssl.create_default_context()\n url = \"https://127.0.0.1\"\n" +
		strings.Repeat(" ctx.check_hostname=False\n urlopen(url,context=ctx)\n", 300)
	stop := workcount.Start()
	f := pyFile{content: []byte(code), code: code}
	for at := 0; ; at++ {
		i := strings.Index(code[at:], "ctx.check_hostname")
		if i < 0 {
			break
		}
		at += i
		if !f.staysLocal(at) {
			t.Fatalf("the setting at %d is not local", at)
		}
	}
	// Each use looks back through the function a few times; for each setting it would be billions.
	if work := stop()[workcount.UseScan]; work == 0 || work > int64(10*600*len(code)) {
		t.Errorf("read %d bytes of a function of %d", work, len(code))
	}
}
