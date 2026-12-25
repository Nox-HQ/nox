package outbound

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// An address that is built, but not requested at a host the user picks (#1415).
func TestSSRFNoRequest(t *testing.T) {
	java := func(body string) string {
		return "class A {\n  Object send(@RequestParam String redirectUrl) {\n" + body + "  }\n}\n"
	}
	py := func(params, body string) string {
		return "def load(" + params + "):\n" + body + "    return requests.get(image_url)\n"
	}
	for _, tc := range []struct {
		name, path, src string
		reported        bool
	}{
		// A redirect sends the browser there, not the server.
		{"redirect", "A.java", java("    return HttpResponse.seeOther(URI.create(redirectUrl == null ? \"/\" : redirectUrl));\n"), false},
		{"location header", "A.java", java("    return ResponseEntity.status(302).location(URI.create(redirectUrl)).build();\n"), false},
		{"given to another call", "A.java", java("    return loader.load(URI.create(redirectUrl));\n"), true},
		{"own method called redirect", "A.java", java("    return redirect(URI.create(redirectUrl));\n"), true},
		// A parsed address of which only parts are read.
		{"part of it read at once", "A.java", java("    return new URL(redirectUrl).getPath();\n"), false},
		{"opened at once", "A.java", java("    return new URL(redirectUrl).openStream();\n"), true},
		{"only parts of the local read", "A.java", java("    URL url = new URL(redirectUrl);\n    String p = url.getPath();\n    return p + url.getHost();\n"), false},
		{"parsed, and no use in sight", "A.java", java("    URL url = new URL(redirectUrl);\n    return \"ok\";\n"), true},
		{"part read, then opened", "A.java", java("    URL url = new URL(redirectUrl);\n    log(url.getHost());\n    return url.openStream();\n"), true},
		{"part read, then handed on", "A.java", java("    URL url = new URL(redirectUrl);\n    log(url.getHost());\n    return loader.load(url);\n"), true},
		{"part read, kept in a field", "A.java", java("    url = new URL(redirectUrl);\n    return url.getHost();\n"), true},
		// A name that sounds like a user's address, with the host in plain sight.
		{"fixed host", "a.py", py("name", "    image_url = f'https://img.example.com/{name}.png'\n"), false},
		{"fixed host in a constant", "a.py", py("name", "    root = 'https://example.com/releases'\n    image_url = f'{root}/{name}.zip'\n"), false},
		{"fixed host, joined", "A.java", "class A {\n  void send(String name) {\n    String imageUrl = \"https://img.example.com/\" + name;\n    b.uri(imageUrl);\n  }\n}\n", false},
		{"host not finished", "a.py", py("name", "    image_url = f'https://img.example.com{name}'\n"), true},
		{"host not finished in a constant", "a.py", py("name", "    root = 'https://example.com'\n    image_url = f'{root}{name}'\n"), true},
		{"fixed only when missing", "a.py", py("image_url", "    if not image_url:\n        image_url = 'https://img.example.com/none.png'\n"), true},
		{"fixed as the default of a parameter", "a.py", py("image_url='https://img.example.com/none.png'", ""), true},
		{"fixed as the default of a parameter, on its own line", "a.py", py("\n    image_url='https://img.example.com/none.png'\n", ""), true},
		{"fixed in one place of two", "a.py", py("body", "    image_url = 'https://img.example.com/none.png'\n    if body:\n        image_url = body['x']\n"), true},
		{"fixed as the default of a request field", "server/a.ts", "const { imageUrl = \"https://img.example.com/none.png\" } = req.body;\nawait fetch(imageUrl);\n", true},
		{"fixed as the default of the last request field", "server/a.ts", "const {\n  id,\n  imageUrl = \"https://img.example.com/none.png\"\n} = req.body;\nawait fetch(imageUrl);\n", true},
		{"fixed as the default of a request field, comma after", "server/a.ts", "const {\n  imageUrl = \"https://img.example.com/none.png\",\n} = req.body;\nawait fetch(imageUrl);\n", true},
		{"fixed as the default of a request field, another after it", "server/a.ts", "const {\n  imageUrl = \"https://img.example.com/none.png\",\n  id,\n} = req.body;\nawait fetch(imageUrl);\n", true},
		{"fixed as the default of a parameter, with a comment", "a.py", py("\n    image_url='https://img.example.com/none.png',  # a picture\n    size=1\n", ""), true},
		{"fixed in a field", "server/a.ts", "hook.imageUrl = \"https://img.example.com/none.png\";\nawait fetch(hook.imageUrl);\n", true},
		{"built on itself", "a.py", py("image_url", "    image_url = f'{image_url}/x'\n"), true},
		{"built on each other", "a.py", py("name", "    image_url = f'{root}/x'\n    root = f'{image_url}/x'\n"), true},
		{"root set in one place of two", "a.py", py("body", "    root = 'https://example.com/a'\n    if body:\n        root = body.host\n    image_url = f'{root}/x'\n"), true},
		{"root is a parameter", "a.py", py("root='https://example.com/a'", "    image_url = f'{root}/x'\n"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src))
			if (len(got) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v\n%s", len(got) > 0, tc.reported, tc.src)
			}
		})
	}
}
