package filectl

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A name that is set again from itself is what it was before: the line above counts, not the same one
// once more.
func TestANameThatIsSetAgain(t *testing.T) {
	const (
		goHead = "package a\n\nconst root = \"/srv/files\"\n\nfunc save(w http.ResponseWriter, r *http.Request) {\n\t"
		goTail = "\n\tos.WriteFile(filepath.Join(root, name), []byte(\"x\"), 0o600)\n}\n"
		pyHead = "BASE = \"/srv/files\"\n\ndef save():\n    "
		pyTail = "\n    open(os.path.join(BASE, name), \"w\").write(\"x\")\n"
		jsHead = "const root = '/srv/files';\nfunction save(req, res) {\n  "
		jsTail = "\n  fs.writeFileSync(path.join(root, name), 'x');\n}\n"
		read   = "name := r.URL.Query().Get(\"name\")\n\t"
	)
	many := strings.Repeat("name = str(name)\n    ", 300)
	for _, c := range []struct {
		name, file, src string
		want            int
	}{
		{"cleaned into itself", "a.go", goHead + read + "name = filepath.Clean(name)" + goTail, 1},
		{"cleaned twice", "a.go", goHead + read + "name = filepath.Clean(name)\n\tname = filepath.Clean(name)" + goTail, 1},
		{"itself", "a.go", goHead + read + "name = name" + goTail, 1},
		{"over another name", "a.go", goHead + read + "other := name\n\tname = other" + goTail, 1},
		{"two that swap, from the request", "a.go", goHead + read + "b := name\n\tname = b\n\tb = name" + goTail, 1},
		{"two that swap, never set", "a.go", goHead + "name = b\n\tb = name" + goTail, 0},
		{"three in a ring", "a.go", goHead + "name = b\n\tb = c\n\tc = name" + goTail, 0},
		{"its last part", "a.go", goHead + read + "name = filepath.Base(name)" + goTail, 0},
		{"a text", "a.py", pyHead + "name = request.args[\"name\"]\n    name = str(name)" + pyTail, 1},
		{"a text, swapped", "a.py", pyHead + "name = str(other)\n    other = str(name)" + pyTail, 0},
		{"a text, 300 times", "a.py", pyHead + "name = request.args[\"name\"]\n    " + many + "name = str(name)" + pyTail, 0},
		{"a text in JavaScript", "a.js", jsHead + "let name = req.query.name;\n  name = String(name);" + jsTail, 1},
		{"swapped in JavaScript", "a.js", jsHead + "let name = b;\n  b = name;" + jsTail, 0},
		{"the whole path into itself", "a.py", pyHead + "name = os.path.join(BASE, name)\n    open(name, \"w\").write(\"x\")\n", 0},
		{"the folder into itself", "a.py", pyHead + "base = os.path.join(base, \"a\")\n    name = request.args[\"name\"]\n    open(os.path.join(base, name), \"w\").write(\"x\")\n", 1},
	} {
		if got := ScanFile("src/"+c.file, lexctx.LangFromPath(c.file), []byte(c.src)); len(got) != c.want {
			t.Errorf("%s: %d findings, want %d", c.name, len(got), c.want)
		}
	}
}
