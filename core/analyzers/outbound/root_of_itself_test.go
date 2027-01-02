package outbound

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A root that is built from itself, or from what is built from it, is not fixed.
func TestARootBuiltFromItself(t *testing.T) {
	py := func(lines string) string {
		return "import requests\n\ndef load(item):\n" + lines + "    return requests.get(image_url).json()\n"
	}
	js := func(lines string) string {
		return "async function load(id) {\n" + lines + "  const answer = await fetch(imageUrl);\n  return answer.json();\n}\n"
	}
	for name, c := range map[string]struct {
		file, src string
		want      int
	}{
		"Python, itself":     {"a.py", py("    base = f\"{base}/v1\"\n    image_url = f\"{base}/items\"\n"), 1},
		"Python, two":        {"a.py", py("    base = f\"{root}/v1\"\n    root = f\"{base}/v1\"\n    image_url = f\"{base}/items\"\n"), 1},
		"Python, the URL":    {"a.py", py("    image_url = f\"{image_url}/items\"\n"), 1},
		"Python, fixed":      {"a.py", py("    base = \"https://a.example.com/v1\"\n    image_url = f\"{base}/items\"\n"), 0},
		"Python, two fixed":  {"a.py", py("    root = \"https://a.example.com/v1\"\n    base = f\"{root}/v2\"\n    image_url = f\"{base}/items\"\n"), 0},
		"JavaScript, itself": {"a.js", js("  const base = `${base}/v1`;\n  const imageUrl = `${base}/items`;\n"), 1},
		"JavaScript, fixed":  {"a.js", js("  const base = `https://a.example.com/v1`;\n  const imageUrl = `${base}/items`;\n"), 0},
	} {
		if got := ScanFile("src/"+c.file, lexctx.LangFromPath(c.file), []byte(c.src)); len(got) != c.want {
			t.Errorf("%s: %d findings, want %d", name, len(got), c.want)
		}
	}
}
