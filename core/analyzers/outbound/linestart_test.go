package outbound

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func lineStartCases() []struct {
	path, src string
	found     bool
} {
	return []struct {
		path, src string
		found     bool
	}{
		{"a.js", "const u = req.query.url;\nfetch(u);\n", true},
		{"a.js", "const u = req.query.url;\nif (isPrivate(u)) throw new Error('no');\nfetch(u);\n", false},
		{"a.js", "const u = req.query.url;\nif (isPrivate(u)) log(u);\nfetch(u);\n", true},
		{"a.js", "const u = req.query.url;\nif (!isPrivate(u))\nfetch(u);\n", false},
		{"a.js", "fetch(req.query.url);", true},
		{"a.js", "fetch(isPrivate(req.query.url) ? FALLBACK : req.query.url);\n", false},
		{"a.js", "const u = req.query.url;\nif (isPrivate(u)) throw new Error('no');\naxios.get(u);\n", false},
		{"a.py", "u = request.args.get('url')\nurlopen(u)\n", true},
		{"a.py", "u = request.args.get('url')\nif is_private(u):\n    raise ValueError()\nurlopen(u)\n", false},
		{"a.py", "u = request.args.get('url')\nif is_private(u):\n    log(u)\nurlopen(u)\n", true},
		{"a.py", "u = request.args.get('url')\nif is_private(u):\n    raise ValueError()\nrequests.get(u)\n", false},
	}
}

// A request may start at the very beginning of a line (#1515).
func TestRequestAtTheStartOfALine(t *testing.T) {
	for _, tc := range lineStartCases() {
		t.Run(tc.src, func(t *testing.T) {
			if found := len(ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src))) > 0; found != tc.found {
				t.Errorf("found %v, want %v", found, tc.found)
			}
		})
	}
}
