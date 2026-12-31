package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

func TestAllowlistOffsets(t *testing.T) {
	checkHost := func(t *testing.T, src, guard string, checks []taint.HostAllowlist) {
		t.Helper()
		at := taint.CheckAt(strings.Index(src, guard))
		if len(checks) != 1 || !at.Known() || checks[0].Offset != at {
			t.Fatalf("want one check at %q, got %+v", guard, checks)
		}
	}
	t.Run("JavaScript host", func(t *testing.T) {
		src := []byte("const u = new URL(input);\nif (u.hostname !== 'files.example') return;\n")
		checkHost(t, string(src), "if (", hostAllowlistsFor(lexctx.LangJavaScript, src))
	})
	t.Run("Python host", func(t *testing.T) {
		src := []byte("from urllib.parse import urlparse\ndef load(input):\n    u = urlparse(input)\n    if u.hostname != 'files.example':\n        return\n")
		checkHost(t, string(src), "if u", hostAllowlistsFor(lexctx.LangPython, src))
	})
	t.Run("shell host", func(t *testing.T) {
		src := []byte("case \"$url\" in\n  https://files.example/*) ;;\n  *) exit 2 ;;\nesac\n")
		checkHost(t, string(src), "esac", hostAllowlistsFor(lexctx.LangShell, src))
	})
	t.Run("C# folder at byte zero", func(t *testing.T) {
		src := []byte("if (!file.StartsWith(root + Path.DirectorySeparatorChar)) return null;\n")
		checkHost(t, string(src), "if (", folderChecks(lexctx.LangCSharp, src))
	})
	t.Run("JavaScript folder", func(t *testing.T) {
		src := []byte("for (const item of req.body.files) {\nconst full = path.resolve(base, item);\n" +
			"if (!full.startsWith(base + path.sep)) continue;\nfs.readFile(full, cb);\n}\n")
		var checks []taint.HostAllowlist
		for _, unit := range ExtractUnits("route.js", lexctx.LangJavaScript, src) {
			checks = append(checks, unit.HostAllowlists...)
		}
		checkHost(t, string(src), "full.startsWith(", checks)
	})
	t.Run("fixed value", func(t *testing.T) {
		src := []byte("if (!['ready'].includes(value)) return;\n")
		checks := fixedListChecks(lexctx.LangJavaScript, src)
		if len(checks) != 1 || checks[0].Offset != taint.CheckAt(0) {
			t.Fatalf("want one fixed-value check at byte zero, got %+v", checks)
		}
	})
}
