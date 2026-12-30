package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

func reportsRule(t *testing.T, file string, lang lexctx.Lang, src, rule string) bool {
	t.Helper()
	return slices.ContainsFunc(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(file, lang, []byte(src))), func(f taint.Flow) bool {
		return f.Sink.RuleID == rule
	})
}

// A return ends with its line in JavaScript, so an if below it is a statement of its own (#1619).
func TestAGuardBelowABareReturn(t *testing.T) {
	const check = "if (u.hostname !== 'a.example') return\n"
	for _, c := range []struct {
		name, body string
		reported   bool
	}{
		{"a bare return", "if (disabled) return\n  " + check, false},
		{"with a remark", "if (disabled) return // off\n\n  " + check, false},
		{"with a remark over lines", "if (disabled) return /* off\n  */ " + check, false},
		{"on a line of its own", "if (disabled)\n    return\n  " + check, false},
		{"with a semicolon", "if (disabled) return;\n  " + check, false},

		{"no check", "if (disabled) return\n  log(u.hostname)\n", true},
		{"a check that belongs to the if above it", "if (strict)\n    " + check, true},
		{"to an else", "if (disabled) log(1)\n  else\n    " + check, true},
		{"to a loop", "for (const a of all)\n    " + check, true},
		{"another host", "if (disabled) return\n  if (v.hostname !== 'a.example') return\n", true},
	} {
		src := "app.post('/a', (req) => {\n  const u = new URL(req.body.link)\n  " + c.body + "  fetch(u.href)\n})\n"
		if got := reportsRule(t, "a.js", lexctx.LangJavaScript, src, "TAINT-006"); got != c.reported {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.reported)
		}
	}
	// Elsewhere a return takes the value from the next line.
	if startsStatementIn(lexctx.LangSwift, "return\nif a { b() }") {
		t.Error("an if behind a return is a statement of its own in Swift")
	}
}

func startsStatementIn(lang lexctx.Lang, code string) bool {
	return startsStatement(lang, code, code, strings.Index(code, "if"))
}
