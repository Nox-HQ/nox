package tui

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"

	"github.com/nox-hq/nox/core/catalog"
	"github.com/nox-hq/nox/core/detail"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/settle"
)

// adviceRows returns the rows of the view under "How to settle it", at a width of the terminal.
func adviceRows(t *testing.T, rule, file string, width int, cat map[string]catalog.RuleMeta) []string {
	t.Helper()
	fs := findings.NewFindingSet()
	fs.Add(findings.Finding{RuleID: rule, Location: findings.Location{FilePath: file, StartLine: 1}})
	m := New(detail.LoadFromSet(fs, t.TempDir()), cat, 1)
	m.width = width
	_, rest, ok := strings.Cut(renderDetail(m), "How to settle it\n")
	if !ok {
		t.Fatalf("%s in %s: no advice in the view", rule, file)
	}
	rest, _, _ = strings.Cut(rest, "\n References\n")
	return strings.Split(rest, "\n")
}

// The view cuts off what is longer than the terminal, so each safe form has to fit in it, whole. At 80
// columns it is broken only at spaces outside strings: joined again, it is the same code.
func TestTheWholeSafeFormIsInTheView(t *testing.T) {
	files := map[string]string{"Python": "a.py", "JavaScript and TypeScript": "a.js", "Go": "a.go", "Java": "a.java", "C#": "a.cs", "Ruby": "a.rb"}
	squeeze := func(s string) string { return strings.Join(strings.Fields(s), "") }
	cat, seen := catalog.Catalog(), 0
	for _, rule := range slices.Sorted(maps.Keys(cat)) {
		for _, form := range settle.Forms(rule) {
			file, ok := files[form.Language]
			if !ok {
				t.Fatalf("no file for %s", form.Language)
			}
			seen++
			for _, width := range []int{80, 120, 40} {
				rows := adviceRows(t, rule, file, width, cat)
				for i, row := range rows {
					if lipgloss.Width(row) > width {
						t.Errorf("%s %s: a row is cut at %d columns: %q", rule, form.Language, width, row)
					}
					rows[i] = strings.TrimSpace(row)
				}
				got, want := strings.Join(rows, " "), strings.Join(strings.Fields(form.Code), " ")
				if width < 80 { // too narrow to break only at spaces
					got, want = squeeze(got), squeeze(want)
				}
				if !strings.Contains(got, want) {
					t.Errorf("%s %s: the form is not whole at %d columns:\n%s\nwant\n%s", rule, form.Language, width, strings.Join(rows, "\n"), form.Code)
				}
			}
		}
	}
	if seen == 0 {
		t.Fatal("no form was looked at")
	}
}

func TestWrapCode(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		width      int
		want       string
	}{
		{"short", "    a(b, c)", 40, "       a(b, c)\n"},
		{"at a space in the code", `f("a b c", value)`, 14, "f(\"a b c\",\n    value)\n"},
		{"an escaped quote", `f("a\" b", value)`, 14, "f(\"a\\\" b\",\n    value)\n"},
		{"no space to break at", "abcdefghij", 6, "abcdef\n    gh\n    ij\n"},
		{"narrower than the indent", "abc", 1, "a\n    b\n    c\n"},
	} {
		indent := ""
		if tc.name == "short" {
			indent = "   "
		}
		if got := wrapCode(tc.line, tc.width, indent); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
