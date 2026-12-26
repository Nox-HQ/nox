package report

import "testing"

func TestVisible(t *testing.T) {
	for text, want := range map[string]string{
		"a b/é世.go":    "a b/é世.go",
		"a\\b":         "a\\b",
		"a\n::b\r\n":   `a\n::b\r\n`,
		"a\u2028b\x1b": `a\u2028b\x1b`,
	} {
		if got := Visible(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}
