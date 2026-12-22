package lexctx

import (
	"strings"
	"testing"
)

// A template's ${ } holds an expression, so a regex or a comment in it is read
// as one. A quote inside either used to open a string that ran on to the end of
// the line or the template, and hid the code after it.
func TestJSInterpolationRegexAndComments(t *testing.T) {
	tests := []struct {
		name, src string
		code      []string // must be code
		notCode   []string // must not be
	}{
		{"quote in a regex", "f(`\"${s.replace(/\"/g, '\"\"')}\"`); after(); g(`x`);", []string{"s.replace(", "after()", "g("}, []string{`/"/g`}},
		{"backtick in a regex", "f(`${s.replace(/`/g, '')}`); after();", []string{"s.replace(", "after()"}, []string{"/`/g"}},
		{"brace in a regex", "f(`${s.replace(/}/g, '')}`); after();", []string{"after()"}, []string{"/}/g"}},
		{"regex first in the field", "f(`${/'/.test(s)}`); after();", []string{".test(s)", "after()"}, []string{"/'/"}},
		{"slash in a character class", "f(`${s.split(/[/']/).length}`); after();", []string{".length", "after()"}, []string{"/[/']/"}},
		{"division", "f(`${total / 2} of ${n / 3}`); after();", []string{"total / 2", "n / 3", "after()"}, nil},
		{"division after a dollar name", "f(`${$in / 2 + '/'}`); after();", []string{"/ 2", "after()"}, nil},
		{"division after a call", "f(`${sum(a) / b.length + '/'}`); after();", []string{"/ b.length", "after()"}, nil},
		{"division after a string", "f(`${'8' / two / 'x'}`); after();", []string{"/ two /", "after()"}, nil},
		{"division after a template", "f(`${`8` / two}`); after();", []string{"/ two", "after()"}, nil},
		{"block comment", "f(`${a /* don't } */ + b}`); after();", []string{"+ b", "after()"}, []string{"don't }"}},
		{"line comment", "f(`${a // don't }\n + b}`); after();", []string{"+ b", "after()"}, []string{"don't }"}},
		{"line comment with a slash", "f(`${a // and/or don't }\n + b}`); after();", []string{"+ b", "after()"}, []string{"don't }"}},
		{"regex in a nested template", "f(`${`${s.replace(/'/g, '')}`}`); after();", []string{"after()"}, []string{"/'/g"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			masked := string(MaskNonCode(LangJavaScript, []byte(tc.src)))
			if len(masked) != len(tc.src) {
				t.Fatalf("masking changed the length: %d, want %d", len(masked), len(tc.src))
			}
			for _, s := range tc.code {
				if i := strings.LastIndex(tc.src, s); i < 0 || masked[i:i+len(s)] != s {
					t.Errorf("%q is not code in %q", s, masked)
				}
			}
			for _, s := range tc.notCode {
				if i := strings.LastIndex(tc.src, s); i < 0 || strings.TrimSpace(masked[i:i+len(s)]) != "" {
					t.Errorf("%q is code in %q", s, masked)
				}
			}
		})
	}
}

// Whether a slash starts a regex depends on what stands before it: never after
// a value, always after an operator or a keyword that takes an expression.
func TestJSRegexOrDivision(t *testing.T) {
	tests := []struct {
		name, src, sub string
		code           bool
	}{
		{"self-closing tag after an attribute", `a = <img src="x" />; b = token / 2;`, "b = token", true},
		{"closing tag", `a = <b>{x}</b>; c = token;`, "c = token", true},
		{"division after a double-quoted string", `a = "8" / two / three;`, "two", true},
		{"division after a template", "a = `8` / two / three;", "two", true},
		{"return", `return /["']/.test(token);`, ".test(token)", true},
		{"return reads its regex", `return /["']/.test(token);`, `["']`, false},
		{"typeof, no space", `x = typeof/'/;after()`, "after()", true},
		{"case", "case /`/.test(a): token();", "token()", true},
		{"arrow in a return", "return /`/g; }\nfunction g() { token(); }", "token()", true},
		{"a name that ends like a keyword", `x = myreturn / two / three;`, "two", true},
		{"a property named like a keyword", `x = o.return / two / three;`, "two", true},
		{"a name that ends in a keyword after a dollar", `x = $return / two; three();`, "three()", true},
		{"a name with a dollar inside", `x = x$case / two; three();`, "three()", true},
		{"a name that ends in a dollar", `x = total$ / two; three();`, "three()", true},
		{"a private name", `x = this.#in / two; three();`, "three()", true},
		{"a letter outside ASCII before a keyword", `x = éin / two; three();`, "three()", true},
		{"a name that ends outside ASCII", `x = café / two; three();`, "three()", true},
		{"a property named like a keyword, spaced", `x = o . in / two; three();`, "three()", true},
		{"a keyword after a spread", `x = [...typeof /'/, three()];`, "three()", true},
		{"a value", `x = total / two / three;`, "two", true},
		{"after a call", `x = f() / two / three;`, "two", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			masked := string(MaskNonCode(LangJavaScript, []byte(tc.src)))
			i := strings.Index(tc.src, tc.sub)
			if got := masked[i:i+len(tc.sub)] == tc.sub; got != tc.code {
				t.Errorf("%q code = %v, want %v; masked %q", tc.sub, got, tc.code, masked)
			}
		})
	}
}
