package authz

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// A local name for the request's cookies or headers is that name only where
// it stands by itself, and only inside the block that binds it.
func TestClientValueLocalNameIsThatName(t *testing.T) {
	bound := "export async function one(request) {\n  const cookies = request.cookies;\n  if (cookies.role === \"admin\") return all;\n}\n"
	heads := "export async function two() {\n  const headers = await headers();\n  return headers.get(\"accept\");\n}\n"
	for _, c := range []cvCase{
		{"another object's headers", "src/server/a.ts", cvJSL,
			heads + "export async function f(upstream) {\n  if (upstream.headers.get(\"x-plan-tier\") === \"premium\") return cached;\n}\n", nil},
		{"after an optional dot or an index", "src/server/a.ts", cvJSL,
			"export async function f(request, jar) {\n  const cookies = request.cookies;\n  if (jar?.cookies.role === \"admin\") return 1;\n  if (jars[0].cookies.role === \"admin\") return 2;\n}\n", nil},
		{"another function's parameter", "src/server/a.ts", cvJSL,
			bound + "export function render(cookies) {\n  if (cookies.role === \"admin\") return panel;\n}\n", []int{3}},
		{"another function's own local", "src/server/a.ts", cvJSL,
			bound + "export function render(jar) {\n  const cookies = jar.read();\n  if (cookies.role === \"admin\") return panel;\n}\n", []int{3}},
		{"the headers outside the function that binds them", "src/server/a.ts", cvJSL,
			heads + "export function f(store) {\n  if (headers.get(\"x-plan-tier\") === \"premium\") return cached;\n}\n", nil},
		{"a callback inside the binding's block", "src/server/a.ts", cvJSL,
			"export async function f(request) {\n  const cookies = request.cookies;\n  return rows.map((row) => {\n    if (cookies.role === \"admin\") return row;\n  });\n}\n", []int{4}},
		{"a member keeps the decision", "src/server/a.ts", cvJSL,
			"export async function f(req) {\n  req.isAdmin = req.headers[\"x-user-role\"] === \"admin\";\n}\n", []int{2}},
		{"a PHP variable keeps the decision", "app/a.php", lexctx.LangPHP,
			"<?php\nfunction f() {\n  $isAdmin = $_COOKIE[\"role\"] === \"admin\";\n  return $isAdmin;\n}\n", []int{3}},
		{"a PHP property keeps the decision", "app/a.php", lexctx.LangPHP,
			"<?php\nfunction f() {\n  $this->isAdmin = $_COOKIE[\"role\"] === \"admin\";\n}\n", []int{3}},
	} {
		if got := cvLines(c.path, c.lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

// Many bound names must not cost names times the size of the file. This counts
// the bytes the scan reads: four times the file is about four times the work.
func TestClientValueManyBoundNames(t *testing.T) {
	work := func(size int) int64 {
		var b strings.Builder
		b.WriteString("export function f(request) {\n")
		for i := 0; b.Len() < size; i++ {
			fmt.Fprintf(&b, "  const c%dCookies = request.cookies;\n", i)
		}
		b.WriteString("  if (c0Cookies.role === \"admin\") return 1;\n}\n")
		src := []byte(b.String())
		stop := workcount.Start()
		got := scanClientValue("src/server/a.ts", cvJSL, src)
		counts := stop()
		if len(got) != 1 {
			t.Fatalf("findings: %d, want 1", len(got))
		}
		return counts[workcount.Rescan]
	}
	short, long := work(4_000), work(16_000)
	if short == 0 || long > 5*short {
		t.Errorf("%d bytes read for 4 KB, %d for 16 KB: want about four times", short, long)
	}
}

// Each line is asked only about the values that stand in its own window, and a
// kept comparison on a very long line is not read.
func TestClientValueLinesReadOnlyTheirWindow(t *testing.T) {
	work := func(n int) int64 {
		src := []byte("export function f(req) {\n" + strings.Repeat("  if (req.headers[\"x-role\"] === \"admin\") return 1;\n", n) + "}\n")
		stop := workcount.Start()
		got := scanClientValue("src/server/a.ts", cvJSL, src)
		counts := stop()
		if len(got) != n {
			t.Fatalf("findings: %d, want %d", len(got), n)
		}
		return counts[workcount.UseScan]
	}
	short, long := work(500), work(2_000)
	if short == 0 || long > 5*short {
		t.Errorf("%d values looked at for 500 lines, %d for 2,000: want about four times", short, long)
	}
	kept := "export function f(req) {\n  const a = [" + strings.Repeat("req.headers[\"x-role\"] === \"admin\", ", 200) + "0];\n}\n"
	if got := scanClientValue("src/server/a.ts", cvJSL, []byte(kept)); len(got) != 0 {
		t.Errorf("a kept comparison on a line of %d bytes: %d findings", len(kept), len(got))
	}
}

// One comparison is one finding, also where a line ending in a bracket runs on
// into the line that holds it; and the message names no line.
func TestClientValueOneComparisonOneFinding(t *testing.T) {
	const cmp = "req.headers[\"x-role\"] === \"admin\""
	for name, c := range map[string]struct {
		src  string
		want []int
	}{
		"kept on the next line":              {"export function f(req) {\n  const a = (\n    " + cmp + "\n  );\n}\n", []int{2}},
		"a kept line runs into one":          {"export function f(req) {\n  const allowed = check(\n    admin = " + cmp + ");\n}\n", []int{3}},
		"a returned call runs into a choice": {"export function f(req) {\n  return run(\n    " + cmp + " ? 1 : 0);\n}\n", []int{3}},
		"two comparisons":                    {"export function f(req) {\n  const a = " + cmp + ";\n  const b = " + cmp + ";\n}\n", []int{2, 3}},
	} {
		if got := cvLines("src/server/a.ts", cvJSL, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", name, got, c.want)
		}
	}
	src := "export function f(req) {\n  if (" + cmp + ") return 1;\n}\n"
	a, b := scanClientValue("a.ts", cvJSL, []byte(src)), scanClientValue("a.ts", cvJSL, []byte("\n\n"+src))
	if len(a) != 1 || len(b) != 1 || a[0].Message != b[0].Message {
		t.Errorf("the message changes when the line moves: %v, %v", a, b)
	}
}
