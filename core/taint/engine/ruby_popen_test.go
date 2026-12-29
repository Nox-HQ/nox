package engine

import (
	"bytes"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// A shell that is opened on one line gets its input on the next (#1588).
func TestRubyShellOpenedOnTheLineBefore(t *testing.T) {
	for _, c := range []struct {
		name, body, want string
	}{
		{"one line", "IO.popen(\"sh\", \"w\").write(v)", "TAINT-002"},
		{"dot on the next line", "IO.popen(\"sh\", \"w\")\n    .write(v)", "TAINT-002"},
		{"dot at the end", "IO.popen(\"sh\", \"w\").\n    write(v)", "TAINT-002"},
		{"safe navigation", "IO.popen(\"sh\", \"w\")\n    &.write(v)", "TAINT-002"},
		{"comments between", "IO.popen(\"sh\", \"w\") # open\n    # and write\n    .write(v)", "TAINT-002"},
		{"dot and a comment", "IO.popen(\"sh\", \"w\"). # open\n    write(v)", "TAINT-002"},
		{"three lines", "IO.popen(\"sh\", \"w\")\n    .tap { log }\n    .write(v)", "TAINT-002"},
		{"a shell in a list", "IO.popen([\"/bin/bash\", \"-s\"], \"w\")\n    .write(v)", "TAINT-002"},

		{"no shell", "IO.popen(\"cat\", \"w\")\n    .write(v)", ""},
		{"no input", "IO.popen(\"sh\", \"w\")\n    .write(\"ls\")\n  log(v)", ""},
		{"a list that ends in a range", "IO.popen(\"sh\", \"w\")\n  (1..)\n  log(v)", ""},
		// Every other chain is read line by line: read as one, the fixed text of Arel.sql
		// would be blamed for the bound value beside it.
		{"a query with a bound value", "Article\n    .order(Arel.sql(\"published_at DESC\"))\n    .limit(v)", ""},
	} {
		src := "def show\n  v = params[:v]\n  " + c.body + "\nend\n"
		got := strings.Join(ruleIDs(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.rb", lexctx.LangRuby, []byte(src)))), ",")
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// A chain is joined up to a limit: with every line, the text so far was written out again.
func TestRubyShellWithALongChain(t *testing.T) {
	chain := func(n int, last string) []byte {
		return []byte("def show\n  v = params[:v]\n  IO.popen(\"sh\", \"w\")\n" + strings.Repeat("    .a(1)\n", n) + last + "end\n")
	}
	found := func(n int) bool {
		units := ExtractUnits("a.rb", lexctx.LangRuby, chain(n, "    .write(v)\n"))
		return len(NewStructuralEngine(nil).AnalyzeFile(units)) > 0
	}
	if !found(maxShellChain-1) || found(maxShellChain) {
		t.Errorf("a chain of %d lines should be read to its end, and no longer one", maxShellChain)
	}
	for name, src := range map[string]func(n int) []byte{
		"one chain":   func(n int) []byte { return chain(n*maxShellChain, "") },
		"many chains": func(n int) []byte { return bytes.Repeat(chain(maxShellChain, ""), n) },
	} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 10, func(n int) func() {
				file := src(n)
				return func() { NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.rb", lexctx.LangRuby, file)) }
			})
		})
	}
}
