package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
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
