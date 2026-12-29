package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// A Ruby call that goes on in the next line (#1588): each call is judged by its own
// arguments and reported on its own line.
func TestRubyCallsOverSeveralLines(t *testing.T) {
	for _, c := range []struct{ name, src, want string }{
		{"the receiver above", "Open3\n  .capture3(v)", "TAINT-002:5"},
		{"the dot above", "Open3.\n  capture3(v)", "TAINT-002:5"},
		{"a comment between", "Open3\n  # why\n  .capture3(v)", "TAINT-002:6"},
		{"three lines", "Net::HTTP\n  .itself\n  .get(v)\nFile\n  .read(v)", "TAINT-004:8"},
		{"kept", "out = Open3\n  .capture3(v)", "TAINT-002:5"},
		{"a value comes in below", "q = String\n  .new(\"select \")\n  .concat(v)\nItem.find_by_sql(q)", "TAINT-001:7"},
		{"in an instance variable", "@q = base(1)\n  .concat(v)\nItem.find_by_sql(@q)", "TAINT-001:6"},
		{"set if it is empty", "@q ||= base(1)\n  &.concat(v)\nItem.find_by_sql(@q)", "TAINT-001:6"},
		{"two in one chain", "x = Item\n  .where(\"a = #{v}\")\n  .where(\"b = #{v}\")", "TAINT-001:5 TAINT-001:6"},
		{"without a name", "Item\n  .joins(:a)\n  .where(\"a = #{v}\")", "TAINT-001:6"},

		{"a fixed text beside a bound value", "x = Item\n  .where(id: v)\n  .order(Arel.sql(\"a DESC\"))", ""},
		{"and the other way round", "x = Item\n  .order(Arel.sql(\"a DESC\"))\n  .where(id: v)", ""},
		{"without a name, both", "Item\n  .where(id: v)\n  .order(Arel.sql(\"a DESC\"))\n  .where(\"b = 1\")", ""},
		{"a fixed condition behind", "x = Item\n  .where(id: v)\n  .where(\"b = 1\")\n  .delete_all", ""},
		{"two calls in a line", "x = Item.where(id: v)\n  .group(:a).order(Arel.sql(\"a DESC\"))\n  .where(\"b = 1\").to_a", ""},
		{"a text in two parts", "x = Item.where(id: v)\n  .order(Arel.sql(\"a, \" \\\n    \"b\"))\n  .to_a", ""},
		{"a constant as the text", "x = Item.where(id: v)\n  .where(CLAUSE, a: v)", ""},
		{"a text from outside beside values", "x = Item.where(id: 1)\n  .where(v, a: v).to_a", "TAINT-001:5"},
		{"built into the fixed text", "x = Item.where(id: 1)\n  .group(:a).order(Arel.sql(\"#{v} DESC\")).to_a", "TAINT-001:5"},
		{"two texts that are not read, beside values", "Item.connection.select_all(<<~A + <<~B, 'n', v)\n  select 1\nA\n  , 2\nB", "TAINT-001:4"},
		{"set in another method", "@q = Item.where(id: v)\n  .order(Arel.sql(\"a DESC\"))\nend\ndef other\n@q.to_a", ""},
		{"through two methods", "@n = v\nend\ndef other\n@rows = Item\n  .where(\"a = #{@n}\")\nend\ndef third\n@rows.to_a", "TAINT-001:8"},
		{"set in another method, used here", "@q = \"a = #{v}\"\nend\ndef other\nItem.where(@q)", "TAINT-001:7"},
		{"behind the end of a block", "x = rows(1).map do |r|\n  r\nend\n  .join\nItem.find_by_sql(x)", ""},
		{"a range", "x = 1\n..v", ""},
	} {
		src := "class C < ApplicationController\ndef show\nv = params[:v]\n" + c.src + "\nend\nend\n"
		var got []string
		for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("c.rb", lexctx.LangRuby, []byte(src))) {
			got = append(got, fmt.Sprintf("%s:%d", f.Sink.RuleID, f.SinkLine))
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: got %v, want %v\n%s", c.name, got, c.want, src)
		}
	}
}

func TestRubyChainsAreLinear(t *testing.T) {
	for _, line := range []string{"  .a\n", "  .a(v)\n"} {
		testenv.Linear(t, 500, func(n int) func() {
			src := []byte("def show\nx = Item\n" + strings.Repeat(line, n) + "end\n")
			return func() { ExtractUnits("c.rb", lexctx.LangRuby, src) }
		})
	}
	// Neither a long name nor a wide margin is written out for every line.
	for _, head := range []func(n int) string{
		func(n int) string { return strings.Repeat("a", 20*n) + " = x(1)\n" },
		func(n int) string { return strings.Repeat(" ", 20*n) + "y = x(1)\n" },
	} {
		size := func(n int) (total int) {
			for _, ll := range followRubyChains(plainLines(head(n) + strings.Repeat("  .a(v)\n", n))) {
				total += len(ll.code)
			}
			return total
		}
		if one, four := size(500), size(2000); four > 5*one {
			t.Errorf("500 lines give %d bytes, and 2,000 give %d", one, four)
		}
	}
}

func plainLines(src string) (out []logicalLine) {
	for i, l := range strings.Split(src, "\n") {
		out = append(out, logicalLine{line: i + 1, code: l, raw: l})
	}
	return out
}
