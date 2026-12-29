package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// A text written as <<~SQL is judged like the same text in quotes (#1607).
func TestRubyHeredocIsReadAsText(t *testing.T) {
	for _, c := range []struct{ name, src, want string }{
		{"in the call", "Item.find_by_sql(<<~SQL)\n  select '#{v}'\nSQL", "TAINT-001:4"},
		{"in a variable", "q = <<~SQL\n  select\n  '#{v}'\nSQL\nItem.find_by_sql(q)", "TAINT-001:8"},
		{"without parentheses", "Item.find_by_sql <<~SQL\n  select '#{v}'\nSQL", "TAINT-001:4"},
		{"with a dash", "Item.find_by_sql(<<-SQL)\n  select '#{v}'\n  SQL", "TAINT-001:4"},
		{"with neither", "Item.find_by_sql(<<SQL)\n  select '#{v}'\nSQL", "TAINT-001:4"},
		{"in double quotes", "Item.find_by_sql(<<~\"SQL\")\n  select '#{v}'\nSQL", "TAINT-001:4"},
		{"with a call behind", "Item.find_by_sql(<<~SQL.squish)\n  select '#{v}'\nSQL", "TAINT-001:4"},
		{"beside bound values", "Item.connection.select_all(<<~SQL, 'n', [1])\n  select '#{v}'\nSQL", "TAINT-001:4"},
		{"the call goes on below", "Item.connection.select_all(\n  <<~SQL,\n    select '#{v}'\n  SQL\n  'n'\n)", "TAINT-001:4"},
		{"quotes in the text", "Item.find_by_sql(<<~SQL)\n  select \"a\" from \"b\n  where c = '#{v}'\nSQL", "TAINT-001:4"},
		{"quotes in the value", "Item.find_by_sql(<<~SQL)\n  select #{v.join(\", \")}\nSQL", "TAINT-001:4"},
		{"a block in the value", "Item.find_by_sql(<<~SQL)\n  select #{v.map { |x| \"'#{x}'\" }.join} \"\nSQL", "TAINT-001:4"},
		{"the line below", "Item.find_by_sql(<<~SQL)\n  select 1\nSQL\nItem.find_by_sql(\"a #{v}\")", "TAINT-001:7"},
		{"a shell text", "system(<<~CMD)\n  ls #{v}\nCMD", "TAINT-002:4"},

		{"fixed text", "Item.find_by_sql(<<~SQL)\n  select v from \"v\" where it's v\nSQL", ""},
		{"in single quotes", "Item.find_by_sql(<<~'SQL')\n  select 'a' \\ '#{v}'\nSQL", ""},
		{"escaped", "Item.find_by_sql(<<~SQL)\n  select '\\#{v}' \\\"\nSQL", ""},
		{"bound", "Item.connection.select_all(<<~SQL, 'n', v)\n  select 1\nSQL", ""},
		{"bound, over lines", "Item.connection.select_all(\n  <<~SQL,\n    select 1\n  SQL\n  'n', v\n)", ""},
		{"another value built in", "Item.where(id: v).order(Arel.sql(<<~SQL)).to_a\n  #{TABLE}.a desc\nSQL", ""},
		{"empty", "Item.find_by_sql(<<~SQL)\nSQL", ""},
		{"a number", "Item.find_by_sql(<<~SQL)\n  select #{v.to_i}\nSQL", ""},
		{"an append", "LIST <<ITEM\nItem.where(id: v)\nITEM = 1", ""},
	} {
		src := "class C < ApplicationController\ndef show\nv = params[:v]\n" + c.src + "\nend\nend\n"
		var got []string
		for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("c.rb", lexctx.LangRuby, []byte(src))) {
			got = append(got, fmt.Sprintf("%s:%d", f.Sink.RuleID, f.SinkLine))
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: got %v, want %q\n%s", c.name, got, c.want, src)
		}
	}
}

// The lines below a heredoc keep their number, and one that nothing ends is left alone.
func TestFoldRubyHeredocs(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{"a(<<~X)\n b\n\n c\nX\nd\n", "a(\" b   c \")\n\n\n\n\nd\n"},
		{"a(<<~X)\r\n b\r\nX\r\nd\r\n", "a(\" b  \")\r\n\n\nd\r\n"},
		{"a(<<~X)\n b\nX", "a(\" b \")\n\n"},
		{"a(<<~X)\n b\n", "a(<<~X)\n b\n"},
		{"a(<<~X)\n #{b\nX\n", "a(<<~X)\n #{b\nX\n"},
		{"a(<<~X)\n #{b(\"}\")} \"\nX\n", "a(<<~X)\n #{b(\"}\")} \"\nX\n"},
		{"a(<<~X)\n #{b('}{')} \"\nX\n", "a(<<~X)\n #{b('}{')} \"\nX\n"},
		{"a(<<~X)\n #{b # it's\n}\nX\n", "a(<<~X)\n #{b # it's\n}\nX\n"},
		{"a(<<~X)\n #{b(\"'#{c}'\", ',')} \"\nX\n", "a(\" #{b(\"'#{c}'\", ',')} ' \")\n\n\n"},
		{"a(<<~X, <<~Y)\n b\nX\n c\nY\n", "a(<<~X, <<~Y)\n b\nX\n c\nY\n"},
		{"# <<~X\n b\nX\n", "# <<~X\n b\nX\n"},
	} {
		if got := string(foldRubyHeredocs([]byte(c.src))); got != c.want {
			t.Errorf("%q: got %q, want %q", c.src, got, c.want)
		}
	}
}

func TestRubyHeredocsAreLinear(t *testing.T) {
	for _, form := range []struct{ head, line, foot string }{
		{"q = <<~SQL\n", " a \"b\"\n", "SQL\n"},
		{"q = <<~SQL\n", " #{v}\n", "SQL\n"},
		{"", "q = <<~SQL\n #{v}\nSQL\n", ""},
		{"", "q = <<~SQL\n", ""},
	} {
		testenv.Linear(t, 500, func(n int) func() {
			src := []byte("def show\n" + form.head + strings.Repeat(form.line, n) + form.foot + "end\n")
			return func() { ExtractUnits("c.rb", lexctx.LangRuby, src) }
		})
	}
}
