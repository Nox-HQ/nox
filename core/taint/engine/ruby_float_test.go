package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// A file of many methods is searched once for a Float of its own.
func TestRubyFloatCost(t *testing.T) {
	cost := func(n int) int64 {
		src := []byte(strings.Repeat("def a\n  b\nend\n", n))
		units := ExtractUnits("a.rb", lexctx.LangRuby, src)
		if len(units) < n {
			t.Fatalf("%d units, want %d", len(units), n)
		}
		stop := workcount.Start()
		attachOwnNumbers(units, lexctx.LangRuby, src)
		return stop()[workcount.Rescan]
	}
	if one, four := cost(200), cost(800); one == 0 || four > 5*one {
		t.Errorf("%d bytes read for 200 methods, %d for 800", one, four)
	}
}

// Float(v) alone in the text of a query is a number (#1611).
func TestRubyFloatInAQuery(t *testing.T) {
	query := func(part string) string { return "Item.find_by_sql(\"SELECT * FROM items WHERE a = " + part + "\")" }
	for _, c := range []struct {
		name, own, body string
		want            int
	}{
		{"Float", "", query("#{Float(v)}"), 0},
		{"with spaces", "", query("#{ Float(v) }"), 0},
		{"without an error", "", query("#{Float(v, exception: false)}"), 0},
		{"of the request itself", "", query("#{Float(params[:v])}"), 0},
		{"twice", "", query("#{Float(v)} AND b < #{Float(v)}"), 0},

		{"no number", "", query("#{v}"), 1},
		{"the value beside it", "", query("#{Float(v)} OR b = #{v}"), 1},
		{"another value beside it", "", query("#{Float(w)} OR b = #{v}"), 1},
		{"the request beside it", "", query("#{Float(v)} OR b = #{params[:w]}"), 1},
		{"the value if that fails", "", query("#{Float(v) rescue v}"), 1},
		{"or the value", "", query("#{Float(v) || v}"), 1},
		{"with the value added", "", query("#{Float(v).to_s + v}"), 1},
		{"what a method of that name gives", "", query("#{conv.Float(v)}"), 1},
		{"handed on", "", query("#{pick(Float(v), v)}"), 1},
		{"kept, or the value", "", "n = Float(v) rescue v\n    " + query("#{n}"), 1},
		{"a Float of its own", "  def Float(x)\n    x\n  end\n", query("#{Float(v)}"), 1},
		{"a Float of the class", "  def self.Float(x)\n    x\n  end\n", query("#{Float(v)}"), 1},
		{"a Float defined by name", "  define_method(:Float) { |x| x }\n", query("#{Float(v)}"), 1},
		{"a Float under a second name", "  alias Float raw\n", query("#{Float(v)}"), 1},
		{"in a command", "", "system(\"run #{Float(v) rescue v}\")", 1},
	} {
		src := "class ItemsController < ApplicationController\n" + c.own + "  def index\n    v = params[:v]\n    w = 1\n    " + c.body + "\n  end\nend\n"
		if got := NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.rb", lexctx.LangRuby, []byte(src))); len(got) != c.want {
			t.Errorf("%s: %d findings, want %d", c.name, len(got), c.want)
		}
	}
}
