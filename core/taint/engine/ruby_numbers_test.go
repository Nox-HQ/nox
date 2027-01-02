package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

func rubyIndex(own, body string) []byte {
	return []byte("class ItemsController < ApplicationController\n" + own + "  def index\n    v = params[:v]\n    w = params[:w]\n" + body + "  end\nend\n")
}

// A local that only ever is a number, and a list of numbers, hold no SQL (#1611).
func TestRubyNumbersInAQuery(t *testing.T) {
	query := func(part string) string {
		return "    Item.find_by_sql(\"SELECT * FROM items WHERE a IN (" + part + ")\")\n"
	}
	n, ids, text := query("#{n}"), query("#{ids.join(\", \")}"), query("#{ids}")
	for _, c := range []struct {
		name, own, body string
		reported        bool
	}{
		{"to_i", "", "    n = v.to_i\n" + n, false},
		{"to_f", "", "    n = v.to_f\n" + n, false},
		{"to_i of the request", "", "    n = params[:v].to_i\n" + n, false},
		{"to_i with a base", "", "    n = v.to_i(16)\n" + n, false},
		{"Integer", "", "    n = Integer(v)\n" + n, false},
		{"Float", "", "    n = Float(v)\n" + n, false},
		{"set in both branches", "", "    if w\n      n = v.to_i\n    else\n      n = w.to_i\n    end\n" + n, false},
		{"set if", "", "    n = v.to_i if w\n" + n, false},
		{"the text kept", "", "    n = v.to_i\n    sql = \"SELECT * FROM items WHERE a = #{n}\"\n    Item.find_by_sql(sql)\n", false},
		{"read elsewhere", "", "    n = v.to_i\n    log(n, a: n)\n    b = n + 1 if n > 2\n" + n, false},
		{"another method has the name", "  def show(n)\n    n = params[:n]\n  end\n", "    n = v.to_i\n" + n, false},
		{"a list", "", query("#{v.map(&:to_i).join(\", \")}"), false},
		{"a list of a part", "", query("#{v.split(\",\").map(&:to_i).join(',')}"), false},
		{"a list of the request", "", query("#{params[:v].map(&:to_i).join(\", \")}"), false},
		{"a list by a block", "", query("#{v.map { |x| x.to_i }.join(\", \")}"), false},
		{"a list by Integer", "", query("#{v.map { |x| Integer(x) }.join(\", \")}"), false},
		{"a list kept", "", "    ids = v.map(&:to_i)\n" + ids, false},
		{"a list kept, by a block", "", "    ids = v.map { |x| Integer(x) }\n" + ids, false},
		{"a list kept, by do", "", "    ids = v.map do |x|\n      x.to_i\n    end\n" + ids, false},
		{"a list kept, joined", "", "    ids = v.map(&:to_i).join(\", \")\n" + text, false},
		{"a list kept, asked", "", "    ids = v.map(&:to_i)\n    return if ids.empty? || ids.size > 9\n" + ids, false},

		{"the value", "", "    n = v\n" + n, true},
		{"the value, then a number if", "", "    n = v\n    n = v.to_i if w\n" + n, true},
		{"a number, then the value if", "", "    n = v.to_i\n    n = v if w\n" + n, true},
		{"the value in the other branch", "", "    if w\n      n = v.to_i\n    else\n      n = v\n    end\n" + n, true},
		{"the value if that fails", "", "    n = Float(v) rescue v\n" + n, true},
		{"or the value", "", "    n = v.to_i || v\n" + n, true},
		{"one or the other", "", "    n = w ? v.to_i : v\n" + n, true},
		{"made a text with the value", "", "    n = v.to_i.to_s + v\n" + n, true},
		{"the value beside it", "", "    n = v.to_i\n" + query("#{n} OR b = #{v}"), true},
		{"the value joined to it", "", "    n = v.to_i\n" + query("#{n.to_s + v}"), true},
		{"of something else", "", query("#{w.to_i} OR b = #{v}"), true},
		{"with the value joined", "", query("#{v.to_i.to_s + v}"), true},
		{"added to", "", "    n = v.to_i\n    n += v\n" + n, true},
		{"set if there is none", "", "    n = v.to_i\n    n ||= v\n" + n, true},
		{"set with another", "", "    n = v.to_i\n    n, b = v, 1\n" + n, true},
		{"set by a list", "", "    n = v.to_i\n    a, *n = v\n" + n, true},
		{"set by a loop", "", "    n = v.to_i\n    for n in v\n      b\n    end\n" + n, true},
		{"set in a block", "", "    n = v.to_i\n    w.each { n = v }\n" + n, true},
		{"of a block", "", "    n = v.to_i\n    w.each { |n| Item.find_by_sql(\"SELECT * FROM items WHERE a = #{n}\") }\n    n = v\n" + n, true},
		{"set by rescue", "", "    n = v.to_i\n    begin\n      b\n    rescue A => n\n    end\n    n = v\n" + n, true},
		{"set by a pattern", "", "    n = v.to_i\n    /(?<n>.*)/ =~ v\n    n = n + v\n" + n, true},
		{"set by a pattern alone", "", "    n = v.to_i\n    /(?<n>.*)/ =~ v\n" + n, true},
		{"set by a pattern in the other form", "", "    n = v.to_i\n    /(?'n'.*)/ =~ v\n" + n, true},
		{"set by a pattern in %r", "", "    n = v.to_i\n    %r{(?'n'.*)} =~ v\n" + n, true},
		{"a list, and a pattern that sets it", "", "    ids = v.map(&:to_i)\n    /(?'ids'.*)/ =~ v\n" + ids, true},
		{"set by in", "", "    n = v.to_i\n    case v\n    in { n: }\n      n = v\n    end\n" + n, true},
		{"set by binding", "", "    n = v.to_i\n    binding.local_variable_set(:n, v)\n" + n, true},
		{"set by eval", "", "    n = v.to_i\n    eval(\"n = v\")\n" + n, true},
		{"a field of that name", "", "    n = v.to_i\n    @n = v\n" + query("#{@n}"), true},
		{"kept, by a method of another object", "", "    n = conv.Float(v)\n" + n, true},
		{"a to_i of its own", "  def to_i\n    self\n  end\n", "    n = v.to_i\n" + n, true},
		{"a to_i defined by name", "  define_method(:to_i) { self }\n", "    n = v.to_i\n" + n, true},
		{"a to_i under a second name", "  alias to_i to_s\n", "    n = v.to_i\n" + n, true},
		{"a Float defined by name", "  define_method(:Float) { |x| x }\n", "    n = Float(v)\n" + n, true},

		{"a list by the method of another", "", query("#{v.map(&conv).join(\", \")}"), true},
		{"a list by a block with a second statement", "", query("#{v.map { |x| x.to_i; x }.join(\", \")}"), true},
		{"a list kept, by a block with the value", "", "    ids = v.map { |x| x.to_i; x }\n" + ids, true},
		{"a list kept, by a block of another name", "", "    ids = v.map { |x| Float(x) rescue x }\n" + ids, true},
		{"a list kept, changed by a block", "", "    ids = v.map(&:to_i)\n    ids.map! { |x| v }\n" + ids, true},
		{"a list kept, sorted in place by a method", "", "    ids = v.map(&:to_i)\n    ids.concat(v)\n" + ids, true},
		{"a list of texts", "", query("#{v.map(&:to_s).join(\", \")}"), true},
		{"a list with the value added", "", query("#{v.map { |x| x.to_i.to_s + x }.join(\", \")}"), true},
		{"a list of another", "", query("#{v.map { |x| w.to_i; x }.join(\", \")}"), true},
		{"a list joined by a value", "", query("#{w.map(&:to_i).join(v)}"), true},
		{"a list joined by a text with a value", "", query("#{w.map(&:to_i).join(\"#{v}\")}"), true},
		{"a list joined by nothing", "", query("#{v.map(&:to_i).join}"), true},
		{"a list, or the value", "", query("#{v || w.map(&:to_i).join(\", \")}"), true},
		{"a list, or the value behind it", "", query("#{w.map(&:to_i).join(\", \") || v}"), true},
		{"a list behind the value", "", query("#{v + w.map(&:to_i).join(\", \")}"), true},
		{"a list beside the value", "", query("#{w.map(&:to_i).join(\", \")}, #{v}"), true},
		{"a map of its own", "  def map(x)\n    x\n  end\n", query("#{v.map(&:to_i).join(\", \")}"), true},
		{"a list kept, of texts", "", "    ids = v.map(&:to_s)\n" + ids, true},
		{"a list kept, with the value added", "", "    ids = v.map(&:to_i)\n    ids << v\n" + ids, true},
		{"a list kept, with the value put in", "", "    ids = v.map(&:to_i)\n    ids[0] = v\n" + ids, true},
		{"a list kept, with values pushed", "", "    ids = v.map(&:to_i)\n    ids.push(v)\n" + ids, true},
		{"a list kept, handed on", "", "    ids = v.map(&:to_i)\n    fill(ids, v)\n" + ids, true},
		{"a list kept, under a second name", "", "    ids = v.map(&:to_i)\n    b = ids\n    b << v\n" + ids, true},
		{"a list kept, joined by a value", "", "    ids = w.map(&:to_i)\n" + query("#{ids.join(v)}"), true},
		{"a list kept, or the value", "", "    ids = v.map(&:to_i)\n    ids = v if w\n" + ids, true},
		{"a list kept joined, with the value added", "", "    ids = v.map(&:to_i).join(\", \")\n    ids << v\n" + text, true},
		{"a number, then a list", "", "    ids = v.to_i\n    ids = v.map(&:to_i)\n    ids << v\n" + ids, true},

		{"in a command it is as before", "", "    n = v\n    system(\"run #{n}\")\n", true},
	} {
		if got := len(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.rb", lexctx.LangRuby, rubyIndex(c.own, c.body)))) > 0; got != c.reported {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.reported)
		}
	}
}

// Two methods may stand on one line, and only one of them make a number.
func TestRubyNumbersOnALine(t *testing.T) {
	for src, want := range map[string]bool{
		"def a(v); n = v.to_i; end; def b(v); n = v.to_f; end\n": true,
		"def a(v); n = v.to_i; end; def b(v); n = v; end\n":      false,
		"def a(v); n = v; end; def b(v); n = v.to_i; end\n":      false,
	} {
		units := ExtractUnits("a.rb", lexctx.LangRuby, []byte(src))
		if len(units) == 0 {
			t.Fatal("no units")
		}
		if got := units[0].NumberSet[taint.NameAt{Name: "n", Line: 1}]; got != want {
			t.Errorf("%q: %v, want %v", src, got, want)
		}
	}
}

// A file is read once, and each place of a name once.
func TestRubyNumbersCost(t *testing.T) {
	for name, body := range map[string]func(i int) string{
		"names": func(i int) string { return fmt.Sprintf("    n%d = v.to_i\n    f(\"#{n%d}\")\n", i, i) },
		"sets":  func(int) string { return "    n = v.to_i\n    f(\"#{n}\")\n" },
		"lists": func(int) string { return "    f(\"#{v.map(&:to_i).join(', ')}\")\n" },
	} {
		cost := func(n int) int64 {
			var b strings.Builder
			for i := range n {
				b.WriteString(body(i))
			}
			stop := workcount.Start()
			ExtractUnits("a.rb", lexctx.LangRuby, rubyIndex("", b.String()))
			return stop()[workcount.UseScan]
		}
		if one, four := cost(100), cost(400); one == 0 || four > 5*one {
			t.Errorf("%s: %d for 100, %d for 400", name, one, four)
		}
	}
}
