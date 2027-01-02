package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// railsRules returns the rules that report something in a controller of this body, in order.
func railsRules(head, body string) string {
	src := "class UsersController < ApplicationController\n" + head + "  def update\n    name = params[:name]\n    @user = User.find(params[:id])\n" + body + "  end\nend\n"
	var rules []string
	for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.rb", lexctx.LangRuby, []byte(src))) {
		rules = append(rules, f.Sink.RuleID)
	}
	return strings.Join(rules, " ")
}

// The require of Rails' params takes a part of the request. It loads no file, as Ruby's does.
func TestRailsRequire(t *testing.T) {
	const permitted = "    @user.update(params.require(:user).permit(:name))\n"
	for _, c := range []struct{ name, head, body, want string }{
		{"in the call", "", permitted, ""},
		{"kept first", "", "    attrs = params.require(:user)\n    @user.update(attrs.permit(:name))\n", ""},
		{"in a method of its own", "  def user_params\n    @user = User.find(params[:id])\n    params.require(:user).permit(:name)\n  end\n", "    @user.update(user_params)\n", ""},
		{"over several lines", "", "    @user.update(params\n      .require(:user)\n      .permit(:name))\n", ""},
		{"a name from the request", "", "    @user.update(params.require(name).permit(:name))\n", ""},
		{"beside other uses of params", "", "    log(params, a: params, b: \"#{params}\")\n    b = request.params if params\n" + permitted, ""},

		{"beside a file that is named", "  require \"set\"\n  load(\"a.rb\")\n", permitted, ""},

		{"every field", "", "    @user.update(params.require(:user).permit!)\n", "TAINT-005"},
		{"every field, in the next line", "", "    @user.update(params.require(:user)\n      .permit!)\n", "TAINT-005"},
		{"every field, later", "", "    attrs = params.require(:user)\n    attrs.permit!\n    @user.update(attrs)\n", "TAINT-005"},
		{"every field, by name", "", "    @user.update(params.require(:user).tap(&:permit!))\n", "TAINT-005"},
		{"every field, in another method", "  def every(a)\n    a.permit!\n  end\n", "    @user.update(every(params.require(:user)))\n", "TAINT-005"},

		{"a file", "", "    require(name)\n", "TAINT-005"},
		{"a file, beside it", "", permitted + "    require(name)\n", "TAINT-005 TAINT-005"},
		{"a file, in the same line", "", "    params.require(:user); require(name)\n", "TAINT-005 TAINT-005"},
		{"a file the request names", "", "    require(params.require(:user))\n", "TAINT-005 TAINT-005"},
		{"a file by Kernel", "", "    Kernel.require(params.require(:user))\n", "TAINT-005 TAINT-005"},
		{"a file by load", "", "    load(params.require(:user))\n", "TAINT-005 TAINT-005"},
		{"a file, in a block", "", "    params.require(:user).each { |k| require(k) }\n", "TAINT-005"},
		{"a file, without brackets", "", "    params.require(:user).each { |k| require k }\n", "TAINT-005"},
		{"a file with a part from outside", "", "    params.require(:user).each { |k| require \"a/#{k}\" }\n", "TAINT-005"},
		{"by what it gives", "", "    @user.update(params.require(:user).require(:user).permit(:name))\n", "TAINT-005"},
		{"by another object", "", "    loader.require(name)\n", "TAINT-005"},
		{"by an object of almost that name", "", "    my_params.require(name)\n", "TAINT-005"},
		{"by what an object calls so", "", "    loader.params.require(name)\n", "TAINT-005"},
		{"by what params holds", "", "    params[:a].require(name)\n", "TAINT-005"},
		{"by what that holds", "", "    params[:a][:b].require(name)\n", "TAINT-005"},
		{"in brackets", "", "    (params).require(name)\n    params[:a].require(name)\n", "TAINT-005 TAINT-005"},
		{"by a field", "", "    @params.require(name)\n", "TAINT-005"},
		{"by a field, beside it", "", "    @params.require(name)\n    params.require(:b)\n", "TAINT-005"},
		{"set to another", "", "    params = Loader.new\n    params.require(name)\n", "TAINT-005"},
		{"set if there is none", "", "    params ||= Loader.new\n    params.require(name)\n", "TAINT-005"},
		{"set with another", "", "    a, params = Loader.both\n    params.require(name)\n", "TAINT-005"},
		{"a parameter", "  def own(params, name)\n    name = ENV[\"A\"]\n    params.require(name)\n  end\n", "", "TAINT-005"},
		{"a parameter by name", "  def own(params:)\n    name = ENV[\"A\"]\n    params.require(name)\n  end\n", "", "TAINT-005"},
		{"a parameter with a default", "  def own(params = Loader.new)\n    name = ENV[\"A\"]\n    params.require(name)\n  end\n", "", "TAINT-005"},
		{"of a block", "", "    Loader.all.each { |params| params.require(name) }\n", "TAINT-005"},
		{"a method of the file", "  def params\n    Loader.new\n  end\n", "    params.require(name)\n", "TAINT-005"},
		{"a method of the class", "  def self.params\n    Loader.new\n  end\n", "    params.require(name)\n", "TAINT-005"},
		{"an attribute", "  attr_reader :params\n", "    params.require(name)\n", "TAINT-005"},
		{"an attribute by a text", "  attr_reader \"params\"\n", "    params.require(name)\n", "TAINT-005"},
		{"another name for it", "  alias params loader\n", "    params.require(name)\n", "TAINT-005"},
		{"by rescue", "", "    begin\n      a\n    rescue Loader => params\n      params.require(name)\n    end\n", "TAINT-005"},
		{"by a loop", "", "    for params in Loader.all\n      params.require(name)\n    end\n", "TAINT-005"},
		{"by a pattern", "", "    case Loader.all\n    in { params: }\n      params.require(name)\n    end\n", "TAINT-005"},
		{"by =>", "", "    Loader.all => params\n    params.require(name)\n", "TAINT-005"},
		{"by a group of a pattern", "", "    /(?<params>.*)/ =~ name\n    params.require(name)\n", "TAINT-005"},
		{"by a group in the other form", "", "    /(?'params'.*)/ =~ name\n    params.require(name)\n", "TAINT-005"},
		{"a match anywhere in the file", "  def a(b)\n    b =~ /x/\n  end\n", "    params.require(name)\n", "TAINT-005"},
		{"by a setter", "", "    self.params = Loader.new\n    params.require(name)\n", "TAINT-005"},
		{"called with something", "", "    params(1).require(name)\n", "TAINT-005"},

		{"what it gives is still from outside", "", "    system(params.require(:cmd))\n", "TAINT-002"},
		{"also in a query", "", "    User.find_by_sql(\"SELECT * FROM users WHERE a = '#{params.require(:a)}'\")\n", "TAINT-001"},
	} {
		if got := railsRules(c.head, c.body); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The file is looked through once, however often it asks params.
func TestRailsRequireCost(t *testing.T) {
	cost := func(n int) int64 {
		src := []byte(strings.Repeat("def a\n  params.require(:b).permit(:c)\nend\n", n))
		stop := workcount.Start()
		ExtractUnits("a.rb", lexctx.LangRuby, src)
		return stop()[workcount.UseScan]
	}
	if one, four := cost(100), cost(400); one == 0 || four > 5*one {
		t.Errorf("%d nodes read for 100 methods, %d for 400", one, four)
	}
}
