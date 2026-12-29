package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// Rails binds the values of a hash whose names stand in the code (#1605).
func TestRailsBindsTheValuesOfAHash(t *testing.T) {
	for _, c := range []struct {
		line     string
		reported bool
	}{
		{`Item.where(id: params[:ids])`, false},
		{`Item.where(kind: 1).or(Item.where(id: ids))`, false},
		{`Item.where(id: ids, kind: params[:kind])`, false},
		{`Item.where({ id: ids })`, false},
		{`Item.where({ :id => ids, "kind" => 1 })`, false},
		{`Item.where(shop: { "id" => ids })`, false},
		{`Item.where(id: Sequel.lit("?", ids))`, false},
		{`Item.where(:id => ids)`, false},
		{`Item.where("items.id" => ids)`, false},
		{`Item.where('items.id': ids)`, false},
		{`Item.where(shop: { id: ids })`, false},
		{`Item.where(id: ids..)`, false},
		{`Item.where(id: ids, kind: "a, #{ids}",)`, false},
		{`Item.where(id: "n-#{ids}")`, false},
		{`Item.where(id: params[:ids].map { |i| i.to_s })`, false},
		{`Item.where id: ids`, false},
		{`list = Item.where(id: ids).order(:id)`, false},
		{`render json: Item.where(id: ids)`, false},
		{`Item.delete_by(id: ids)`, false},
		{`Item.destroy_by(id: ids)`, false},
		{`Item.update_all(name: ids)`, false},

		{`Item.where("id = #{ids}")`, true},
		{`Item.where("id = " + ids)`, true},
		{`Item.where(params[:filter])`, true},
		{`Item.where(ids)`, true},
		{`Item.where(**ids)`, true},
		{`Item.where("#{ids}": 1)`, true},
		{`Item.where({ ids => 1 })`, true},
		{`Item.where(id: 1, ids => 2)`, true},
		{`Item.where(ids => 1, kind: 2)`, true},
		{`Item.where(shop: { **ids })`, true},
		{`Item.where(shop: { "a#{ids}b": 1 })`, true},
		{`Item.where(shop: { ids => 1 })`, true},
		{`Item.where(shop: { "#{ids}": 1 })`, true},
		{`Item.where(shop: { :id => 1, ids => 1 })`, true},
		{`Item.where({ id: 1 }.merge(ids))`, true},
		{`Item.where(ids ? { id: 1 } : ids)`, true},
		{`Item.where(["id = #{ids}"])`, true},
		{`Item.where("kind = #{ids}", id: 1)`, true},
		{`Item.where(id: Arel.sql(ids))`, true},
		{`Item.where(id: Sequel.lit(ids))`, true},
		{`Item.where(id: ids).where("a = #{ids}")`, true},
		{`Item.where("a = #{ids}").where(id: ids)`, true},
		{`Item.where(kind: 1).or(Item.where("id = #{ids}"))`, true},
		{`Item.where(id: Item.where("a = #{ids}"))`, true},
		{`Item.delete_by("id = #{ids}")`, true},
		{`Item.update_all("name = '#{ids}'")`, true},
	} {
		src := "class C < ApplicationController\n  def show\n    ids = params[:ids]\n    " + c.line + "\n  end\nend\n"
		got := ruleIDs(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("c.rb", lexctx.LangRuby, []byte(src))))
		if slices.Contains(got, "TAINT-001") != c.reported {
			t.Errorf("%s: got %v, want reported %v", c.line, got, c.reported)
		}
	}
}
