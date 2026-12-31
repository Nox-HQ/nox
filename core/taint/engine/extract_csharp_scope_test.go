package engine

import (
	"fmt"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// Each function holds its own lines, whatever ends the one before it.
func TestCSharpLinesOfEachFunction(t *testing.T) {
	src := `abstract class A
{
public abstract string B(string e);
public Order C(string d) => new Order
{
    A = f(d)
};
public Order D(string d) => Make()
    .With(d);
public Order E(string d)
    => Make(d);
public Order F(string d) => Make(d)
    ;
public string G(string d) { return d; }
public string H(string d)
{
    int I(string a) => f(a);
    return d;
}
private string j = q;
}
`
	got := map[string]string{}
	for _, u := range ExtractUnits("a.cs", lexctx.LangCSharp, []byte(src)) {
		lines, last := "", 0
		for _, s := range u.Stmts {
			if s.Line != last {
				lines, last = lines+fmt.Sprint(" ", s.Line), s.Line
			}
		}
		got[u.FuncName] = lines
	}
	for name, want := range map[string]string{"B": "", "C": " 4 6", "D": " 8 9", "E": " 11", "F": " 12", "H": " 17 18"} {
		if have, ok := got[name]; !ok || have != want {
			t.Errorf("%s: lines%s, want%s", name, have, want)
		}
	}
	if _, ok := got["I"]; ok {
		t.Error("a short function within a method is read on its own")
	}
}
