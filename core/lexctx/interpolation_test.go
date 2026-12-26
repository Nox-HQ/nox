package lexctx

import (
	"strings"
	"testing"
)

// A value placed in a text is code; the text around it is not (#1455). In want, a
// string byte is a dot, a comment byte a dash.
func TestValuesInTextAreCode(t *testing.T) {
	const q3 = `"""`
	for _, tc := range []struct {
		name string
		lang Lang
		src  string
		want string
	}{
		{"kotlin name", LangKotlin, `f("a $id b")`, `f(....id...)`},
		{"kotlin name ends the text", LangKotlin, `f("a $id")`, `f(....id.)`},
		{"kotlin name, then a dot", LangKotlin, `f("$a.b")`, `f(..a...)`},
		{"kotlin name with letters of any alphabet", LangKotlin, `f("$größe $ä")`, `f(..größe..ä.)`},
		{"kotlin expression", LangKotlin, `f("a ${r.get(1)} b")`, `f(.....r.get(1)....)`},
		{"kotlin text in an expression", LangKotlin, `f("a ${g("x}")} b") + c`, `f(.....g(....)....) + c`},
		{"kotlin block in an expression", LangKotlin, `f("${if (a) { b } else { c }} d")`, `f(...if (a) { b } else { c }....)`},
		{"kotlin value in a value", LangKotlin, `f("${g("$x y")} z")`, `f(...g(..x...)....)`},
		{"kotlin comment in an expression", LangKotlin, `f("${a /* } */} b")`, `f(...a -------....)`},
		{"kotlin escaped dollar", LangKotlin, `f("a \$id \${id}")`, `f(...............)`},
		{"kotlin plain dollar", LangKotlin, `f("5 $ 6$ $7")`, `f(...........)`},
		{"kotlin raw", LangKotlin, `f(` + q3 + `a $id "${b}" \$c` + q3 + `)`, `f(......id....b.....c...)`},
		{"kotlin open expression", LangKotlin, `f("${a`, `f(...a`},
		{"kotlin dollar at the end", LangKotlin, `f("$`, `f(..`},
		{"kotlin line ends the text", LangKotlin, "f(\"$a b\nc", "f(..a..\nc"},
		{"kotlin char in an expression", LangKotlin, `f("${g('}')} b")`, `f(...g(...)....)`},

		{"c# expression", LangCSharp, `f($"a {id} b")`, `f(.....id....)`},
		{"c# without the dollar", LangCSharp, `f("a {id} b")`, `f(..........)`},
		{"c# verbatim without the dollar", LangCSharp, `f(@"a {id} b")`, `f(...........)`},
		{"c# doubled braces", LangCSharp, `f($"{{id}} {{{id}}}")`, `f(............id....)`},
		{"c# format", LangCSharp, `f($"{x:N2} b")`, `f(...x.......)`},
		{"c# width and format", LangCSharp, `f($"{x,10:N2} b")`, `f(...x,10.......)`},
		{"c# choice in brackets", LangCSharp, `f($"{(a ? b : c)} d")`, `f(...(a ? b : c)....)`},
		{"c# index and text", LangCSharp, `f($"{r["p:}"]} b") + c`, `f(...r[.....]....) + c`},
		{"c# block", LangCSharp, `f($"{g(x => { return x; })} b")`, `f(...g(x => { return x; })....)`},
		{"c# alias", LangCSharp, `f($"{global::A.B} b")`, `f(...global::A.B....)`},
		{"c# value in a value", LangCSharp, `f($"{g($"{x} y")} z")`, `f(...g(...x....)....)`},
		{"c# escaped quote", LangCSharp, `f($"\"{id}\"")`, `f(.....id....)`},
		{"c# verbatim", LangCSharp, `f($@"\{id}""` + "\n" + `{b}")`, `f(.....id.....b..)`},
		{"c# verbatim, other order", LangCSharp, `f(@$"\{id}")`, `f(.....id..)`},
		{"c# raw", LangCSharp, `f($` + q3 + `a "{id}" b` + q3 + `)`, `f(........id.......)`},
		{"c# raw, two dollars", LangCSharp, `f($$` + q3 + `{a} {{id}}` + q3 + `)`, `f(...........id.....)`},
		{"c# raw, two dollars, one brace more", LangCSharp, `f($$` + q3 + `{{{id}}}` + q3 + `)`, `f(........id......)`},
		{"c# raw without the dollar", LangCSharp, `f(` + q3 + `{id}` + q3 + `)`, `f(..........)`},
		{"c# open expression", LangCSharp, `f($"{a`, `f(...a`},
		{"c# quote ends the format", LangCSharp, `f($"{a:N2" + b)`, `f(...a.... + b)`},
		{"c# bracket too many", LangCSharp, `f($"{a)} {(b ? c : d)} e")`, `f(...a)...(b ? c : d)....)`},
		{"c# line ends the text", LangCSharp, "f($\"{a} b\nc", "f(...a...\nc"},
		{"c# line ends the format", LangCSharp, "f($\"{a:N2\nc", "f(...a...\nc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			regions := Classify(tc.lang, []byte(tc.src))
			regionsCover(t, regions, len(tc.src))
			got := []byte(tc.src)
			for i := range got {
				switch KindAt(regions, i) {
				case KindString:
					got[i] = '.'
				case KindComment:
					got[i] = '-'
				}
			}
			if string(got) != tc.want {
				t.Errorf("\n src %s\n got %s\nwant %s", tc.src, got, tc.want)
			}
		})
	}
}

// Texts nested in values must not cost more than their length, nor a stack as deep
// as they are.
func TestDeeplyNestedValues(t *testing.T) {
	const n = 200_000
	for lang, open := range map[Lang]string{LangKotlin: `"${`, LangCSharp: `$"{`} {
		src := strings.Repeat(open, n)
		regionsCover(t, Classify(lang, []byte(src)), len(src))
	}
}
