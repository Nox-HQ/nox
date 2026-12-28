package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// Parameters that wait for the end of their brackets are not looked at again and again.
func TestManyWaitingParameters(t *testing.T) {
	testenv.Linear(t, 1000, func(n int) func() {
		code := []byte("class A { void f(" + strings.Repeat("RestTemplate r, ", n) + "(" + strings.Repeat("; ", n) + strings.Repeat("a = b ", n))
		var declared []declaredName
		for at := range len(code) {
			if code[at] == 'r' && code[at+1] == ',' {
				declared = append(declared, declaredName{name: "r", kind: "rest", at: at})
			}
		}
		return func() { scopesOf(code, slices.Clone(declared)) }
	})
}

// A parameter is no field because one of them is called object or record.
func TestClassHead(t *testing.T) {
	for head, want := range map[string]bool{
		"class A ": true, "public record A(int b) ": true, "enum A ": true, "interface A<T> ": true, "companion object ": true,
		"object A : B() ": true, "val a = object : B ": true, "a = new B<C>(d) ": true,
		"void set(Map<String, String> rest, Object object) ": false, "if (record != null) ": false,
		"if (object instanceof A) ": false, "if (a == B.class) ": false, "fun f(record: A) ": false, "for (Object object : list) ": false, "f(object : B() ": true,
	} {
		if got := classHead.MatchString(head); got != want {
			t.Errorf("%q: %v, want %v", head, got, want)
		}
	}
}

// Many declarations of a name in one block make a use behind it no slower.
func TestManyDeclarationsOfAName(t *testing.T) {
	testenv.Linear(t, 1000, func(n int) func() {
		src := []byte("import org.springframework.web.client.RestTemplate;\nclass A {\n  void a() {\n" + strings.Repeat("    RestTemplate rest;\n", n) + "  }\n  void b() {\n" + strings.Repeat("    rest.put(a, b);\n", n) + "  }\n}\n")
		return func() { ExtractUnits("A.java", lexctx.LangJava, src) }
	})
}
