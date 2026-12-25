package shellcmd

import (
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// slowOwnFunction and slowArgvVariable are the definitions: both search the
// file again for every call (#1407).
func slowOwnFunction(mask, name string) bool {
	q := regexp.QuoteMeta(name)
	return regexp.MustCompile(`\bfunction\s*\*?\s*` + q + `\s*\(|\b(?:const|let|var)\s+` + q + `\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)`).MatchString(mask)
}

func slowArgvVariable(before, name string) bool {
	q := regexp.QuoteMeta(name)
	all := regexp.MustCompile(`(?:\bString\s*(\[\s*\]|\.\.\.)?|\b(?:List|ArrayList|Array)<String>|\bArray<String>)\s+`+q+`\b|\bval\s+`+q+`\s*=\s*(arrayOf|listOf)\(`).FindAllStringSubmatch(before, -1)
	if len(all) == 0 {
		return false
	}
	last := all[len(all)-1]
	return last[1] != "" || last[2] != "" || strings.Contains(last[0], "<String>")
}

// éexec is not exec. In a Latin-1 file its name is no valid UTF-8, which
// stopped the whole scan: a pattern was built from it.
func TestNameOutsideASCII(t *testing.T) {
	for _, name := range []string{"éexec", "\xe9exec"} {
		if got := ScanFile("src/a.js", lexctx.LangJavaScript, []byte(name+"('ls ' + n);\nexec('ls ' + n);\n")); len(got) != 1 || got[0].Location.StartLine != 2 {
			t.Errorf("%q: findings = %v, want the call to exec alone", name, got)
		}
	}
	// In the command itself such a name is followed like any other.
	for src, want := range map[string]int{
		"<?php\n$donn\xe9es = $_GET['f'];\nsystem($donn\xe9es);\n":      1,
		"<?php\n$donn\xe9es = (int)$_GET['f'];\nsystem($donn\xe9es);\n": 0,
		"<?php\nsystem($config['cl\xe9']);\n":                           1,
	} {
		for _, src := range []string{src, strings.ReplaceAll(src, "\xe9", "é")} {
			if got := ScanFile("src/a.php", lexctx.LangPHP, []byte(src)); len(got) != want {
				t.Errorf("%q: %d findings, want %d", src, len(got), want)
			}
		}
	}
}

func TestDeclaredAnswersAsASearchPerCallDoes(t *testing.T) {
	r := rand.New(rand.NewPCG(1407, 3))
	pieces := []string{
		"function exec(c) {}\n", "const run = (a) => a;\n", "let sh = x => x;\n", "var exec = 1;\n", "exec(c);\n", "run(c);\n", "sh(c);\n",
		"String[] a = {};\n", "String a = b;\n", "List<String> a = l;\n", "String... b\n", "String b = c;\n", "val b = listOf(1)\n", "val a = b\n", "String ", "String[] ", "List<String> ", "val ", "rt.exec(a);\n", "rt.exec(String);\n", "rt.exec(b);\n",
	}
	yes := map[bool]int{}
	for range 3000 {
		var b strings.Builder
		for range 10 {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		src := b.String()
		d := declared{text: src, mask: []byte(src)}
		for _, m := range regexp.MustCompile(`\b(exec|run|sh)\(([abc]|String)\)`).FindAllStringSubmatchIndex(src, -1) {
			if m[0] == 0 || src[m[0]-1] != '.' && src[m[0]-1] != ' ' {
				got, want := d.ownFunction(m[3]), slowOwnFunction(src, src[m[2]:m[3]])
				if got != want {
					t.Fatalf("%q: ownFunction(%s) = %v, want %v", src, src[m[2]:m[3]], got, want)
				}
				yes[got]++
			}
			got, want := d.argvVariable(m[0], src[m[4]:m[5]]), slowArgvVariable(src[:m[0]], src[m[4]:m[5]])
			if got != want {
				t.Fatalf("%q at %d: argvVariable = %v, want %v", src, m[0], got, want)
			}
			yes[got]++
		}
	}
	if yes[true] < 1000 || yes[false] < 1000 {
		t.Errorf("too few of one answer: %v", yes)
	}
}
