package weakcrypto

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// The slow... functions read a file from the draw or the digest on, once per
// draw or digest. They are plain to follow and too slow for a file full of
// them, so they serve as the yardstick here.

func slowForwardUses(content, masked []byte, stmts []javaStmt, from int, name string, js bool) []ctxName {
	useRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
	depth := stmts[from].depth
	var out []ctxName
	for si := from + 1; si < len(stmts); si++ {
		st := stmts[si]
		if st.depth < depth {
			break
		}
		text := string(masked[st.start:st.end])
		if eq := topLevelAssign(text); eq >= 0 && trailingPyName(text[:eq]) == name && !st.header {
			if strings.TrimSpace(strings.TrimRight(text[:eq], "+-*/%&|^<> \t")) == name {
				break
			}
		}
		for _, loc := range useRe.FindAllStringIndex(text, -1) {
			if loc[0] > 0 && text[loc[0]-1] == '.' {
				continue
			}
			names, enclosing, _ := contextAtLang(content, masked, st.start, st.start+loc[0], js)
			if anyLookup(enclosing) {
				continue
			}
			out = append(out, names...)
		}
	}
	return out
}

func slowPyForwardUses(content, masked []byte, lines []pyLine, from int, name string) []ctxName {
	def := pyEnclosingDef(masked, lines, from)
	if def < 0 {
		return nil // module level: no bounded scope to follow the name through
	}
	useRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
	var out []ctxName
	for li := from + 1; li < len(lines); li++ {
		ln := lines[li]
		if ln.indent <= lines[def].indent {
			break
		}
		text := string(masked[ln.start:ln.end])
		if eq := topLevelAssign(text); eq >= 0 && strings.TrimSpace(text[:eq]) == name {
			break
		}
		for _, loc := range useRe.FindAllStringIndex(text, -1) {
			if loc[0] > 0 && text[loc[0]-1] == '.' {
				continue
			}
			names, enclosing, _ := contextAt(content, masked, ln.start, ln.start+loc[0])
			if anyLookup(enclosing) {
				// `csrf = get_csrf_token(value)`: the value selects what the
				// call returns; the result's name says nothing about the value.
				continue
			}
			out = append(out, names...)
		}
	}
	return out
}

func slowDigestStarts(fam pwFamily, code string) []int {
	var starts []int
	for _, re := range fastDigest[fam] {
		for _, loc := range re.FindAllStringIndex(code, -1) {
			at := loc[0]
			for at < loc[1] && !isIdentByte(code[at]) {
				at++ // the leading non-identifier byte of a bare-call match
			}
			lineStart := strings.LastIndexByte(code[:at], '\n') + 1
			if definitionBefore.MatchString(code[lineStart:at]) || definesMethod(code, loc[1]-1) {
				continue
			}
			starts = append(starts, at)
		}
	}
	if ctor := digestCtor[fam]; ctor != nil {
		for _, m := range ctor.FindAllStringSubmatch(code, -1) {
			use := regexp.MustCompile(`\b` + regexp.QuoteMeta(m[1]) + `\s*\.\s*(?:update|digest)\s*\(`)
			for _, loc := range use.FindAllStringIndex(code, -1) {
				starts = append(starts, loc[0])
			}
		}
	}
	return starts
}

// firsts drops what is in names more than once.
func firsts(names []ctxName) []ctxName {
	var out []ctxName
	for _, n := range names {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// randomFile strings lines together at random. A line that ends in an opening
// brace or a colon opens a block.
func randomFile(r *rand.Rand, lines []string, python bool) string {
	var b strings.Builder
	depth := 0
	for range 5 + r.IntN(40) {
		for depth > 0 && r.IntN(5) == 0 {
			depth--
			if !python {
				b.WriteString(strings.Repeat("  ", depth) + "}\n")
			}
		}
		line := lines[r.IntN(len(lines))]
		b.WriteString(strings.Repeat("  ", depth) + line + "\n")
		if strings.HasSuffix(line, "{") || strings.HasSuffix(line, ":") {
			depth++
			if python {
				b.WriteString(strings.Repeat("  ", depth) + "pass\n")
			}
		}
	}
	for ; depth > 0 && !python; depth-- {
		b.WriteString("}\n")
	}
	return b.String()
}

func TestUsesOfMatchesReadingOn(t *testing.T) {
	names := []string{"token", "a", "b", "key"}
	js := []string{
		"const token = Math.random();", "let a = Math.random();", "a = b;", "token = 1;", "token += a;", "save(token);", "session.token = a;", "f({ resetToken: a, b });",
		"if (token) {", "function make(a) {", "const f = () => {", "key[a] = b;", "send(\"mail\", token, a);", "obj.a = 1; b = token;", "for (const a of b) {", "lookup(a);", "a == b;", "a = function () {", "save(obj.token);", "$a = token$;",
	}
	py := []string{
		"token = random.random()", "a = b", "token += a", "save(token)", "self.token = a", "f(reset=a, b=b)", "if token:", "def make(a):", "async def go(b):", "key[a] = b",
		"send('mail', token, a)", "x = {'session': a}", "get_key(a)", "a == b", "for a in b:", "class C:", "send(self.token)",
	}
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // the same files in every run
	compared := 0
	for range 500 {
		src := []byte(randomFile(r, js, false))
		masked := lexctx.MaskNonCode(lexctx.LangJavaScript, src)
		stmts := jsStatements(masked)
		for _, asJS := range []bool{true, false} {
			uses := newUses(src, masked, stmts, asJS)
			for si := range stmts {
				for _, name := range names {
					want := firsts(slowForwardUses(src, masked, stmts, si, name, asJS))
					if got := uses.of(name, si, stmts[si].depth); !slices.Equal(got, want) {
						t.Fatalf("%s from statement %d:\n got %v\nwant %v\n%s", name, si, got, want, src)
					}
					compared += len(want)
				}
			}
		}

		src = []byte(randomFile(r, py, true))
		masked = lexctx.MaskNonCode(lexctx.LangPython, src)
		lines := pyLogicalLines(masked)
		uses := newUses(src, masked, pyStatements(lines), false)
		for li := range lines {
			for _, name := range names {
				want := firsts(slowPyForwardUses(src, masked, lines, li, name))
				if got := pyForwardUses(uses, masked, lines, li, name); !slices.Equal(got, want) {
					t.Fatalf("%s from line %d:\n got %v\nwant %v\n%s", name, li, got, want, src)
				}
				compared += len(want)
			}
		}
	}
	if compared < 20_000 {
		t.Errorf("compared only %d names", compared)
	}
}

func TestDigestStartsMatchesReadingOn(t *testing.T) {
	lines := map[pwFamily][]string{
		famPy:  {"h = hashlib.md5()", "h = hashlib.sha1(x)", "a.h = hashlib.new('md5')", "h2 = hashlib.md5()", "h.update(x)", "h2 . digest ()", "x.h.digest()", "hh.update(x)", "h.hexdigest()", "hashlib.md5(x)", "h", ".update(x)"},
		famJS:  {"const h = crypto.createHash('md5');", "a$b = createHash('sha1');", "$h = createHash('md5');", "h.update(x);", "a$b.digest('hex');", "$h.update(x);", "x$h.update(y);", "b.update(x);", "x.h", "  .digest('hex');", "md5(x);"},
		famJVM: {"MessageDigest h = MessageDigest.getInstance(\"MD5\");", "h2 = MessageDigest.getInstance(\"SHA-1\");", "h.update(x);", "h2.digest();", "this.h.digest(x);", "g.digest();"},
	}
	r := rand.New(rand.NewPCG(3, 4)) //nolint:gosec // the same files in every run
	found := 0
	for fam, forms := range lines {
		for range 500 {
			src := randomFile(r, forms, true)
			got, want := digestStarts(fam, src), slowDigestStarts(fam, src)
			slices.Sort(got)
			slices.Sort(want)
			if want = slices.Compact(want); !slices.Equal(got, want) {
				t.Fatalf("got %v, want %v\n%s", got, want, src)
			}
			found += len(want)
		}
	}
	if found < 2_000 {
		t.Errorf("found only %d digests", found)
	}
}

// A file four times as long may take four times the work, not sixteen times.
func TestWeakCryptoWorkIsLinear(t *testing.T) {
	for _, tc := range []struct{ name, path, head, line string }{
		{"digest, one name", "a.py", "import hashlib\n", "h = hashlib.md5()\nh.update(password)\n"},
		{"digest, many names", "a.py", "import hashlib\n", "h%d = hashlib.md5()\nh%[1]d.update(password)\n"},
		{"random js, one name", "a.js", "", "const token = Math.random().toString(36);\n"},
		{"random js, many names", "a.js", "", "const token%d = Math.random().toString(36);\nsave(token%[1]d);\n"},
		{"random js, set again", "a.js", "", "token = Math.random();\nsave(token);\n"},
		{"random java", "A.java", "class A {\n  void a() {\n", "    String token = \"\" + Math.random();\n    save(token);\n"},
		{"random php", "a.php", "<?php\n", "$token = rand();\nsave($token);\n"},
		{"random python", "a.py", "import random\ndef a():\n", "    token = str(random.random())\n    save(token)\n"},
	} {
		work := func(lines int) (int64, int) {
			var b strings.Builder
			b.WriteString(tc.head)
			for i := range lines {
				if strings.Contains(tc.line, "%") {
					fmt.Fprintf(&b, tc.line, i)
				} else {
					b.WriteString(tc.line)
				}
			}
			fs := findings.NewFindingSet()
			stop := workcount.Start()
			scanned := scanForTest(fs, tc.path, []byte(b.String()))
			return stop()[workcount.UseScan], scanned
		}
		small, _ := work(200)
		large, found := work(800)
		if found < 700 {
			t.Errorf("%s: only %d findings", tc.name, found)
		}
		if small == 0 || large > 5*small {
			t.Errorf("%s: work grew from %d to %d", tc.name, small, large)
		}
	}
}

// scanForTest runs the rules of this file on content and returns the number of
// findings.
func scanForTest(fs *findings.FindingSet, path string, content []byte) int {
	art := discovery.Artifact{Path: path}
	switch {
	case strings.HasSuffix(path, ".js"):
		scanInsecureRandomJS(fs, art, content)
	case strings.HasSuffix(path, ".java"):
		scanInsecureRandomJava(fs, art, content)
	case strings.HasSuffix(path, ".php"):
		scanInsecureRandomLang(fs, art, content, phpRand)
	default:
		scanInsecureRandomPython(fs, art, content)
	}
	return len(fs.Findings()) + len(scanPasswordHash(path, content))
}
