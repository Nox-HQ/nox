// Insecure randomness in JavaScript and TypeScript — CRYPTO-002, fourth language.
//
// The premise is the Go, Python and Java one (rand.go, rand_python.go,
// rand_java.go): a draw from a predictable generator is reported only where the
// surrounding names say the value is a secret, and a benign name vetoes it.
// `Math.random()` is the predictable generator (V8's xorshift128+ state is
// recoverable from a handful of outputs), as is `crypto.pseudoRandomBytes`,
// which Node documents as not cryptographically strong. `crypto.randomInt`,
// `crypto.randomBytes`, `crypto.randomUUID` and `crypto.getRandomValues` are
// the fix and never fire.
//
// FINDING THE NAMES. The file is masked by lexctx.MaskNonCode and split into
// statements the way the Java scanner does, with the two things JavaScript
// adds: statements need no semicolon (a newline ends one unless the line or the
// next one visibly continues it), and a `{` is either a block or an object
// literal. The context is the one the other scanners gather: the assignment
// target, an object-literal key (`{ resetToken: … }`), the calls the value is
// passed to, one forward hop through a neutral local, and the enclosing
// function -- a declaration, a method, or an arrow or function expression bound
// to a name (`issueChangeToken() { return Math.random()… }`).
//
// WHAT IS NOT A SECRET. A draw inside a subscript or scaled by `.length`
// (`items[Math.floor(Math.random() * items.length)]`) picks an element. A JSX
// attribute (`<li key={Math.random()}>`) is not an assignment to `key`. Animation,
// colour, jitter, delay and retry are benign words (benignWords).
//
// FILES NOT SCANNED. Test and spec files by path (source.IsTestPath), and also
// fixtures, seeds, mocks, stories and end-to-end suites, which are JavaScript
// conventions the shared test-path predicate does not know -- see jsNonProduction.
//
// KNOWN FALSE NEGATIVES. A draw aliased (`const rnd = Math.random`), lodash's
// `_.random`, a value laundered through a helper, a security use more than one
// assignment away, and `crypto.pseudoRandomBytes` spelled through a renamed
// import are not seen.

package weakcrypto

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

var (
	jsMathRandom = regexp.MustCompile(`\bMath\s*\.\s*(random)\s*\(`)
	jsPseudoRand = regexp.MustCompile(`\b(?:crypto\s*\.\s*)?(pseudoRandomBytes)\s*\(`)
	// `.length`-scaled draw: `Math.random() * arr.length`.
	jsLengthScale = regexp.MustCompile(`^[\s)\]]*\*\s*\(?\s*[\w$.\[\]()]*\.length\b`)

	jsFuncDeclRe   = regexp.MustCompile(`\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(`)
	jsBoundFuncRe  = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s*)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)`)
	jsMethodHeadRe = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*(?:<[^()]*>)?\s*\([^()]*\)\s*(?::\s*[^{;=()]+)?$`)
)

// jsControlWords head a block without naming a function.
var jsControlWords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true,
	"function": true, "return": true, "with": true, "else": true,
}

// jsNonProductionMarkers are path fragments of code that is not shipped: the
// shared predicate knows `.spec.ts` and `__tests__/`, not the rest.
var jsNonProductionMarkers = []string{
	"/fixtures/", "/fixture/", "/seeds/", "/seeders/", "/seed/", "/__mocks__/",
	"/mocks/", "/__fixtures__/", "/stories/", "/e2e/", "/cypress/",
	"/playwright/", "/testing/", "/test-utils/", "/testutils/",
	".stories.", ".story.", ".mock.", ".mocks.", ".fixture.", ".fixtures.",
	".seed.", ".seeds.", ".e2e.", ".cy.", ".min.",
}

// jsNonProduction reports a JavaScript or TypeScript path that is not
// production code.
func jsNonProduction(path string) bool {
	p := "/" + strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	for _, m := range jsNonProductionMarkers {
		if strings.Contains(p, m) {
			return true
		}
	}
	base := p[strings.LastIndexByte(p, '/')+1:]
	for _, pre := range []string{"seed.", "seeds.", "mock.", "mocks.", "fixture.", "fixtures.", "seed-", "seeds-", "mock-", "fixture-"} {
		if strings.HasPrefix(base, pre) {
			return true
		}
	}
	return false
}

// jsStatements splits masked JavaScript into statements and block headers. A
// semicolon outside brackets ends a statement; so does a newline, unless the
// line ends in an operator or the next one begins with one. A `{` after
// `=`, `(`, `,`, `:`, `[`, `?` or `return` opens an object literal, which is
// part of its statement; any other `{` opens a block. A block opened inside
// brackets -- a callback body -- is still a block: the brackets are set aside
// until it closes.
func jsStatements(masked []byte) []javaStmt {
	type brace struct {
		expr  bool
		saved int
	}
	var out []javaStmt
	var braces []brace
	depth, paren, start := 0, 0, 0
	emit := func(end int, header bool) {
		if strings.TrimSpace(string(masked[start:end])) != "" {
			out = append(out, javaStmt{start: start, end: end, depth: depth, header: header})
		}
		start = end + 1
	}
	prevSig := func(i int) (byte, int) {
		for j := i - 1; j >= start; j-- {
			if c := masked[j]; c != ' ' && c != '\t' && c != '\r' && c != '\n' {
				return c, j
			}
		}
		return 0, -1
	}
	nextSig := func(i int) byte {
		for j := i + 1; j < len(masked); j++ {
			if c := masked[j]; c != ' ' && c != '\t' && c != '\r' && c != '\n' {
				return c
			}
		}
		return 0
	}
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[':
			paren++
		case ')', ']':
			if paren > 0 {
				paren--
			}
		case ';':
			if paren == 0 {
				emit(i, false)
			}
		case '\n':
			if paren != 0 {
				continue
			}
			last, _ := prevSig(i)
			if last == 0 || strings.IndexByte("=+-*/%&|^<>?:,([.!~", last) >= 0 {
				continue
			}
			if strings.IndexByte(".?:,+-*/%&|=)]}{", nextSig(i)) >= 0 {
				continue
			}
			emit(i, false)
		case '{':
			last, at := prevSig(i)
			expr := strings.IndexByte("=,([?:$", last) >= 0 ||
				at >= 0 && strings.HasSuffix(string(masked[start:at+1]), "return")
			if last == '=' && at > start && masked[at-1] == '>' {
				expr = false
			}
			if expr {
				braces = append(braces, brace{expr: true})
				paren++
				continue
			}
			emit(i, true)
			braces = append(braces, brace{saved: paren})
			paren = 0
			depth++
		case '}':
			if len(braces) == 0 {
				continue
			}
			b := braces[len(braces)-1]
			braces = braces[:len(braces)-1]
			if b.expr {
				if paren > 0 {
					paren--
				}
				continue
			}
			emit(i, false)
			if depth > 0 {
				depth--
			}
			paren = b.saved
		}
	}
	emit(len(masked), false)
	return out
}

// jsHeadName reads the function a block header introduces, or "".
func jsHeadName(head string) string {
	if m := jsFuncDeclRe.FindStringSubmatch(head); m != nil {
		return m[1]
	}
	if m := jsBoundFuncRe.FindAllStringSubmatch(head, -1); m != nil {
		return m[len(m)-1][1]
	}
	if m := jsMethodHeadRe.FindStringSubmatch(head); len(m) == 2 && !jsControlWords[m[1]] {
		return m[1]
	}
	return ""
}

// jsInSubscript reports a draw whose nearest enclosing square bracket, outside
// any block, is a subscript:
// `items[Math.floor(Math.random() * 3)]` picks an element.
func jsInSubscript(masked []byte, from, at int) bool {
	depth := 0
	for i := at - 1; i >= from; i-- {
		switch masked[i] {
		case ')', ']', '}':
			depth++
		case '(':
			// A wrapper call (`Math.floor(`) is part of the index expression.
			if depth > 0 {
				depth--
			}
		case '{':
			if depth == 0 {
				return false
			}
			depth--
		case '[':
			if depth > 0 {
				depth--
				continue
			}
			for j := i - 1; j >= from; j-- {
				if masked[j] == ' ' || masked[j] == '\t' {
					continue
				}
				return isPyWordByte(masked[j]) || masked[j] == ')' || masked[j] == ']' || masked[j] == '$'
			}
			return false
		}
	}
	return false
}

// scanInsecureRandomJS reports predictable draws named for a security use in
// one JavaScript or TypeScript file.
func scanInsecureRandomJS(fs *findings.FindingSet, art discovery.Artifact, content []byte) {
	if jsNonProduction(art.Path) {
		return
	}
	if !strings.Contains(string(content), "random") && !strings.Contains(string(content), "Random") {
		return
	}
	masked := lexctx.MaskNonCode(lexctx.LangJavaScript, content)
	stmts := jsStatements(masked)
	uses := newUses(content, masked, stmts, true)
	reported := map[int]bool{}
	for si, st := range stmts {
		if st.header {
			continue
		}
		text := string(masked[st.start:st.end])
		type draw struct {
			at int
			fn string
		}
		var draws []draw
		for _, re := range []*regexp.Regexp{jsMathRandom, jsPseudoRand} {
			for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
				draws = append(draws, draw{at: m[0], fn: text[m[2]:m[3]]})
			}
		}
		for _, d := range draws {
			at := st.start + d.at
			line := lexctx.LineForOffset(content, at)
			if reported[line] {
				continue
			}
			names, _, target := contextAtLang(content, masked, st.start, at, true)
			if target == "" {
				target = javaDeclaredName(text[:d.at])
			}
			args, tail := firstCallSpan(masked, at, st.end)
			if target != "" {
				names = append(names, uses.of(target, si, st.depth)...)
			}
			if fn := enclosingHeaderName(masked, stmts, si, jsHeadName); fn != "" {
				names = append(names, ctxName{name: funcContext(fn), role: roleFunc})
			}
			indexDraw := jsLengthScale.MatchString(tail) || jsInSubscript(masked, st.start, at) || isIndexName(target)
			hit, vetoed := classifyShape(names, indexDraw, shapeOf(args, tail))
			if vetoed || hit == "" {
				continue
			}
			reported[line] = true
			fn := "Math." + d.fn
			if d.fn == "pseudoRandomBytes" {
				fn = "crypto.pseudoRandomBytes"
			}
			fs.Add(findings.Finding{
				RuleID:     randRuleID,
				Severity:   findings.SeverityHigh,
				Confidence: findings.ConfidenceMedium,
				Message: "Predictable randomness: " + fn +
					" produces a value named for a security use (" + hit + "); use crypto.randomInt, crypto.randomBytes or crypto.randomUUID",
				Location: findings.Location{FilePath: art.Path, StartLine: line, EndLine: line},
				Metadata: map[string]string{
					"cwe":      randCWE,
					"function": fn,
					"context":  hit,
					"language": "javascript",
				},
			})
		}
	}
}

// firstCallSpan returns the argument text of the call that starts at `at` and
// the statement text after its closing parenthesis. Unlike javaCallSpan it does
// not follow a method chain: `Math.random().toString(36)` is a draw whose own
// argument list is empty, not a call to toString.
func firstCallSpan(masked []byte, at, end int) (args, tail string) {
	open := strings.IndexByte(string(masked[at:end]), '(')
	if open < 0 {
		return "", ""
	}
	open += at
	closing := pyCloseOf(masked, open)
	if closing >= end || closing <= open {
		return "", ""
	}
	return string(masked[open+1 : closing]), string(masked[closing+1 : end])
}
