// Insecure randomness in C#, PHP, Ruby and Kotlin — CRYPTO-002, fifth to eighth
// language.
//
// The premise is the Go, Python, Java and JavaScript one (rand.go and the
// per-language files): a draw from a predictable generator is reported only
// where the surrounding names say the value is a secret, a benign word vetoes
// it, an identifier word (`id`, `uuid`, `ref`, `slug`) vetoes the six-digit
// code SHAPE, and a draw that picks an element is not a secret. The four
// languages differ only in which calls draw and in how a statement is found, so
// they share this engine and each language file (rand_csharp.go, rand_php.go,
// rand_ruby.go, rand_kotlin.go) declares an randLang: its draws, its generator
// declarations, how its function names read and how its statements split.
//
// WHAT FIRES, per language, is stated beside each randLang. What never fires is
// the CSPRNG-backed fix and anything that is not a predictable generator:
// RandomNumberGenerator and Guid.NewGuid() in C# (a v4 GUID is CSPRNG-backed on
// .NET), random_int, random_bytes and Laravel's Str::random in PHP,
// SecureRandom, Devise.friendly_token and has_secure_token in Ruby, and
// java.security.SecureRandom and UUID.randomUUID() in Kotlin.
//
// A PICK IS NOT A SECRET, UNLESS IT BUILDS ONE. `colors.sample`,
// `chars[rnd.Next(chars.Length)]` and `array_rand($list)` choose an element, so
// a variable name cannot accuse on them (the Java and JavaScript rule). The
// classic weak token generator is exactly a pick repeated and joined, so a pick
// that is appended to a string (`$token .= $chars[array_rand($chars)]`,
// `token << chars.sample`) or joined (`.sample(8).join`, `joinToString`,
// `new string(...)`) is a draw again.
//
// KNOWN FALSE NEGATIVES. A generator passed in as a field or parameter, a
// generator injected through an interface (`IRandom`), a value that reaches a
// secret through a helper, a security use more than one assignment away, and a
// Ruby call written without parentheses and with a range argument
// (`rand 100000..999999`).

package weakcrypto

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/srcfile"
)

// randDraw is one way a language spells a predictable draw. Group 1 of re is
// the function name. recv marks a draw whose range is its receiver
// (`(100000..999999).random()`), so the shape is read from there.
type randDraw struct {
	re   *regexp.Regexp
	recv bool
	// pick marks a draw that chooses an element of a collection.
	pick bool
}

// randLang describes how CRYPTO-002 reads one language.
type randLang struct {
	name      string // metadata "language"
	lex       lexctx.Lang
	fix       string // the secure alternative, for the message
	prefilter func(src string) bool
	sigils    string // bytes blanked before reading names (`$` in PHP, `@` in Ruby)
	split     func(masked []byte) []javaStmt
	draws     []randDraw
	// rngDecl finds `name = <generator>` (group 1); rngCall is built from the
	// names it finds, with the drawing method as group 1.
	rngDecl []*regexp.Regexp
	rngCall func(vars string) *regexp.Regexp
	// headName reads a function name from a block header; inlineFn from the
	// statement itself (an expression-bodied function).
	headName func(head string) string
	inlineFn *regexp.Regexp
	// builds matches a statement that assembles a string from draws.
	builds *regexp.Regexp
	// bufFns fill the buffer passed to them (`rnd.NextBytes(buf)`); the
	// buffer's name is the value's name.
	bufFns        map[string]bool
	nonProduction func(path string) bool
}

var (
	randLenBound   = regexp.MustCompile(`(?:\.\s*(?:size\s*\(\s*\)|length|Length|count|Count|size)\b|(?:^|[^\w.])(?:strlen|count|len|mb_strlen)\s*\()`)
	randAugment    = regexp.MustCompile(`\.=|\+=|<<`)
	randAppendRecv = regexp.MustCompile(`([A-Za-z_]\w*)\s*\.\s*(?:Append|append|AppendFormat)\s*\(`)
	randAugmentLHS = regexp.MustCompile(`([A-Za-z_]\w*)\s*(?:\.=|\+=|<<)`)
	// randKeyRe reads `'token' =>`, `token:` and `:token =>` at the start of a
	// call argument or collection element.
	randKeyRe = regexp.MustCompile(`^\s*:?['"]?([A-Za-z_]\w*)['"]?\s*(?:=>|:)(?:\s|$)`)
	// randAssigned skips a Ruby name that is being assigned, not called.
	randAssigned = regexp.MustCompile(`^\s*(?:=[^=~>]|:[^:])`)
)

// randNonProductionMarkers are path fragments of code that is not shipped, for
// the four languages: the shared predicate knows `src/test/` and `*Test.cs`,
// not the rest.
var randNonProductionMarkers = []string{
	"/tests/", "/spec/", "/specs/", "/features/", "/factories/", "/fixtures/",
	"/fixture/", "/seeds/", "/seeders/", "/mocks/", "/e2e/", "/benchmarks/",
	".tests/", ".test/", ".specs/", "/db/seeds", "/database/seeders/",
	"/testing/", "/stubs/",
}

func randNonProduction(path string) bool {
	p := "/" + strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	for _, m := range randNonProductionMarkers {
		if strings.Contains(p, m) {
			return true
		}
	}
	base := p[strings.LastIndexByte(p, '/')+1:]
	for _, pre := range []string{"seeds.", "seed.", "factory.", "fixtures."} {
		if strings.HasPrefix(base, pre) {
			return true
		}
	}
	return false
}

// scanInsecureRandomLang reports predictable draws named for a security use in
// one file of the language l.
func scanInsecureRandomLang(fs *findings.FindingSet, art discovery.Artifact, content []byte, l *randLang) {
	if l.nonProduction(art.Path) || !l.prefilter(string(content)) {
		return
	}
	masked := lexctx.MaskNonCode(l.lex, content)
	// Statements are split before the sigils go: Ruby reads indentation, and a
	// blanked `@` at the start of a line would deepen it.
	stmts := l.split(masked)
	if l.sigils != "" {
		masked = append([]byte(nil), masked...)
		for i, c := range masked {
			if strings.IndexByte(l.sigils, c) >= 0 {
				masked[i] = ' '
			}
		}
	}
	var vars []string
	for _, re := range l.rngDecl {
		for _, m := range re.FindAllSubmatch(masked, -1) {
			vars = append(vars, srcfile.Quote(string(m[1])))
		}
	}
	var rngCall *regexp.Regexp
	if len(vars) > 0 && l.rngCall != nil {
		rngCall = l.rngCall(strings.Join(vars, "|"))
	}
	uses := newUses(content, masked, stmts, false)
	reported := map[int]bool{}
	for si, st := range stmts {
		if st.header {
			continue
		}
		text := string(masked[st.start:st.end])
		type draw struct {
			at, end int
			fn      string
			recv    bool
			pick    bool
		}
		var draws []draw
		specs := l.draws
		if rngCall != nil {
			specs = append(append([]randDraw(nil), specs...), randDraw{re: rngCall})
		}
		for _, d := range specs {
			for _, m := range d.re.FindAllStringSubmatchIndex(text, -1) {
				draws = append(draws, draw{at: m[2], end: m[3], fn: text[m[2]:m[3]], recv: d.recv, pick: d.pick})
			}
		}
		for _, d := range draws {
			at := st.start + d.at
			line := lexctx.LineForOffset(content, at)
			if reported[line] {
				continue
			}
			if l.name == "ruby" && randAssigned.MatchString(text[d.end:]) {
				continue
			}
			names, _, target := contextAt(content, masked, st.start, at)
			if key := randKeyBefore(content, masked, st.start, at); key != "" {
				names = append(names, ctxName{name: unglue(key), role: roleValue})
			}
			if target == "" {
				target = javaDeclaredName(text[:d.at])
			}
			args, tail := randCallSpan(masked, st.start+d.end, st.end)
			if d.recv {
				args += " " + randReceiverArgs(masked, st.start, at)
			}
			if l.bufFns[d.fn] {
				if buf := trailingPyName(strings.TrimSpace(args)); buf != "" {
					names = append(names, ctxName{name: unglue(buf), role: roleValue})
					target = buf
				}
			}
			if target != "" {
				names = append(names, uses.of(target, si, st.depth)...)
			}
			names = append(names, randEnclosing(masked, stmts, si, l, text[:d.at])...)
			shape := shapeOf(args, tail)
			if lhs := randAugmentTarget(text[:d.at]); lhs != "" {
				names = append(names, ctxName{name: unglue(lhs), role: roleValue})
				if target == "" {
					target = lhs
				}
			}
			builds := randAugment.MatchString(text[:d.at]) || randAppendRecv.MatchString(text[:d.at]) ||
				l.builds != nil && l.builds.MatchString(randBuildContext(masked, stmts, si))
			indexDraw := isIndexName(target) ||
				!builds && (d.pick && shape == shapeNone ||
					randLenBound.MatchString(args) || jsInSubscript(masked, st.start, at))
			hit, vetoed := classifyShape(names, indexDraw, shape)
			if vetoed || hit == "" {
				continue
			}
			reported[line] = true
			fs.Add(findings.Finding{
				RuleID:     randRuleID,
				Severity:   findings.SeverityHigh,
				Confidence: findings.ConfidenceMedium,
				Message: "Predictable randomness: " + d.fn +
					" produces a value named for a security use (" + hit + "); use " + l.fix,
				Location: findings.Location{FilePath: art.Path, StartLine: line, EndLine: line},
				Metadata: map[string]string{
					"cwe":      randCWE,
					"function": d.fn,
					"context":  hit,
					"language": l.name,
				},
			})
		}
	}
}

// randAugmentTarget returns the name a draw is appended to: `token` in
// `$token .= …`, `token += …`, `token << …` and `token.Append(…)`.
func randAugmentTarget(head string) string {
	ms := randAugmentLHS.FindAllStringSubmatch(head, -1)
	if len(ms) == 0 {
		ms = randAppendRecv.FindAllStringSubmatch(head, -1)
	}
	if len(ms) == 0 {
		return ""
	}
	return ms[len(ms)-1][1]
}

// randBuildContext is the text a string-building test reads: the draw's own
// statement, the headers that open blocks around it, and the chained call that
// follows the block (`.joinToString("")` after a lambda).
func randBuildContext(masked []byte, stmts []javaStmt, si int) string {
	st := stmts[si]
	var sb strings.Builder
	sb.Write(masked[st.start:st.end])
	depth := st.depth
	for i := si - 1; i >= 0; i-- {
		if h := stmts[i]; h.header && h.depth < depth {
			depth = h.depth
			sb.WriteByte(' ')
			sb.Write(masked[h.start:h.end])
		}
	}
	for i := si + 1; i < len(stmts); i++ {
		if stmts[i].depth < st.depth {
			if next := strings.TrimSpace(string(masked[stmts[i].start:stmts[i].end])); strings.HasPrefix(next, ".") {
				sb.WriteByte(' ')
				sb.WriteString(next)
			}
			break
		}
	}
	return sb.String()
}

// randEnclosing names the function that holds statement si and the assignment
// whose right-hand side opens a block around it (`val token = buildString {`).
func randEnclosing(masked []byte, stmts []javaStmt, si int, l *randLang, head string) []ctxName {
	var out []ctxName
	fn := ""
	if l.inlineFn != nil {
		if m := l.inlineFn.FindStringSubmatch(head); len(m) > 1 {
			fn = m[1]
		}
	}
	if fn == "" {
		fn = enclosingHeaderName(masked, stmts, si, l.headName)
	}
	if fn != "" {
		out = append(out, ctxName{name: funcContext(fn), role: roleFunc})
	}
	depth := stmts[si].depth
	for i := si - 1; i >= 0; i-- {
		st := stmts[i]
		if !st.header || st.depth >= depth {
			continue
		}
		depth = st.depth
		h := string(masked[st.start:st.end])
		if eq := topLevelAssign(h); eq >= 0 {
			lhs := h[:eq]
			if c := strings.Index(lhs, ":"); c >= 0 {
				lhs = lhs[:c]
			}
			if n := trailingPyName(lhs); n != "" {
				out = append(out, ctxName{name: unglue(n), role: roleValue})
			}
		}
	}
	return out
}

// randKeyBefore reads the hash or named-argument key that introduces the
// element holding the draw: `'token' => mt_rand()`, `token: rand(…)`.
func randKeyBefore(content, masked []byte, lineStart, at int) string {
	depth := 0
	for i := at - 1; i >= lineStart; i-- {
		switch masked[i] {
		case ')', ']', '}':
			depth++
		case ',', '(', '[', '{':
			if masked[i] != ',' && depth > 0 {
				depth--
				continue
			}
			if masked[i] == ',' && depth > 0 {
				continue
			}
			if m := randKeyRe.FindSubmatch(content[i+1 : at]); m != nil {
				return string(m[1])
			}
			return ""
		}
	}
	return ""
}

// randCallSpan returns the argument text of the call whose name ends at `from`
// and the statement text after its closing parenthesis; a draw written without
// parentheses has no arguments and its tail starts at once.
func randCallSpan(masked []byte, from, end int) (args, tail string) {
	i := from
	for i < end && (masked[i] == ' ' || masked[i] == '\t') {
		i++
	}
	if i >= end || masked[i] != '(' {
		return "", string(masked[from:end])
	}
	closing := pyCloseOf(masked, i)
	if closing >= end {
		return "", ""
	}
	return string(masked[i+1 : closing]), string(masked[closing+1 : end])
}

// randReceiverArgs returns the text inside the parentheses that end just before
// the `.` preceding `at`: the range of `(100000..999999).random()`.
func randReceiverArgs(masked []byte, from, at int) string {
	i := at - 1
	for i >= from && (masked[i] == ' ' || masked[i] == '.' || masked[i] == '\t') {
		i--
	}
	if i < from || masked[i] != ')' {
		return ""
	}
	depth := 0
	for j := i; j >= from; j-- {
		switch masked[j] {
		case ')':
			depth++
		case '(':
			depth--
			if depth == 0 {
				return string(masked[j+1 : i])
			}
		}
	}
	return ""
}

var (
	rubyDefRe     = regexp.MustCompile(`^\s*def\s`)
	rubyEndlessRe = regexp.MustCompile(`^\s*def\s+[\w.?!]+\s*(?:\([^)]*\))?\s*=[^=~>]`)
)

// rubyStatements reads Ruby as logical lines whose depth is their indent, so a
// forward hop stops where the method ends; a `def` line is a header.
func rubyStatements(masked []byte) []javaStmt {
	var out []javaStmt
	for _, ln := range pyLogicalLines(masked) {
		text := string(masked[ln.start:ln.end])
		out = append(out, javaStmt{
			start: ln.start, end: ln.end, depth: ln.indent,
			header: rubyDefRe.MatchString(text) && !rubyEndlessRe.MatchString(text),
		})
	}
	return out
}

// containsAny reports any of the substrings in s.
func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// langRandExts maps the extensions CRYPTO-002 reads through the shared engine.
var langRandExts = map[string]*randLang{
	".cs": csharpRand, ".php": phpRand, ".phtml": phpRand,
	".rb": rubyRand, ".rake": rubyRand, ".kt": kotlinRand, ".kts": kotlinRand,
}
