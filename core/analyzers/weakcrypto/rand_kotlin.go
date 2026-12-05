// CRYPTO-002 for Kotlin: kotlin.random.Random (Default, seeded, and a local
// made from either), java.util.Random, Math.random, ThreadLocalRandom, and the
// collection helpers random(), randomOrNull(), shuffled() and shuffle() that
// build a token are predictable. java.security.SecureRandom (also
// getInstanceStrong) and UUID.randomUUID() are the fix and never fire. See
// rand_lang.go.

package weakcrypto

import (
	"regexp"

	"github.com/nox-hq/nox/core/lexctx"
)

const ktDrawMethods = `next(?:Int|Long|Double|Float|Boolean|Bytes|UInt|ULong|UBytes|Bits)`

var kotlinRand = &randLang{
	name:      "kotlin",
	lex:       lexctx.LangKotlin,
	fix:       "java.security.SecureRandom",
	prefilter: func(s string) bool { return containsAny(s, "andom", "shuffle") },
	split:     jsStatements,
	draws: []randDraw{
		{re: regexp.MustCompile(`\bRandom\s*\.\s*(?:Default\s*\.\s*)?(` + ktDrawMethods + `)\s*\(`)},
		{re: regexp.MustCompile(`\bRandom\s*\([^()]*\)\s*\.\s*(` + ktDrawMethods + `|nextInt)\s*\(`)},
		{re: regexp.MustCompile(`\bMath\s*\.\s*(random)\s*\(`)},
		{re: regexp.MustCompile(`\bThreadLocalRandom\s*\.\s*current\s*\(\s*\)\s*\.\s*(next\w+)\s*\(`)},
		{re: regexp.MustCompile(`\.\s*(random|randomOrNull|shuffled|shuffle)\s*\(`), recv: true, pick: true},
	},
	rngDecl: []*regexp.Regexp{
		regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*(?:java\s*\.\s*util\s*\.\s*|kotlin\s*\.\s*random\s*\.\s*)?Random\s*(?:\(|\.\s*Default\b)`),
		regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*ThreadLocalRandom\s*\.\s*current\s*\(`),
	},
	rngCall: func(vars string) *regexp.Regexp {
		return regexp.MustCompile(`(?:^|[^\w.])(?:` + vars + `)\s*\.\s*(` + ktDrawMethods + `)\s*\(`)
	},
	headName: func(head string) string {
		if m := ktFuncRe.FindStringSubmatch(head); m != nil {
			return m[1]
		}
		return ""
	},
	// An expression-bodied function: `fun newToken() = Random.nextInt()`.
	inlineFn:      ktFuncRe,
	builds:        regexp.MustCompile(`\bjoinToString\b|\bconcatToString\b|\bbuildString\b|\bString\s*\(|\.\s*append\s*\(|\bStringBuilder\b`),
	bufFns:        map[string]bool{"nextBytes": true},
	nonProduction: randNonProduction,
}

var ktFuncRe = regexp.MustCompile(`\bfun\s+(?:<[^>]*>\s*)?(?:[\w.<>?]+\.)?([A-Za-z_]\w*)\s*\(`)
