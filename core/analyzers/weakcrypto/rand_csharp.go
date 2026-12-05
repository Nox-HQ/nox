// CRYPTO-002 for C#: System.Random (`new Random()`, `Random.Shared`, a local or
// field made from either) is predictable; RandomNumberGenerator and
// RNGCryptoServiceProvider are the fix, and Guid.NewGuid() is not reported
// because a version-4 GUID is CSPRNG-backed on .NET. See rand_lang.go.

package weakcrypto

import (
	"regexp"

	"github.com/nox-hq/nox/core/lexctx"
)

const csDrawMethods = `Next|NextBytes|NextDouble|NextInt64|NextSingle`

var csharpRand = &randLang{
	name:      "csharp",
	lex:       lexctx.LangCSharp,
	fix:       "System.Security.Cryptography.RandomNumberGenerator",
	prefilter: func(s string) bool { return containsAny(s, "Random") },
	split:     javaStatements,
	draws: []randDraw{
		{re: regexp.MustCompile(`\bnew\s+(?:System\s*\.\s*)?Random\s*\([^()]*\)\s*\.\s*(` + csDrawMethods + `)\s*\(`)},
		{re: regexp.MustCompile(`\b(?:System\s*\.\s*)?Random\s*\.\s*Shared\s*\.\s*(` + csDrawMethods + `)\s*\(`)},
	},
	rngDecl: []*regexp.Regexp{
		regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*new\s+(?:System\s*\.\s*)?Random\s*\(`),
		regexp.MustCompile(`\bRandom\s+([A-Za-z_]\w*)\s*=\s*new\s*\(`),
		regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*(?:System\s*\.\s*)?Random\s*\.\s*Shared\s*[;,)]`),
	},
	rngCall: func(vars string) *regexp.Regexp {
		return regexp.MustCompile(`(?:^|[^\w.])(?:` + vars + `)\s*\.\s*(` + csDrawMethods + `)\s*\(`)
	},
	headName: func(head string) string {
		if m := javaMethodHead.FindStringSubmatch(head); len(m) == 2 && !csControlWords[m[1]] {
			return m[1]
		}
		return ""
	},
	// `string GenerateToken() => …` and the property `Token => …`.
	inlineFn:      regexp.MustCompile(`([A-Za-z_]\w*)\s*(?:\([^()]*\))?\s*=>`),
	builds:        regexp.MustCompile(`\bnew\s+string\s*\(|[Ss]tring\s*\.\s*(?:Join|Concat)`),
	bufFns:        map[string]bool{"NextBytes": true},
	nonProduction: randNonProduction,
}

// csControlWords head a block without being a method.
var csControlWords = map[string]bool{
	"if": true, "for": true, "foreach": true, "while": true, "switch": true,
	"catch": true, "using": true, "lock": true, "fixed": true, "when": true,
	"return": true, "else": true, "do": true, "try": true, "finally": true,
}
