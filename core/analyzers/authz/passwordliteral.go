package authz

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	nsource "github.com/nox-hq/nox/core/source"
)

// AUTHN-007, THE PROPOSITION.
//
//	A password hasher is applied to a string literal: bcrypt.hash("Password123!",
//	10), hashpw(b"admin", gensalt()), make_password("changeme"),
//	passwordEncoder.encode("Records#2024"), password_hash("secret",
//	PASSWORD_DEFAULT). The only reason to hash a password is to store it as an
//	account's credential, so the account this code creates or resets -- a
//	seeded admin, every user a CSV import creates, a bootstrap operator -- has a
//	password that anyone who reads the source knows (CWE-798, hard-coded
//	credentials). Hashing does not help: the hash protects the stored value,
//	and the value is in the repository.
//
// THE HASHERS, with the literal as the whole first argument (a literal joined
// to a variable is not a known password):
//   - JavaScript/TypeScript: bcrypt/bcryptjs/argon2 .hash and .hashSync, and
//     the helpers an application names for the job: hashPassword, hashSync,
//     hash_password, encryptPassword, encodePassword, createPasswordHash,
//     generatePasswordHash;
//   - Python: bcrypt.hashpw, make_password, generate_password_hash,
//     get_password_hash, hash_password, passlib's pbkdf2_sha256/bcrypt/argon2/
//     sha256_crypt/sha512_crypt and a CryptContext (pwd_context) .hash and
//     .encrypt, and Django's user.set_password;
//   - Java/Kotlin: .encode on a password encoder -- a receiver named for a
//     password or credential encoder, a plain `encoder`, or a new
//     BCrypt/Argon2/Pbkdf2/SCrypt/Delegating encoder -- and BCrypt.hashpw;
//   - PHP: password_hash, Hash::make, Laravel's bcrypt();
//   - Ruby: BCrypt::Password.create;
//   - C#: HashPassword (Identity's PasswordHasher and BCrypt.Net);
//   - Go: bcrypt.GenerateFromPassword([]byte("...")).
//
// COUNTEREXAMPLES, not reported:
//   - a hash computed only to compare against when the account does not exist,
//     so a missing user takes as long as a wrong password: the statement names
//     it dummy, fake, decoy, timing, placeholder, invalid or unknown user;
//   - URLEncoder.encode and other encoders that are not password encoders;
//   - test code, test helpers and test-data factories (testutils, factories/,
//     factories.py), fixtures, examples, documentation;
//   - the call in a comment, or inside a string (a docstring showing usage).

// HasherLiteralRuleID is AUTHN-007, a password hasher applied to a literal.
const HasherLiteralRuleID = "AUTHN-007"

// pwLit is a string literal that is a whole argument on its own: quoted, on
// one line, with no interpolation. Python's b"" bytes prefix is allowed.
const pwLit = "(?:b?'[^'\\n\\\\]{1,128}'|b?\"[^\"\\n\\\\]{1,128}\"|`[^`$\\n\\\\]{1,128}`)"

// pwHasherRe matches a password hasher whose first argument is a literal, and
// the comma or parenthesis that closes that argument. Group 1 is the hasher
// text; group 2 the literal.
var pwHasherRe = regexp.MustCompile(`((?:` + strings.Join([]string{
	// JavaScript / TypeScript
	`\b(?:bcrypt|bcryptjs|argon2)\s*\.\s*(?:hash|hashSync)`,
	`(?:^|[^.\w$])(?:hashSync|hashPassword|hash_password|encryptPassword|encodePassword|createPasswordHash|generatePasswordHash)`,
	// Python
	`\b(?:bcrypt\s*\.\s*)?hashpw`,
	`\b(?:make_password|generate_password_hash|get_password_hash)`,
	`\b(?:pbkdf2_sha256|pbkdf2_sha512|sha256_crypt|sha512_crypt|pwd_context|password_context|passlib_context)\s*\.\s*(?:hash|encrypt)`,
	`\.\s*set_password`,
	// Java / Kotlin
	`\b(?:\w*(?:[Pp]assword|PASSWORD|[Cc]redential|[Pp]w|PW)\w*[Ee]ncoder|encoder)\s*\.\s*encode`,
	`\bnew\s+(?:BCrypt|Argon2|Pbkdf2|SCrypt|Delegating)\w*Encoder\s*\([^()]*\)\s*\.\s*encode`,
	`\bBCrypt\s*\.\s*hashpw`,
	// PHP
	`\bpassword_hash`,
	`\bHash\s*::\s*make`,
	`(?:^|[^\w>$.:])bcrypt`,
	// Ruby
	`\bBCrypt\s*::\s*Password\s*\.\s*create`,
	// C#
	`\bHashPassword\s*\(\s*(?:[\w.!]+\s*,\s*)?`,
	// Go
	`\bbcrypt\s*\.\s*GenerateFromPassword\s*\(\s*\[\]byte`,
}, "|") + `)\s*\(?\s*)(` + pwLit + `)\s*[,)]`)

// pwDummyRe marks the statement as a timing decoy rather than an account.
var pwDummyRe = regexp.MustCompile(`(?i)dummy|fake|decoy|timing|placeholder|constant.?time|not.?a.?real|invalid|nonexist|no.?such|unknown.?user|user.?not.?found`)

// pwLiteralSkipDirs hold test helpers, test data and documentation.
var pwLiteralSkipDirs = map[string]bool{
	"test": true, "tests": true, "testing": true, "testdata": true, "__tests__": true, "spec": true, "e2e": true,
	"testutils": true, "test_utils": true, "testhelpers": true, "test_helpers": true, "factories": true,
	"fixtures": true, "fixture": true, "examples": true, "example": true, "docs": true, "doc": true,
	"mocks": true, "mock": true, "__mocks__": true,
}

func skipPasswordLiteralPath(path string) bool {
	if nsource.IsTestPath(path) {
		return true
	}
	segs := strings.Split(strings.ToLower(strings.ReplaceAll(path, "\\", "/")), "/")
	for _, s := range segs[:len(segs)-1] {
		if pwLiteralSkipDirs[s] {
			return true
		}
	}
	base := segs[len(segs)-1]
	return base == "factories.py" || strings.HasSuffix(base, ".d.ts") || strings.Contains(base, ".min.")
}

// scanPasswordLiteral reports password hashers applied to a literal.
func scanPasswordLiteral(path string, lang lexctx.Lang, raw []byte) []findings.Finding {
	if skipPasswordLiteralPath(path) || !mayHashLiteral(raw) {
		return nil
	}
	sans := withoutComments(lang, raw)
	code := string(lexctx.MaskNonCode(lang, raw))
	starts := computeLineStarts(raw)
	var out []findings.Finding
	seen := map[int]bool{}
	for _, m := range pwHasherRe.FindAllStringSubmatchIndex(sans, -1) {
		hs, he, ls := m[2], m[3], m[4]
		// The hasher must be code, not text inside a string: a docstring or a
		// message that shows the call is not the call.
		name := strings.TrimLeft(sans[hs:he], " \t\n(.>$:")
		at := hs + strings.Index(sans[hs:he], name)
		if at >= len(code) || code[at] != sans[at] {
			continue
		}
		line := lineAt(starts, ls)
		if seen[line] || pwDummyRe.MatchString(statementAround(sans, hs, m[1])) {
			continue
		}
		seen[line] = true
		out = append(out, findings.Finding{
			RuleID:     HasherLiteralRuleID,
			Severity:   findings.SeverityHigh,
			Confidence: findings.ConfidenceMedium,
			Message: "Hard-coded credential -- " + hasherName(name) + " hashes a password written in the source, so anyone who reads " +
				"the code can sign in to the account it sets (CWE-798)",
			Location: findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata: map[string]string{"cwe": "CWE-798", "hasher": hasherName(name)},
		})
	}
	return out
}

// mayHashLiteral is a cheap prefilter: every hasher above contains one of these.
func mayHashLiteral(raw []byte) bool {
	s := string(raw)
	for _, k := range []string{"hash", "Hash", "HASH", "ncode", "set_password", "make_password", "crypt", "Crypt"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// hasherName is the call as the message names it: the text up to the opening
// parenthesis, whitespace collapsed.
func hasherName(s string) string {
	if i := strings.IndexByte(s, '('); i >= 0 && !strings.HasPrefix(s, "new") {
		s = s[:i]
	} else if strings.HasPrefix(s, "new") {
		if j := strings.LastIndex(s, ".encode"); j >= 0 {
			s = s[:j+len(".encode")]
		}
	}
	return strings.Join(strings.Fields(s), "")
}

// statementAround is the text of the lines the match spans: the assignment
// target (const dummyHash = ...) is on the first of them.
func statementAround(s string, from, to int) string {
	start := strings.LastIndexByte(s[:from], '\n') + 1
	end := strings.IndexByte(s[to:], '\n')
	if end < 0 {
		end = len(s) - to
	}
	return s[start : to+end]
}
