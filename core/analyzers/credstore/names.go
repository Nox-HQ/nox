package credstore

import (
	"regexp"
	"strings"
)

// words splits an identifier in any case style into lower-case words:
// passwordResetToken, password_reset_token and PASSWORD_RESET_TOKEN all give
// [password reset token].
func words(name string) []string {
	var out []string
	var cur []byte
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '_' || c == '-' || c == '$':
			flush()
		case c >= 'A' && c <= 'Z':
			// A capital starts a word unless it continues a run of capitals
			// that the next letter does not end (API in APIKey stays one word).
			if i > 0 && (name[i-1] < 'A' || name[i-1] > 'Z' || (i+1 < len(name) && name[i+1] >= 'a' && name[i+1] <= 'z')) {
				flush()
			}
			cur = append(cur, c)
		default:
			cur = append(cur, c)
		}
	}
	flush()
	return out
}

// norm is an identifier with case and separators removed, so a snake-case
// column and its camel-case field compare equal.
func norm(name string) string {
	return strings.Join(words(name), "")
}

// notValue: a word that says the column holds something other than the
// credential -- a protected form of it, a property of it, or a reference to it.
var notValue = map[string]bool{
	"hash": true, "hashed": true, "digest": true, "salt": true, "salted": true, "encrypted": true, "enc": true, "crypted": true,
	"cipher": true, "ciphertext": true, "sealed": true, "wrapped": true, "kms": true, "vault": true, "masked": true, "mask": true,
	"prefix": true, "suffix": true, "last4": true, "last": true, "hint": true, "fingerprint": true,
	"expiry": true, "expires": true, "expire": true, "expired": true, "expiration": true, "at": true, "on": true, "date": true, "time": true,
	"sent": true, "used": true, "created": true, "updated": true, "changed": true, "rotated": true, "count": true, "attempts": true,
	"policy": true, "length": true, "len": true, "strength": true, "history": true, "min": true, "max": true, "required": true,
	"enabled": true, "id": true, "ids": true, "type": true, "kind": true, "url": true, "uri": true, "name": true, "label": true,
	"field": true, "regex": true, "pattern": true, "version": true, "ref": true, "arn": true, "path": true, "file": true,
	"provider": true, "store": true, "location": true, "env": true, "var": true, "is": true, "has": true, "use": true,
	"show": true, "needs": true, "allow": true, "requires": true, "confirm": true, "confirmation": true, "question": true,
	"answer": true, "length_": true, "scope": true, "scopes": true, "status": true, "public": true,
}

// userish words before "password" still name the account's own password; any
// other qualifier (smtp_password, db_password) names a stored secret the
// application must read back.
var userish = map[string]bool{
	"user": true, "account": true, "admin": true, "login": true, "member": true, "customer": true,
	"plain": true, "plaintext": true, "clear": true, "cleartext": true, "raw": true, "temp": true, "temporary": true,
	"initial": true, "default": true, "current": true, "my": true, "employee": true, "staff": true, "student": true,
	"patient": true, "owner": true, "app": true, "portal": true, "one": true, "time": true,
}

var passwordWords = map[string]bool{"password": true, "passwd": true, "pwd": true, "passcode": true, "passphrase": true, "pass": true}

// tokenPurpose: a token or code with one of these words authenticates its
// holder for an account action.
var tokenPurpose = map[string]bool{
	"reset": true, "activation": true, "activate": true, "invite": true, "invitation": true, "verification": true, "verify": true,
	"magic": true, "unlock": true, "recovery": true, "otp": true, "onetime": true, "signup": true, "registration": true,
	"approval": true, "login": true, "email": true, "api": true, "personal": true,
}

var keyPurpose = map[string]bool{
	"api": true, "secret": true, "private": true, "client": true, "app": true, "application": true,
	"integration": true, "partner": true, "service": true, "webhook": true, "hmac": true, "shared": true,
}

// A signing_key is often the public half that verifies a signature; a
// signing secret is named secret and caught as one.

// tokenOwner: a model or table whose bare token, key, secret or code column
// is a credential.
var tokenOwner = regexp.MustCompile(`(?i)reset|invite|invitation|activation|verification|magic|otp|one_?time|api_?key|api_?token|` +
	`access_?key|personal_?access|webhook|signing|client_?secret|email_?confirm|unlock|recovery|apikey|apitoken`)

// classify names what credential a column named name, in a model or table
// named owner, holds: "password", "stored password", "token", "API key",
// "secret", or "" for none.
func classify(name, owner string) string {
	w := words(name)
	if len(w) == 0 {
		return ""
	}
	for _, x := range w[:len(w)-1] {
		if notValue[x] {
			return ""
		}
	}
	last := w[len(w)-1]
	switch {
	case passwordWords[last]:
		if last == "pass" && len(w) > 1 {
			return ""
		}
		for _, x := range w[:len(w)-1] {
			if !userish[x] && !passwordWords[x] {
				return "stored password"
			}
		}
		return "password"
	case last == "token" || last == "code":
		for _, x := range w[:len(w)-1] {
			if tokenPurpose[x] {
				return "token"
			}
		}
		if len(w) == 1 && tokenOwner.MatchString(owner) {
			return "token"
		}
	case last == "key" || last == "apikey":
		if last == "apikey" {
			return "API key"
		}
		if len(w) > 1 && keyPurpose[w[len(w)-2]] {
			return "API key"
		}
		if len(w) == 1 && tokenOwner.MatchString(owner) {
			return "API key"
		}
	case last == "secret" || (last == "seed" && len(w) > 1 && (w[len(w)-2] == "otp" || w[len(w)-2] == "totp" || w[len(w)-2] == "mfa")):
		return "secret"
	}
	return ""
}

// repoFacts are what the rule needs to know about the whole repository.
type repoFacts struct {
	pwHashed  bool
	digests   map[string]bool // normalised identifiers on a line that hashes
	dbSets    map[string]bool // C# entity types (DbSet<T>)
	devise    bool            // Rails Devise digests its token columns
	laravel   bool            // Laravel hashes its password reset tokens
	framework map[string]bool // token tables a framework manages
}

// pwAPI is a password hasher, a framework user model that hashes, or a
// library whose only job is password hashing.
var pwAPI = regexp.MustCompile(`(?i)\bbcrypt|argon2|\bscrypt|pbkdf2|make_password|set_password\s*\(|check_password\s*\(|generate_password_hash|` +
	`check_password_hash|PasswordEncoder|\bpasslib|hashpw|password_hash\s*\(|password_verify|has_secure_password|Rfc2898DeriveBytes|` +
	`PasswordHasher|AbstractUser\b|AbstractBaseUser|Hash::make|\bdevise\s*:|Devise\b|IdentityUser|UserManager<|` +
	`django\.contrib\.auth\.hashers|werkzeug\.security|PBEKeySpec|SecretKeyFactory`)

// hashRe is a digest or keyed hash applied to a value: a library digest, or a
// helper named for hashing a credential. Object identity hashes (hashCode,
// Objects.hash, GetHashCode, __hash__) are not one.
var hashRe = regexp.MustCompile(`(?i)\bmd5\w*\s*\(|\bsha-?(?:1|224|256|384|512)\w*\s*[.(]|createHash\s*\(|createHmac\s*\(|MessageDigest|DigestUtils|` +
	`\bhashlib\b|\bhmac\b|\bHashing\s*\.|Hash::make|\bhash_?(?:password|token|key|secret|value|hex|string|code)\w*\s*\(|` +
	`\w+_hash\s*\(|\bhashed\w*\s*\(|\bdigest\w*\s*\(|\bbcrypt|\bargon2|\bscrypt|pbkdf2|\bcrypt\s*\(|SHA256\.|SHA512\.|HMACSHA\d+`)

// pwAPIWords and hashWords are literal fragments every match of pwAPI and
// hashRe contains; a file or line without one is not run through the regex.
var (
	pwAPIWords = []string{"bcrypt", "argon2", "scrypt", "pbkdf2", "password", "passlib", "hashpw", "rfc2898", "abstractuser",
		"abstractbaseuser", "hash::make", "devise", "identityuser", "usermanager<", "hashers", "werkzeug.security", "pbekeyspec", "secretkeyfactory"}
	hashWords = []string{"md5", "sha", "hash", "digest", "hmac", "crypt", "pbkdf2", "argon2"}
)

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

var pwWordRe = regexp.MustCompile(`(?i)pass(?:word|wd|code|phrase)?|pwd`)

var identRe = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

var deviseRe = regexp.MustCompile(`\bdevise\s*:`)

var dbSetRe = regexp.MustCompile(`DbSet\s*<\s*(\w+)\s*>`)

func newRepoFacts(files []*file) *repoFacts {
	r := &repoFacts{digests: map[string]bool{}, dbSets: map[string]bool{}}
	for _, f := range files {
		if f.kind == kSQL || f.kind == kPrisma {
			continue
		}
		lower := strings.ToLower(f.code)
		if !r.pwHashed && containsAny(lower, pwAPIWords) && pwAPI.MatchString(f.code) {
			r.pwHashed = true
		}
		if f.kind == kRuby && deviseRe.MatchString(f.code) {
			r.devise = true
		}
		if f.kind == kPHP && strings.Contains(f.code, `Illuminate\`) {
			r.laravel = true
		}
		if f.kind == kCSharp {
			for _, m := range dbSetRe.FindAllStringSubmatch(f.code, -1) {
				r.dbSets[m[1]] = true
			}
		}
		if !containsAny(lower, hashWords) {
			continue
		}
		for _, line := range strings.Split(f.code, "\n") {
			if !containsAny(strings.ToLower(line), hashWords) || !hashRe.MatchString(line) {
				continue
			}
			if !r.pwHashed && pwWordRe.MatchString(line) {
				r.pwHashed = true
			}
			for _, id := range identRe.FindAllString(line, -1) {
				r.digests[norm(strings.TrimPrefix(strings.TrimPrefix(id, "set"), "Set"))] = true
			}
		}
	}
	return r
}

// digested reports a line in the repository that hashes a value named like
// the column on its way in (setToken(sha256(raw)), token_digest = hash(token)).
func (r *repoFacts) digested(name string) bool {
	return r.digests[norm(name)]
}

// frameworkManaged: token columns a framework writes only as a digest.
func (r *repoFacts) frameworkManaged(name, owner string) bool {
	n := norm(name)
	if r.devise && (n == "resetpasswordtoken" || n == "confirmationtoken" || n == "unlocktoken" || n == "invitationtoken") {
		return true
	}
	o := norm(owner)
	return r.laravel && n == "token" && (o == "passwordresets" || o == "passwordresettokens")
}

// protectedFile: an encrypting converter, type or call.
var protectedFile = regexp.MustCompile(`(?i)@Convert\s*\(|@ColumnTransformer|EncryptedType|Encrypted\w*Field|\bencrypt\w*\s*\(|\bCipher\b|Fernet|` +
	`AttributeConverter|\bencrypts\s+:|lockbox|attr_encrypted|HasConversion\s*\(`)

// protected: the column's model or table hashes or encrypts a value -- a
// converter on the field, a hashing helper in the class -- or the author says
// so where the column is declared: on its line, in the comment block directly
// above it, or in the one above its class or statement. Encryption done in
// application code is invisible at the column; the comment is the evidence
// left there.
func protected(f *file, d decl) bool {
	span := f.code[d.from:min(d.to, len(f.code))]
	if protectedFile.MatchString(span) || hashRe.MatchString(span) {
		return true
	}
	lines := strings.Split(string(f.raw), "\n")
	if d.line-1 < len(lines) && saysProtected.MatchString(lines[d.line-1]) {
		return true
	}
	return saysProtected.MatchString(commentAbove(lines, d.line-1)) ||
		saysProtected.MatchString(commentAbove(lines, lineOf(f.raw, d.from)-1))
}

// saysProtected: a comment that says the value is encrypted, sealed or hashed.
var saysProtected = regexp.MustCompile(`(?i)encrypt|\bseal(?:ed|s)?\b|\bcipher|\bcodec\b|at[- ]rest|\bkms\b|\bvault\b|\bhash(?:ed)?\b|pgcrypto|\bdigest\b`)

var commentLine = regexp.MustCompile(`^\s*(?:--|//|#|/\*|\*|""")`)

// commentAbove returns the contiguous comment lines directly above line i
// (0-based).
func commentAbove(lines []string, i int) string {
	var b strings.Builder
	for j := i - 1; j >= 0 && j < len(lines) && commentLine.MatchString(lines[j]); j-- {
		b.WriteString(lines[j])
		b.WriteByte('\n')
	}
	return b.String()
}

func lineOf(raw []byte, off int) int {
	return strings.Count(string(raw[:min(off, len(raw))]), "\n") + 1
}
