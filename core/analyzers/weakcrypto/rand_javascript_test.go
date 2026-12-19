package weakcrypto

import (
	"strings"
	"testing"
)

func TestJSFlagsSecurityUseOfMathRandom(t *testing.T) {
	for _, c := range []struct{ name, path, src, wantCtx string }{
		{"six-digit code stored on a user, bare code via shape",
			"src/auth.ts",
			"const code = Math.floor(Math.random() * 1000000).toString().padStart(6, \"0\"); user.emailVerificationCode = code;\n",
			"code"},
		{"same, on separate lines without semicolons",
			"src/auth.js",
			"function start(user) {\n  const code = Math.floor(Math.random() * 1000000).toString().padStart(6, '0')\n  user.emailVerificationCode = code\n}\n",
			"code"},
		{"reset token", "src/a.js",
			"const resetToken = Math.random().toString(36).slice(2);\n", "reset_token"},
		{"producer method with a security word", "src/svc.ts",
			"class S {\n  issueChangeToken() {\n    return Math.random().toString(36).substring(2, 8);\n  }\n}\n", "issue_change_token"},
		{"typed method", "src/svc.ts",
			"class S {\n  public static generateToken(len: number): string {\n    return Math.random().toString(36).slice(2);\n  }\n}\n", "generate_token"},
		{"function expression bound to a name", "src/svc.js",
			"exports.newSessionId = function () {\n  return String(Math.random());\n};\n", "new_session_id"},
		{"arrow with an expression body", "src/svc.js",
			"const makeApiKey = () => Math.random().toString(16).slice(2);\n", "make_api_key"},
		{"object-literal key", "src/svc.js",
			"const u = { otp: Math.floor(Math.random() * 9000) + 1000 };\n", "otp"},
		{"one forward hop through a neutral local", "src/svc.js",
			"function f(user) {\n  const v = Math.random().toString(36);\n  user.resetToken = v;\n}\n", "reset_token"},
		{"resetCode on a six-digit range", "src/svc.js",
			"const resetCode = Math.floor(Math.random()*1e6);\n", "reset_code"},
		{"security word beside an identifier word still accuses", "src/svc.js",
			"const tokenId = Math.floor(Math.random()*1e6);\n", "token_id"},
		{"pin", "src/svc.js",
			"const pin = Math.floor(Math.random() * 10000);\n", "pin"},
		{"qualified code, no shape needed", "src/svc.js",
			"const inviteCode = Math.random().toString(36).slice(2, 8);\n", "invite_code"},
		{"member assignment", "src/svc.js",
			"this.smsCode = Math.floor(100000 + Math.random() * 900000);\n", "sms_code"},
		{"inside a callback body", "src/routes.js",
			"app.post('/reset', (req, res) => {\n  const token = Math.random().toString(36);\n  res.send(token);\n});\n", "token"},
		{"mjs and tsx are scanned", "src/x.mjs",
			"const csrf = Math.random();\n", "csrf"},
		{"pseudoRandomBytes", "src/x.js",
			"const crypto = require('crypto');\nconst salt = crypto.pseudoRandomBytes(16);\n", "salt"},
		{"shape alone, neutral name", "src/x.js",
			"const n = Math.floor(Math.random() * 1000000);\nsend(n);\n", shapeOnlyHit},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := scanGo(t, c.path, c.src)
			if len(got) != 1 {
				t.Fatalf("want 1 finding, got %d: %+v", len(got), got)
			}
			if ctx := got[0].Metadata["context"]; ctx != c.wantCtx {
				t.Fatalf("blames %q, want %q", ctx, c.wantCtx)
			}
			if got[0].Metadata["cwe"] != "CWE-338, CWE-330" {
				t.Fatalf("cwe = %q", got[0].Metadata["cwe"])
			}
		})
	}
}

func TestJSIgnoresBenignOrSecureRandomness(t *testing.T) {
	for _, c := range []struct{ name, path, src string }{
		{"animation position", "src/a.js", "const x = Math.random() * 100;\n"},
		{"particle", "src/a.js", "const particleSpeed = Math.random() * 100;\n"},
		{"colour", "src/a.js", "const color = 'hsl(' + Math.floor(Math.random() * 360) + ', 50%, 50%)';\n"},
		{"jitter", "src/a.js", "const jitter = Math.random() * 100;\n"},
		{"delay vetoes a token name", "src/a.js", "const tokenRefreshDelay = Math.random() * 1000;\n"},
		{"retry", "src/a.js", "function retry() { return base * (1 + Math.random()); }\n"},
		{"backoff", "src/a.js", "const backoff = Math.min(cap, base * 2) * Math.random();\n"},
		{"picking a display item by length", "src/a.js",
			"const key = keys[Math.floor(Math.random() * keys.length)];\n"},
		{"picking by subscript", "src/a.js",
			"const token = tokens[Math.floor(Math.random() * 3)];\n"},
		{"shuffle", "src/a.js", "const shuffleKey = Math.random();\n"},
		{"sample", "src/a.js", "const sampleKey = Math.random();\n"},
		{"status code, not shaped like a code", "src/a.js",
			"const statusCode = [200, 404][Math.floor(Math.random() * 2)];\n"},
		{"error code", "src/a.js", "const errorCode = Math.floor(Math.random() * 100);\n"},
		{"country code", "src/a.js", "const countryCode = Math.floor(Math.random() * 250);\n"},
		{"zip code", "src/a.js", "const zipCode = Math.floor(Math.random() * 99999);\n"},
		{"six-digit shape vetoed by a benign word", "src/a.js",
			"const retryDelayMs = Math.floor(Math.random() * 1000000);\n"},
		{"shape vetoed by the enclosing function", "src/a.js",
			"function jitterFor() {\n  return Math.floor(Math.random() * 1000000);\n}\n"},
		{"quantity name does not accuse on shape", "src/a.js",
			"const maxCount = Math.floor(Math.random() * 1000000);\n"},
		{"JSX attribute is not an assignment to key", "src/a.jsx",
			"function L() {\n  return <li key={Math.random()}>x</li>;\n}\n"},
		{"member id built from a timestamp and a six-digit draw", "src/a.ts",
			"const id = `m${Date.now().toString(36)}${Math.floor(Math.random() * 1e6).toString(36)}`;\n"},
		{"requestId on a six-digit range", "src/a.js", "const requestId = Math.floor(Math.random()*1e6);\n"},
		{"orderReference on a six-digit range", "src/a.js", "const orderReference = Math.floor(Math.random()*1e6);\n"},
		{"colour with a six-digit range", "src/a.js",
			"const color = Math.floor(Math.random() * 16777215);\n"},
		{"length-scaled draw without a subscript", "src/a.js",
			"const key = Math.floor(Math.random() * keys.length);\n"},
		{"crypto.randomInt, the fix", "src/a.js",
			"const crypto = require('crypto');\nconst code = crypto.randomInt(100000, 1000000);\nconst resetToken = crypto.randomBytes(16).toString('hex');\n"},
		{"crypto.randomUUID", "src/a.js", "const sessionId = crypto.randomUUID();\n"},
		{"comment", "src/a.js", "// const token = Math.random();\n"},
		{"string", "src/a.js", "const doc = 'const token = Math.random()';\n"},
		{"neutral use", "src/a.js", "const n = Math.floor(Math.random() * 10);\nconsole.log(n);\n"},
		{"forward hop stops at reassignment", "src/a.js",
			"let v = Math.random();\nv = 0;\nconst sessionKey = String(v);\n"},
		{"spec file", "src/auth.spec.ts", "const resetToken = Math.random().toString(36);\n"},
		{"test dir", "src/__tests__/auth.ts", "const resetToken = Math.random().toString(36);\n"},
		{"fixtures dir", "src/fixtures/users.js", "const resetToken = Math.random().toString(36);\n"},
		{"seed file", "db/seeds/users.js", "const resetToken = Math.random().toString(36);\n"},
		{"seed file by name", "db/seed.js", "const resetToken = Math.random().toString(36);\n"},
		{"mocks dir", "src/__mocks__/auth.js", "const resetToken = Math.random().toString(36);\n"},
		{"mock by name", "src/auth.mock.ts", "const resetToken = Math.random().toString(36);\n"},
		{"story", "src/Button.stories.tsx", "const resetToken = Math.random().toString(36);\n"},
		{"minified bundle", "dist/app.min.js", "const resetToken = Math.random().toString(36);\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := scanGo(t, c.path, c.src); len(got) != 0 {
				t.Fatalf("want no finding, got %+v", got)
			}
		})
	}
}

func TestJSStatementsSplitWithoutSemicolons(t *testing.T) {
	src := "const a = 1\nconst b = Math.random()\n  .toString(36)\nfoo(() => {\n  inner()\n})\n"
	var got []string
	for _, s := range jsStatements([]byte(src)) {
		got = append(got, strings.TrimSpace(src[s.start:s.end]))
	}
	want := []string{"const a = 1", "const b = Math.random()\n  .toString(36)", "foo(() =>", "inner()", ")"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("statements = %q, want %q", got, want)
	}
}
