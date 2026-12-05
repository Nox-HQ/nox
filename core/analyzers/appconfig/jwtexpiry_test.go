package appconfig

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// jwtHits runs the analyzer's file entry point and returns "line:shape" for
// every APPCFG-013 finding, checking the rule's metadata on the way.
func jwtHits(t *testing.T, path, src string) []string {
	t.Helper()
	lang := lexctx.LangFromPath(path)
	var out []string
	for _, f := range ScanFile(path, lang, []byte(src)) {
		if f.RuleID != RuleJWTExpiry {
			continue
		}
		checkJWTMetadata(t, f, lang)
		out = append(out, strconv.Itoa(f.Location.StartLine)+":"+f.Metadata["shape"])
	}
	return out
}

func checkJWTMetadata(t *testing.T, f findings.Finding, lang lexctx.Lang) {
	t.Helper()
	if f.Metadata["cwe"] != "CWE-613" || f.Metadata["language"] != lang.String() {
		t.Errorf("metadata = %v, want cwe CWE-613 and language %s", f.Metadata, lang)
	}
	switch f.Metadata["shape"] {
	case shapeVerifyNoExp:
		if f.Severity != findings.SeverityHigh || f.Confidence != findings.ConfidenceHigh {
			t.Errorf("verify-no-exp is %s/%s, want high/high", f.Severity, f.Confidence)
		}
	case shapeIssuedNoExp:
		if f.Severity != findings.SeverityMedium || f.Confidence != findings.ConfidenceMedium {
			t.Errorf("issued-no-exp is %s/%s, want medium/medium", f.Severity, f.Confidence)
		}
	default:
		t.Errorf("shape = %q", f.Metadata["shape"])
	}
}

type jwtCase struct {
	name, path, src string
	want            []string
}

func runJWTCases(t *testing.T, cases []jwtCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := jwtHits(t, c.path, c.src)
			if !slices.Equal(got, c.want) {
				t.Fatalf("hits = %v, want %v\n%s", got, c.want, c.src)
			}
		})
	}
}

func TestJWTExpiryJavaScript(t *testing.T) {
	const req = "const jwt = require('jsonwebtoken');\n"
	runJWTCases(t, []jwtCase{
		{"verify ignoreExpiration", "auth.js", req + "const c = jwt.verify(token, key, { ignoreExpiration: true });\n", []string{"2:verify-no-exp"}},
		{"verify options object on its own lines", "auth.ts", req + "const opts = {\n  algorithms: ['HS256'],\n  ignoreExpiration: true,\n};\njwt.verify(t, k, opts);\n", []string{"4:verify-no-exp"}},
		{"verify quoted key", "auth.js", req + "jwt.verify(t, k, { 'ignoreExpiration': true });\n", []string{"2:verify-no-exp"}},
		{"verify ignoreExpiration false", "auth.js", req + "jwt.verify(t, k, { ignoreExpiration: false });\n", nil},
		{"verify key in a comment", "auth.js", req + "// jwt.verify(t, k, { ignoreExpiration: true });\njwt.verify(t, k);\n", nil},
		{"verify key in a plain string", "auth.js", req + "log(\"never pass ignoreExpiration: true to verify\");\n", nil},
		{"verify in a spec file", "auth.spec.js", req + "jwt.verify(t, k, { ignoreExpiration: true });\n", nil},
		{"verify in a test directory", "__tests__/auth.js", req + "jwt.verify(t, k, { ignoreExpiration: true });\n", nil},

		{"sign without expiry", "token.js", req + "\nfunction issue(user) {\n  return jwt.sign({ id: user.id }, secret);\n}\n", []string{"4:issued-no-exp"}},
		{"sign with unrelated options", "token.js", req + "const t = jwt.sign({ id: 1 }, secret, { algorithm: 'HS256' });\n", []string{"2:issued-no-exp"}},
		{"jsonwebtoken receiver", "token.js", "const jsonwebtoken = require('jsonwebtoken');\nconst t = jsonwebtoken.sign({ id: 1 }, secret);\n", []string{"2:issued-no-exp"}},
		{"payload variable with no exp", "token.js", req + "function f(u) {\n  const payload = { sub: u.id, role: u.role };\n  return jwt.sign(payload, secret);\n}\n", []string{"4:issued-no-exp"}},
		{"payload identifier not seen", "token.js", req + "function f(payload) {\n  return jwt.sign(payload, secret);\n}\n", []string{"3:issued-no-exp"}},
		{"expiresIn option", "token.js", req + "const t = jwt.sign({ id: 1 }, secret, { expiresIn: '1h' });\n", nil},
		{"exp in the payload literal", "token.js", req + "const t = jwt.sign({ id: 1, exp: Math.floor(Date.now() / 1000) + 3600 }, secret);\n", nil},
		{"exp shorthand in the payload", "token.js", req + "const t = jwt.sign({ id, exp }, secret);\n", nil},
		{"maxAge option", "token.js", req + "const t = jwt.sign({ id: 1 }, secret, { maxAge: '1h' });\n", nil},
		{"payload variable with exp in its literal", "token.js", req + "function f(u) {\n  const payload = { sub: u.id, exp: now() + 60 };\n  return jwt.sign(payload, secret);\n}\n", nil},
		{"payload variable with exp assigned before", "token.js", req + "function f(u) {\n  const payload = { sub: u.id };\n  payload.exp = now() + 60;\n  return jwt.sign(payload, secret);\n}\n", nil},
		{"payload variable with exp keyed before", "token.js", req + "function f(u) {\n  const payload = { sub: u.id };\n  payload['exp'] = now() + 60;\n  return jwt.sign(payload, secret);\n}\n", nil},
		{"options variable with expiresIn", "token.js", req + "function f(u) {\n  const opts = { expiresIn: '15m' };\n  return jwt.sign({ id: u.id }, secret, opts);\n}\n", nil},
		{"payload variable built by a call is not read", "token.js", req + "function f(u) {\n  const payload = build(u);\n  return jwt.sign(payload, secret);\n}\n", nil},
		{"payload from a call is not read", "token.js", req + "const t = jwt.sign(buildClaims(user), secret);\n", nil},
		{"payload with a spread is not read", "token.js", req + "const t = jwt.sign({ ...user }, secret);\n", nil},
		{"commented-out sign", "token.js", req + "// const t = jwt.sign({ id: 1 }, secret);\n", nil},
		{"sign in a string", "token.js", req + "log('call jwt.sign({ id: 1 }, secret) later');\n", nil},
		{"sign in a spec file", "token.spec.ts", req + "const t = jwt.sign({ id: 1 }, secret);\n", nil},
		{"sign in a fixtures directory", "fixtures/token.js", req + "const t = jwt.sign({ id: 1 }, secret);\n", nil},
		{"jwt is a project wrapper", "token.js", "import jwt from '../lib/jwt';\nconst t = jwt.sign({ id: 1 });\n", nil},
	})
}

func TestJWTExpiryJavaScriptPluginsInOneFile(t *testing.T) {
	runJWTCases(t, []jwtCase{
		{"fastify registered without expiry", "app.js", "app.register(jwt, { secret: 'x' });\napp.post('/login', async (req, reply) => {\n  const token = app.jwt.sign({ id: 1 });\n  return { token };\n});\n", []string{"3:issued-no-exp"}},
		{"fastify reply.jwtSign", "app.js", "fastify.register(require('@fastify/jwt'), { secret: process.env.S });\nfastify.get('/', async (req, reply) => {\n  return reply.jwtSign({ id: 1 });\n});\n", []string{"3:issued-no-exp"}},
		{"fastify request.server.jwt.sign", "app.js", "app.register(fastifyJwt, { secret: 'x', sign: { algorithm: 'HS256' } });\nasync function h(request) {\n  return request.server.jwt.sign({ id: 1 });\n}\n", []string{"3:issued-no-exp"}},
		{"fastify registered with expiry", "app.js", "app.register(jwt, { secret: 'x', sign: { expiresIn: '1h' } });\nconst token = app.jwt.sign({ id: 1 });\n", nil},
		{"fastify call options carry expiry", "app.js", "app.register(jwt, { secret: 'x' });\nconst token = app.jwt.sign({ id: 1 }, { expiresIn: '1h' });\n", nil},
		{"fastify not registered anywhere", "app.js", "const token = app.jwt.sign({ id: 1 });\n", nil},
		{"fastify options are a variable", "app.js", "app.register(jwt, jwtOptions);\nconst token = app.jwt.sign({ id: 1 });\n", nil},
		{"nest registered without signOptions", "auth.service.ts", "JwtModule.register({ secret: 'x' });\nclass A {\n  login() {\n    return this.jwtService.sign({ sub: 1 });\n  }\n}\n", []string{"4:issued-no-exp"}},
		{"nest signAsync and this.jwt", "auth.service.ts", "JwtModule.register({ secret: 'x', signOptions: { algorithm: 'HS256' } });\nclass A {\n  async login() {\n    return this.jwt.signAsync({ sub: 1 });\n  }\n}\n", []string{"4:issued-no-exp"}},
		{"nest registered with expiry", "auth.service.ts", "JwtModule.register({ secret: 'x', signOptions: { expiresIn: '60s' } });\nclass A {\n  login() {\n    return this.jwtService.sign({ sub: 1 });\n  }\n}\n", nil},
		{"nest registerAsync factory with expiry", "auth.service.ts", "JwtModule.registerAsync({\n  useFactory: (c) => ({ secret: c.get('S'), signOptions: { expiresIn: c.get('E') } }),\n});\nclass A {\n  login() {\n    return this.jwtService.sign({ sub: 1 });\n  }\n}\n", nil},
		{"nest registerAsync factory without expiry", "auth.service.ts", "JwtModule.registerAsync({\n  useFactory: (c) => ({ secret: c.get('S') }),\n});\nclass A {\n  login() {\n    return this.jwtService.sign({ sub: 1 });\n  }\n}\n", []string{"6:issued-no-exp"}},
		{"nest call options carry expiry", "auth.service.ts", "JwtModule.register({ secret: 'x' });\nclass A {\n  login() {\n    return this.jwtService.sign({ sub: 1 }, { expiresIn: '1h' });\n  }\n}\n", nil},
		{"nest not registered anywhere", "auth.service.ts", "class A {\n  login() {\n    return this.jwtService.sign({ sub: 1 });\n  }\n}\n", nil},
	})
}

// scanProject writes files under a temporary root and runs ScanArtifacts, the
// two-pass entry point, returning "path:line:shape" for APPCFG-013.
func scanProject(t *testing.T, files map[string]string) []string {
	t.Helper()
	root := t.TempDir()
	var arts []discovery.Artifact
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range paths {
		abs := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(files[p]), 0o600); err != nil {
			t.Fatal(err)
		}
		arts = append(arts, discovery.Artifact{Path: p, AbsPath: abs})
	}
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range fs.Findings() {
		if f.RuleID == RuleJWTExpiry {
			out = append(out, f.Location.FilePath+":"+strconv.Itoa(f.Location.StartLine)+":"+f.Metadata["shape"])
		}
	}
	slices.Sort(out)
	return out
}

func TestJWTExpiryPluginRegistrationInAnotherFile(t *testing.T) {
	signCall := "export function issue(app, user) {\n  return app.jwt.sign({ id: user.id });\n}\n"
	nestCall := "export class AuthService {\n  login() {\n    return this.jwtService.sign({ sub: 1 });\n  }\n}\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"fastify: registered without expiry elsewhere", map[string]string{"plugins/jwt.js": "app.register(require('@fastify/jwt'), { secret: process.env.S });\n", "routes/login.js": signCall}, []string{"routes/login.js:2:issued-no-exp"}},
		{"fastify: registered with expiry elsewhere", map[string]string{"plugins/jwt.js": "app.register(fastifyJwt, { secret: 's', sign: { expiresIn: '1h' } });\n", "routes/login.js": signCall}, nil},
		{"fastify: one registration with expiry wins", map[string]string{"a/jwt.js": "app.register(jwt, { secret: 'a' });\n", "b/jwt.js": "app.register(jwt, { secret: 'b', sign: { expiresIn: '1d' } });\n", "routes/login.js": signCall}, nil},
		{"nest: one registration with expiry wins", map[string]string{"a.module.ts": "JwtModule.register({ secret: 'a' });\n", "b.module.ts": "JwtModule.register({ secret: 'b', signOptions: { expiresIn: '1d' } });\n", "auth.service.ts": nestCall}, nil},
		{"fastify: no registration visible", map[string]string{"routes/login.js": signCall}, nil},
		{"fastify: a registration in a test file does not count", map[string]string{"plugins/jwt.spec.js": "app.register(jwt, { secret: 's' });\n", "routes/login.js": signCall}, nil},
		{"nest: module without signOptions", map[string]string{"auth.module.ts": "JwtModule.register({ secret: 's' });\n", "auth.service.ts": nestCall}, []string{"auth.service.ts:3:issued-no-exp"}},
		{"nest: module with signOptions expiresIn", map[string]string{"auth.module.ts": "JwtModule.register({ secret: 's', signOptions: { expiresIn: '60m' } });\n", "auth.service.ts": nestCall}, nil},
		{"nest: registerAsync with expiry", map[string]string{"auth.module.ts": "JwtModule.registerAsync({\n  inject: [ConfigService],\n  useFactory: async (c) => ({ secret: c.get('S'), signOptions: { expiresIn: '1h' } }),\n});\n", "auth.service.ts": nestCall}, nil},
		{"nest: no module visible", map[string]string{"auth.service.ts": nestCall}, nil},
		{"fastify and nest are separate", map[string]string{"plugins/jwt.js": "app.register(jwt, { secret: 's', sign: { expiresIn: '1h' } });\n", "auth.service.ts": nestCall, "auth.module.ts": "JwtModule.register({ secret: 's' });\n"}, []string{"auth.service.ts:3:issued-no-exp"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := scanProject(t, c.files); !slices.Equal(got, c.want) {
				t.Fatalf("hits = %v, want %v", got, c.want)
			}
		})
	}
}

func TestJWTExpiryPython(t *testing.T) {
	runJWTCases(t, []jwtCase{
		{"verify_exp False", "auth.py", "import jwt\nclaims = jwt.decode(t, key, algorithms=['HS256'], options={\"verify_exp\": False})\n", []string{"2:verify-no-exp"}},
		{"verify_exp False on its own line", "auth.py", "import jwt\nclaims = jwt.decode(\n    t,\n    key,\n    options={\n        'verify_exp': False,\n    },\n)\n", []string{"6:verify-no-exp"}},
		{"python-jose verify_exp False", "auth.py", "from jose import jwt\nclaims = jwt.decode(t, key, options={'verify_exp': False})\n", []string{"2:verify-no-exp"}},
		{"verify_exp True", "auth.py", "import jwt\nclaims = jwt.decode(t, key, algorithms=['HS256'], options={\"verify_exp\": True})\n", nil},
		{"verify_exp in a comment", "auth.py", "import jwt\n# options={\"verify_exp\": False}\nclaims = jwt.decode(t, key, algorithms=['HS256'])\n", nil},
		{"verify_exp in a plain string", "auth.py", "import jwt\nmsg = 'do not set \"verify_exp\": False'\n", nil},

		{"encode dict literal without exp", "token.py", "import jwt\n\ndef issue(u):\n    return jwt.encode({\"sub\": u.id}, KEY, algorithm=\"HS256\")\n", []string{"4:issued-no-exp"}},
		{"encode payload variable without exp", "token.py", "import jwt\n\ndef issue(u):\n    payload = {\"sub\": u.id, \"role\": u.role}\n    return jwt.encode(payload, KEY, algorithm=\"HS256\")\n", []string{"5:issued-no-exp"}},
		{"encode payload parameter", "token.py", "from jose import jwt\n\ndef issue(payload):\n    return jwt.encode(payload, KEY)\n", []string{"4:issued-no-exp"}},
		{"encode payload keyword", "token.py", "import jwt\ntok = jwt.encode(key=KEY, payload={\"sub\": 1})\n", []string{"2:issued-no-exp"}},
		{"encode dict literal with exp", "token.py", "import jwt\ndef issue(u):\n    return jwt.encode({\"sub\": u.id, \"exp\": now() + 60}, KEY)\n", nil},
		{"encode payload variable with exp key", "token.py", "import jwt\ndef issue(u):\n    payload = {\"sub\": u.id, 'exp': now() + 60}\n    return jwt.encode(payload, KEY)\n", nil},
		{"encode payload variable with exp assigned", "token.py", "import jwt\ndef issue(u):\n    payload = {\"sub\": u.id}\n    payload[\"exp\"] = now() + 60\n    return jwt.encode(payload, KEY)\n", nil},
		{"encode copy updated with exp", "token.py", "import jwt\ndef issue(data):\n    to_encode = data.copy()\n    to_encode.update({\"exp\": expire})\n    return jwt.encode(to_encode, KEY)\n", nil},
		{"encode literal updated with exp", "token.py", "import jwt\ndef issue():\n    to_encode = {\"sub\": 1}\n    to_encode.update({\"exp\": expire})\n    return jwt.encode(to_encode, KEY)\n", nil},
		{"encode payload built by a call", "token.py", "import jwt\ndef issue(u):\n    payload = build_claims(u)\n    return jwt.encode(payload, KEY)\n", nil},
		{"encode dict with a spread", "token.py", "import jwt\ndef issue(c):\n    return jwt.encode({**c, \"sub\": 1}, KEY)\n", nil},
		{"encode commented out", "token.py", "import jwt\n# tok = jwt.encode({\"sub\": 1}, KEY)\n", nil},
		{"encode from another library", "token.py", "from authlib.jose import jwt\ntok = jwt.encode({'alg': 'HS256'}, {'sub': 1}, KEY)\n", nil},
		{"encode in a test file", "test_token.py", "import jwt\ntok = jwt.encode({\"sub\": 1}, KEY)\n", nil},
		{"encode in tests directory", "tests/token.py", "import jwt\ntok = jwt.encode({\"sub\": 1}, KEY)\n", nil},
	})
}

func TestJWTExpiryJavaKotlin(t *testing.T) {
	runJWTCases(t, []jwtCase{
		{"auth0 acceptExpiresAt Long.MAX_VALUE", "V.java", "class V {\n  void f() {\n    JWT.require(alg).acceptExpiresAt(Long.MAX_VALUE).build();\n  }\n}\n", []string{"3:verify-no-exp"}},
		{"auth0 acceptExpiresAt a year", "V.java", "class V {\n  void f() {\n    JWT.require(alg).acceptExpiresAt(31536000L).build();\n  }\n}\n", []string{"3:verify-no-exp"}},
		{"jjwt skew a product of years", "V.java", "class V {\n  void f() {\n    Jwts.parserBuilder().setAllowedClockSkewSeconds(86400 * 365).build();\n  }\n}\n", []string{"3:verify-no-exp"}},
		{"jjwt clockSkewSeconds Long.MAX_VALUE in Kotlin", "V.kt", "fun f() {\n  Jwts.parser().clockSkewSeconds(Long.MAX_VALUE).build()\n}\n", []string{"2:verify-no-exp"}},
		{"small acceptExpiresAt", "V.java", "class V {\n  void f() {\n    JWT.require(alg).acceptExpiresAt(60).build();\n  }\n}\n", nil},
		{"small clock skew", "V.java", "class V {\n  void f() {\n    Jwts.parserBuilder().setAllowedClockSkewSeconds(30).build();\n  }\n}\n", nil},
		{"skew from a variable", "V.java", "class V {\n  void f() {\n    Jwts.parserBuilder().setAllowedClockSkewSeconds(skew).build();\n  }\n}\n", nil},
		{"tolerance in a comment", "V.java", "class V {\n  // JWT.require(alg).acceptExpiresAt(Long.MAX_VALUE)\n}\n", nil},

		{"jjwt chain without expiration", "T.java", "class T {\n  String f(User u) {\n    return Jwts.builder()\n        .setSubject(u.getName())\n        .signWith(KEY)\n        .compact();\n  }\n}\n", []string{"3:issued-no-exp"}},
		{"jjwt chain with setExpiration", "T.java", "class T {\n  String f(User u) {\n    return Jwts.builder()\n        .setSubject(u.getName())\n        .setExpiration(new Date(now + 3600000))\n        .signWith(KEY)\n        .compact();\n  }\n}\n", nil},
		{"jjwt chain with expiration", "T.java", "class T {\n  String f(User u) {\n    return Jwts.builder().subject(u.getName()).expiration(exp).signWith(KEY).compact();\n  }\n}\n", nil},
		{"jjwt chain with claim exp", "T.java", "class T {\n  String f(User u) {\n    return Jwts.builder().claim(\"exp\", t).signWith(KEY).compact();\n  }\n}\n", nil},
		{"jjwt claims map without exp", "T.java", "class T {\n  String f(Map<String, Object> claims) {\n    return Jwts.builder().setClaims(claims).signWith(KEY).compact();\n  }\n}\n", []string{"3:issued-no-exp"}},
		{"jjwt claims map given exp above", "T.java", "class T {\n  String f(Map<String, Object> claims) {\n    claims.put(\"exp\", t);\n    return Jwts.builder().setClaims(claims).signWith(KEY).compact();\n  }\n}\n", nil},
		{"jjwt builder finished elsewhere", "T.java", "class T {\n  JwtBuilder f() {\n    return Jwts.builder().setSubject(\"x\");\n  }\n}\n", nil},
		{"jjwt kotlin chain", "T.kt", "class T {\n  fun f(u: User): String =\n    Jwts.builder()\n      .subject(u.name)\n      .signWith(KEY)\n      .compact()\n}\n", []string{"3:issued-no-exp"}},
		{"jjwt token stored with a Redis TTL", "T.java", "class T {\n  String f(User u) {\n    String t = Jwts.builder().setSubject(u.getName()).signWith(KEY).compact();\n    redisTemplate.opsForValue().set(\"tok:\" + u.getId(), t, 30, TimeUnit.MINUTES);\n    return t;\n  }\n}\n", nil},
		{"jjwt token stored with expire", "T.java", "class T {\n  String f(User u) {\n    String t = Jwts.builder().setSubject(u.getName()).signWith(KEY).compact();\n    redis.set(k, t);\n    redis.expire(k, 1800);\n    return t;\n  }\n}\n", nil},
		{"jjwt token stored with setCacheObject", "T.java", "class T {\n  String f(User u) {\n    String t = Jwts.builder().setSubject(u.getName()).signWith(KEY).compact();\n    redisCache.setCacheObject(k, t, 30, TimeUnit.MINUTES);\n    return t;\n  }\n}\n", nil},
		{"jjwt token stored with a Duration", "T.java", "class T {\n  String f(User u) {\n    String t = Jwts.builder().setSubject(u.getName()).signWith(KEY).compact();\n    ops.set(k, t, Duration.ofMinutes(30));\n    return t;\n  }\n}\n", nil},
		{"jjwt chain commented out", "T.java", "class T {\n  // return Jwts.builder().setSubject(\"x\").compact();\n}\n", nil},
		{"jjwt in a test directory", "src/test/java/T.java", "class T {\n  String f() { return Jwts.builder().setSubject(\"x\").compact(); }\n}\n", nil},

		{"auth0 chain without expiry", "T.java", "class T {\n  String f(User u) {\n    return JWT.create()\n        .withSubject(u.getName())\n        .sign(Algorithm.HMAC256(key));\n  }\n}\n", []string{"3:issued-no-exp"}},
		{"auth0 chain with withExpiresAt", "T.java", "class T {\n  String f(User u) {\n    return JWT.create()\n        .withSubject(u.getName())\n        .withExpiresAt(new Date(now))\n        .sign(Algorithm.HMAC256(key));\n  }\n}\n", nil},
		{"auth0 chain with withClaim exp", "T.kt", "fun f() = JWT.create().withClaim(\"exp\", t).sign(alg)\n", nil},
		{"auth0 kotlin without expiry", "T.kt", "fun f(u: User): String {\n  return JWT.create().withSubject(u.name).sign(alg)\n}\n", []string{"2:issued-no-exp"}},
	})
}

func TestJWTExpiryGo(t *testing.T) {
	const imp = "package auth\n\nimport \"github.com/golang-jwt/jwt/v5\"\n"
	runJWTCases(t, []jwtCase{
		{"WithoutClaimsValidation", "v.go", imp + "func v(s string) {\n\tjwt.NewParser(jwt.WithoutClaimsValidation()).Parse(s, kf)\n}\n", []string{"5:verify-no-exp"}},
		{"SkipClaimsValidation literal", "v.go", imp + "func v(s string) {\n\tp := jwt.Parser{SkipClaimsValidation: true}\n\t_ = p\n}\n", []string{"5:verify-no-exp"}},
		{"SkipClaimsValidation assigned", "v.go", imp + "func v(p *jwt.Parser) {\n\tp.SkipClaimsValidation = true\n}\n", []string{"5:verify-no-exp"}},
		{"SkipClaimsValidation false", "v.go", imp + "func v() {\n\tp := jwt.Parser{SkipClaimsValidation: false}\n\t_ = p\n}\n", nil},
		{"WithoutClaimsValidation in a comment", "v.go", imp + "// jwt.WithoutClaimsValidation() would skip exp\nfunc v() {}\n", nil},

		{"MapClaims without exp", "t.go", imp + "func f(u string) (string, error) {\n\ttok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{\n\t\t\"sub\": u,\n\t})\n\treturn tok.SignedString(key)\n}\n", []string{"5:issued-no-exp"}},
		{"MapClaims with exp", "t.go", imp + "func f(u string) (string, error) {\n\ttok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{\n\t\t\"sub\": u,\n\t\t\"exp\": time.Now().Add(time.Hour).Unix(),\n\t})\n\treturn tok.SignedString(key)\n}\n", nil},
		{"embedded RegisteredClaims without ExpiresAt", "t.go", imp + "type Claims struct {\n\tUserID string\n\tjwt.RegisteredClaims\n}\n\nfunc f(u string) {\n\ttok := jwt.NewWithClaims(jwt.SigningMethodHS256, &Claims{UserID: u})\n\t_ = tok\n}\n", []string{"10:issued-no-exp"}},
		{"embedded RegisteredClaims with ExpiresAt", "t.go", imp + "type Claims struct {\n\tUserID string\n\tjwt.RegisteredClaims\n}\n\nfunc f(u string) {\n\ttok := jwt.NewWithClaims(jwt.SigningMethodHS256, &Claims{UserID: u, RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(exp)}})\n\t_ = tok\n}\n", nil},
		{"claims variable literal without exp", "t.go", imp + "func f(u string) {\n\tclaims := jwt.MapClaims{\"sub\": u}\n\ttok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)\n\t_ = tok\n}\n", []string{"6:issued-no-exp"}},
		{"claims variable with exp assigned", "t.go", imp + "func f(u string) {\n\tclaims := jwt.MapClaims{\"sub\": u}\n\tclaims[\"exp\"] = exp\n\ttok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)\n\t_ = tok\n}\n", nil},
		{"claims variable struct with ExpiresAt assigned", "t.go", imp + "type C struct{ jwt.StandardClaims }\n\nfunc f() {\n\tc := C{}\n\tc.ExpiresAt = exp\n\ttok := jwt.NewWithClaims(jwt.SigningMethodHS256, c)\n\t_ = tok\n}\n", nil},
		{"claims built by a helper", "t.go", imp + "func f(u string) {\n\tclaims := build(u)\n\ttok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)\n\t_ = tok\n}\n", nil},
		{"claims parameter", "t.go", imp + "func f(claims jwt.Claims) {\n\ttok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)\n\t_ = tok\n}\n", nil},
		{"struct that cannot carry exp", "t.go", imp + "type P struct{ Sub string }\n\nfunc f() {\n\ttok := jwt.NewWithClaims(jwt.SigningMethodHS256, P{Sub: \"x\"})\n\t_ = tok\n}\n", nil},
		{"NewWithClaims in a comment", "t.go", imp + "// jwt.NewWithClaims(m, jwt.MapClaims{\"sub\": 1})\nfunc f() {}\n", nil},
		{"NewWithClaims in a test file", "t_test.go", imp + "func f() {\n\tjwt.NewWithClaims(m, jwt.MapClaims{\"sub\": 1})\n}\n", nil},
	})
}

func TestJWTExpiryCSharp(t *testing.T) {
	runJWTCases(t, []jwtCase{
		{"ValidateLifetime false", "Startup.cs", "var p = new TokenValidationParameters {\n    ValidateIssuer = true,\n    ValidateLifetime = false,\n};\n", []string{"3:verify-no-exp"}},
		{"ValidateLifetime true", "Startup.cs", "var p = new TokenValidationParameters {\n    ValidateLifetime = true,\n};\n", nil},
		{"ValidateLifetime false in a comment", "Startup.cs", "// ValidateLifetime = false for local runs\nvar p = new TokenValidationParameters { ValidateLifetime = true };\n", nil},

		{"JwtSecurityToken without expires", "Auth.cs", "class A {\n  string F() {\n    var t = new JwtSecurityToken(\n        issuer: iss,\n        audience: aud,\n        claims: claims,\n        signingCredentials: creds);\n    return h.WriteToken(t);\n  }\n}\n", []string{"3:issued-no-exp"}},
		{"JwtSecurityToken with expires", "Auth.cs", "class A {\n  string F() {\n    var t = new JwtSecurityToken(\n        issuer: iss,\n        claims: claims,\n        expires: DateTime.UtcNow.AddHours(1),\n        signingCredentials: creds);\n    return h.WriteToken(t);\n  }\n}\n", nil},
		{"JwtSecurityToken positional expires", "Auth.cs", "class A {\n  string F() {\n    return h.WriteToken(new JwtSecurityToken(iss, aud, claims, null, DateTime.UtcNow.AddHours(1), creds));\n  }\n}\n", nil},
		{"JwtSecurityToken parse form", "Auth.cs", "class A {\n  void F(string raw) {\n    var t = new JwtSecurityToken(raw);\n  }\n}\n", nil},
		{"SecurityTokenDescriptor without Expires", "Auth.cs", "class A {\n  string F() {\n    var d = new SecurityTokenDescriptor {\n        Subject = new ClaimsIdentity(claims),\n        SigningCredentials = creds,\n    };\n    return h.CreateEncodedJwt(d);\n  }\n}\n", []string{"3:issued-no-exp"}},
		{"SecurityTokenDescriptor with Expires", "Auth.cs", "class A {\n  string F() {\n    var d = new SecurityTokenDescriptor {\n        Subject = new ClaimsIdentity(claims),\n        Expires = DateTime.UtcNow.AddMinutes(30),\n        SigningCredentials = creds,\n    };\n    return h.CreateEncodedJwt(d);\n  }\n}\n", nil},
		{"SecurityTokenDescriptor commented out", "Auth.cs", "class A {\n  // var d = new SecurityTokenDescriptor { Subject = s };\n}\n", nil},
		{"JwtSecurityToken in a test file", "AuthTests.cs", "class A {\n  void F() {\n    var t = new JwtSecurityToken(issuer: iss, audience: aud, claims: claims);\n  }\n}\n", nil},
	})
}

func TestJWTExpiryPHP(t *testing.T) {
	runJWTCases(t, []jwtCase{
		{"leeway of a year", "Auth.php", "<?php\nJWT::$leeway = 60 * 60 * 24 * 365;\n", []string{"2:verify-no-exp"}},
		{"leeway of a big literal", "Auth.php", "<?php\nJWT::$leeway = 99999999;\n", []string{"2:verify-no-exp"}},
		{"small leeway", "Auth.php", "<?php\nJWT::$leeway = 60;\n", nil},
		{"leeway from a variable", "Auth.php", "<?php\nJWT::$leeway = $skew;\n", nil},
		{"leeway in a comment", "Auth.php", "<?php\n// JWT::$leeway = 99999999;\nJWT::$leeway = 30;\n", nil},

		{"encode array literal without exp", "Auth.php", "<?php\nfunction issue($u) {\n    return JWT::encode(['sub' => $u->id], $key, 'HS256');\n}\n", []string{"3:issued-no-exp"}},
		{"encode payload variable without exp", "Auth.php", "<?php\nfunction issue($u) {\n    $payload = ['sub' => $u->id, 'iat' => time()];\n    return JWT::encode($payload, $key, 'HS256');\n}\n", []string{"4:issued-no-exp"}},
		{"encode array literal with exp", "Auth.php", "<?php\nfunction issue($u) {\n    return JWT::encode(['sub' => $u->id, 'exp' => time() + 3600], $key, 'HS256');\n}\n", nil},
		{"encode payload variable with exp", "Auth.php", "<?php\nfunction issue($u) {\n    $payload = array('sub' => $u->id, \"exp\" => time() + 3600);\n    return JWT::encode($payload, $key, 'HS256');\n}\n", nil},
		{"encode payload variable with exp assigned", "Auth.php", "<?php\nfunction issue($u) {\n    $payload = ['sub' => $u->id];\n    $payload['exp'] = time() + 3600;\n    return JWT::encode($payload, $key, 'HS256');\n}\n", nil},
		{"encode payload parameter", "Auth.php", "<?php\nfunction issue($payload) {\n    return JWT::encode($payload, $key, 'HS256');\n}\n", nil},
		{"encode commented out", "Auth.php", "<?php\n// JWT::encode(['sub' => 1], $key, 'HS256');\n", nil},
	})
}

func TestJWTExpiryRuby(t *testing.T) {
	runJWTCases(t, []jwtCase{
		{"verify_expiration false", "auth.rb", "JWT.decode(token, key, true, { algorithm: 'HS256', verify_expiration: false })\n", []string{"1:verify-no-exp"}},
		{"verify_expiration hash rocket", "auth.rb", "JWT.decode(token, key, true, :verify_expiration => false)\n", []string{"1:verify-no-exp"}},
		{"verify_expiration true", "auth.rb", "JWT.decode(token, key, true, { verify_expiration: true })\n", nil},
		{"verify_expiration in a comment", "auth.rb", "# verify_expiration: false\nJWT.decode(token, key, true)\n", nil},

		{"encode hash literal without exp", "auth.rb", "def issue(u)\n  JWT.encode({ sub: u.id }, SECRET, 'HS256')\nend\n", []string{"2:issued-no-exp"}},
		{"encode payload variable without exp", "auth.rb", "def issue(u)\n  payload = { sub: u.id, role: u.role }\n  JWT.encode(payload, SECRET, 'HS256')\nend\n", []string{"3:issued-no-exp"}},
		{"encode without parentheses", "auth.rb", "def issue(u)\n  JWT.encode({ sub: u.id }, SECRET)\nend\n", []string{"2:issued-no-exp"}},
		{"encode with exp symbol key", "auth.rb", "def issue(u)\n  JWT.encode({ sub: u.id, exp: Time.now.to_i + 3600 }, SECRET, 'HS256')\nend\n", nil},
		{"encode with exp string rocket", "auth.rb", "def issue(u)\n  JWT.encode({ 'sub' => u.id, 'exp' => Time.now.to_i + 3600 }, SECRET)\nend\n", nil},
		{"encode with exp double-quoted rocket", "auth.rb", "def issue(u)\n  JWT.encode({ \"sub\" => u.id, \"exp\" => 1 }, SECRET)\nend\n", nil},
		{"encode payload variable with exp assigned", "auth.rb", "def issue(u)\n  payload = { sub: u.id }\n  payload[:exp] = Time.now.to_i + 60\n  JWT.encode(payload, SECRET, 'HS256')\nend\n", nil},
		{"encode payload variable merged", "auth.rb", "def issue(u)\n  payload = { sub: u.id }.merge(exp: 1)\n  JWT.encode(payload, SECRET)\nend\n", nil},
		{"encode payload parameter", "auth.rb", "def issue(payload)\n  JWT.encode(payload, SECRET)\nend\n", nil},
		{"encode commented out", "auth.rb", "# JWT.encode({ sub: 1 }, SECRET)\n", nil},
		{"encode in a spec directory", "spec/auth.rb", "JWT.encode({ sub: 1 }, SECRET)\n", nil},
	})
}

func TestJWTExpiryIsInTheCatalog(t *testing.T) {
	rs := NewAnalyzer().Rules()
	r, ok := rs.ByID(RuleJWTExpiry)
	if !ok {
		t.Fatalf("%s is not registered", RuleJWTExpiry)
	}
	if r.Remediation == "" || r.Metadata["cwe"] != "CWE-613" || len(r.References) < 4 {
		t.Errorf("rule metadata incomplete: %+v", r)
	}
}

func TestToleratesAYear(t *testing.T) {
	for _, c := range []struct {
		expr string
		want bool
	}{
		{"Long.MAX_VALUE", true}, {"31536000", true}, {"31536000L", true}, {"86400 * 365", true}, {"60 * 60 * 24 * 365", true},
		{"31_536_000", true}, {"31535999", false}, {"60", false}, {"3600 * 24", false}, {"skew", false}, {"", false}, {"-1", false},
	} {
		if got := toleratesAYear(c.expr); got != c.want {
			t.Errorf("toleratesAYear(%q) = %v, want %v", c.expr, got, c.want)
		}
	}
}
