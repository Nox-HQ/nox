package authz

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

// throttleFindings returns "RULE route" for every AUTHN-002 and AUTHN-003
// finding reported at a route (checkSiteFindings returns the others).
func throttleFindings(fs []findings.Finding) []string {
	var out []string
	for _, f := range fs {
		if (f.RuleID == BruteForceRuleID || f.RuleID == UnthrottledIssueRuleID) && f.Metadata["site"] != "credential check" {
			out = append(out, f.RuleID+" "+f.Metadata["route"])
		}
	}
	slices.Sort(out)
	return out
}

const bcryptLogin = "async (req, res) => { const u = await db.user(req.body.email); if (!u || !(await bcrypt.compare(req.body.password, u.hash))) return res.status(401).end(); res.json({ token: sign(u) }); }"

func TestUnthrottledCredentialRoutes(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		// What the claims report.
		{"express login", express("app.post('/api/auth/login', " + bcryptLogin + ");\n"),
			[]string{"AUTHN-002 POST /api/auth/login"}},
		{"login named by its path, inline 401 does not authenticate it", express("app.post('/login', (req, res) => res.status(401).end());\n"),
			[]string{"AUTHN-002 POST /login"}},
		{"reset consumed by token", express("app.post('/reset-password/:token', (req, res) => res.end());\n"),
			[]string{"AUTHN-002 POST /reset-password/:token"}},
		{"otp verification", express("app.post('/auth/otp/verify', (req, res) => res.end());\n"),
			[]string{"AUTHN-002 POST /auth/otp/verify"}},
		{"password check named only by its handler", express("app.post('/kiosk/checkin', " + bcryptLogin + ");\n"),
			[]string{"AUTHN-002 POST /kiosk/checkin"}},
		{"registration", express("app.post('/api/auth/register', (req, res) => res.end());\n"),
			[]string{"AUTHN-003 POST /api/auth/register"}},
		{"forgot password", express("app.post('/forgot-password', (req, res) => res.end());\n"),
			[]string{"AUTHN-003 POST /forgot-password"}},
		{"otp issued, not checked", express("app.post('/auth/otp/request', (req, res) => res.end());\n"),
			[]string{"AUTHN-003 POST /auth/otp/request"}},
		{"flask login", map[string]string{"app.py": "from flask import Flask, request\napp = Flask(__name__)\n@app.route('/login', methods=['POST'])\ndef login():\n    return 'x'\n"},
			[]string{"AUTHN-002 POST /login"}},
		{"flask login served on GET and POST", map[string]string{"app.py": "from flask import Flask, request\napp = Flask(__name__)\n@app.route('/login', methods=['GET', 'POST'])\ndef login():\n    return 'x'\n"},
			[]string{"AUTHN-002 POST /login"}},
		{"passport's login strategy is the login, not a session guard", express("app.post('/login', passport.authenticate('local', { failureRedirect: '/login' }));\n"),
			[]string{"AUTHN-002 POST /login"}},
		{"passport strategy then a handler", express("app.post('/api/login', passport.authenticate('local'), (req, res) => res.json(req.user));\n"),
			[]string{"AUTHN-002 POST /api/login"}},
		{"passport signup strategy", express("app.post('/register', passport.authenticate('signup', { successRedirect: '/' }));\n"),
			[]string{"AUTHN-003 POST /register"}},
		{"a handler reference named for auth is the handler", express("app.post('/forgotpw', authHandler.forgotPw);\n"),
			[]string{"AUTHN-003 POST /forgotpw"}},
		{"a guest-only guard admits the anonymous caller", express("app.post('/login', authHandler.isNotAuthenticated, (req, res) => res.end());\n"),
			[]string{"AUTHN-002 POST /login"}},
		{"spring registration whose service counts attempts is still unthrottled", map[string]string{
			"src/main/java/app/AuthController.java": siteSpringHead + "@RestController\npublic class AuthController {\n  private final AuthService authService;\n  @PostMapping(\"/register\")\n  public String register(@RequestBody Creds c) { return authService.enroll(c); }\n}\n",
			"src/main/java/app/AuthService.java":    "package app;\nclass AuthService {\n  String enroll(Creds c) { return failedAttempts(c) > 3 ? null : \"t\"; }\n}\n"},
			[]string{"AUTHN-003 POST /register"}},
		{"spring form login", map[string]string{"src/main/java/app/Sec.java": "package app;\nclass Sec {\n  SecurityFilterChain c(HttpSecurity http) throws Exception {\n    return http.formLogin(f -> f.loginPage(\"/login\")).build();\n  }\n}\n"},
			[]string{"AUTHN-002 Spring Security form login"}},
		{"spring http basic", map[string]string{"src/main/java/app/Sec.java": "package app;\nclass Sec {\n  SecurityFilterChain c(HttpSecurity http) throws Exception {\n    return http.httpBasic(Customizer.withDefaults()).build();\n  }\n}\n"},
			[]string{"AUTHN-002 Spring Security HTTP Basic"}},

		{"nest: the service's password check is not read into every route", map[string]string{
			"src/auth.controller.ts": nestHead + "@Controller('auth')\nexport class AuthController {\n  constructor(private readonly auth: AuthService) {}\n  @Post('login')\n  login(@Body() dto: LoginDto) { return this.auth.login(dto); }\n  @Post('preferences')\n  prefs(@Body() dto: PrefsDto) { return this.auth.prefs(dto); }\n}\n",
			"src/auth.service.ts":    "import { Injectable } from '@nestjs/common';\n@Injectable()\nexport class AuthService {\n  async login(dto) { return bcrypt.compare(dto.password, 'h'); }\n  async prefs(dto) { return dto; }\n}\n"},
			[]string{"AUTHN-002 POST /auth/login"}},

		// Counterexamples: each removes the claim.
		{"limiter on the route", express("const loginLimiter = makeLimiter();\napp.post('/login', loginLimiter, " + bcryptLogin + ");\n"), nil},
		{"flask limiter decorator", map[string]string{"app.py": "from flask import Flask\nfrom flask_limiter import Limiter\napp = Flask(__name__)\nlimiter = Limiter(app)\n@app.route('/login', methods=['POST'])\n@limiter.limit('5/minute')\ndef login():\n    return 'x'\n"}, nil},
		{"limiter on the application", express("app.use(rateLimit({ windowMs: 60000, max: 100 }));\napp.post('/login', " + bcryptLogin + ");\n"), nil},
		{"fastify rate limit registered globally", map[string]string{"server.js": "const fastify = require('fastify')();\nfastify.register(require('@fastify/rate-limit'), { max: 100 });\nfastify.post('/login', async (req) => ({}));\n"}, nil},
		{"lockout in the handler", express("app.post('/login', async (req, res) => { if (user.failedAttempts >= 5) return res.status(423).end(); res.end(); });\n"), nil},
		{"authentication middleware", express("app.post('/account/password', requireAuth, " + bcryptLogin + ");\n"), nil},
		{"inline principal on a route not named for login", express("app.post('/account/password', async (req, res) => { const u = req.user; if (!(await bcrypt.compare(req.body.current, u.hash))) return res.status(401).end(); res.end(); });\n"), nil},
		{"flask GET-only login page", map[string]string{"app.py": "from flask import Flask\napp = Flask(__name__)\n@app.route('/login', methods=['GET'])\ndef login():\n    return 'x'\n"}, nil},
		{"passport guard on a route not named for login", express("app.post('/account/password', passport.authenticate('jwt'), " + bcryptLogin + ");\n"), nil},
		{"a session guard on a login path still authenticates it", express("app.post('/login', isAuthenticated, (req, res) => res.end());\n"), nil},
		{"a guard registered alone on a path not named for login", express("app.post('/api/admin', security.isAuthorized());\n"), nil},
		{"GET login page", express("app.get('/login', (req, res) => res.render('login'));\n"), nil},
		{"login deep in the path is not the action", express("app.post('/sys/user/login/setting/userEdit', (req, res) => res.end());\n"), nil},
		{"spring form login disabled", map[string]string{"src/main/java/app/Sec.java": "package app;\nclass Sec {\n  SecurityFilterChain c(HttpSecurity http) throws Exception {\n    return http.formLogin(AbstractHttpConfigurer::disable).httpBasic(b -> b.disable()).build();\n  }\n}\n"}, nil},
		{"spring login with attempt counting", map[string]string{
			"src/main/java/app/Sec.java":      "package app;\nclass Sec {\n  SecurityFilterChain c(HttpSecurity http) throws Exception {\n    return http.formLogin(f -> f.loginPage(\"/login\")).build();\n  }\n}\n",
			"src/main/java/app/Attempts.java": "package app;\nclass LoginAttemptService { int failedAttempts; }\n"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, fs := scanFiles(t, tc.files)
			if got := throttleFindings(fs); !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// Front-end code calls the server's routes; it registers none.
func TestClientCallsAreNotRoutes(t *testing.T) {
	cases := map[string]map[string]string{
		"react component":               {"src/Login.tsx": "import React from 'react';\nimport api from './api';\nexport function Login() { const go = () => api.post('/api/auth/login', { email, password }); return null; }\n"},
		"client held by an object":      {"src/auth.service.ts": "export class AuthService {\n  login(email: string, password: string) { return this.api.post('/auth/login', { email, password }); }\n}\n"},
		"axios instance in server code": {"server.js": "const express = require('express');\nconst axios = require('axios');\nconst api = axios.create({ baseURL: 'http://upstream' });\nasync function sync() { await api.post('/login', { user: 'svc' }); }\n"},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			a, fs := scanFiles(t, files)
			if n := a.RoutesRead(); n != 0 {
				t.Errorf("read %d routes from client code", n)
			}
			if got := throttleFindings(fs); len(got) != 0 {
				t.Errorf("got %q", got)
			}
		})
	}
}

// A Django finding is reported at the view, where @ratelimit goes; Django's
// "reset complete" page consumes no token.
func TestDjangoThrottleLocation(t *testing.T) {
	files := djProject("urlpatterns = [path('login/', views.login_view), path('password/reset/complete/', views.done)]\n",
		"from django.contrib.auth import authenticate\n\ndef login_view(request):\n    user = authenticate(request, username=request.POST['u'], password=request.POST['p'])\n    return None\n\ndef done(request):\n    return None\n")
	_, fs := scanFiles(t, files)
	var got []string
	for _, f := range fs {
		if f.RuleID == BruteForceRuleID || f.RuleID == UnthrottledIssueRuleID {
			got = append(got, fmt.Sprintf("%s %s:%d", f.RuleID, f.Location.FilePath, f.Location.StartLine))
		}
	}
	if want := []string{"AUTHN-002 shop/views.py:3", "AUTHN-002 shop/views.py:4"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	withAxes := djProject("urlpatterns = [path('login/', views.login_view)]\n", "def login_view(request):\n    return None\n",
		"proj/settings.py", "INSTALLED_APPS = ['axes']\n")
	if _, fs := scanFiles(t, withAxes); len(throttleFindings(fs)) != 0 {
		t.Errorf("django-axes limits every login, got %q", throttleFindings(fs))
	}
}

// checkSiteFindings returns "file:line" for every AUTHN-002 finding reported at
// a password check a handler calls.
func checkSiteFindings(fs []findings.Finding) []string {
	var out []string
	for _, f := range fs {
		if f.RuleID == BruteForceRuleID && f.Metadata["site"] == "credential check" {
			out = append(out, fmt.Sprintf("%s:%d", f.Location.FilePath, f.Location.StartLine))
		}
	}
	slices.Sort(out)
	return out
}

const siteSpringHead = "package app;\nimport org.springframework.web.bind.annotation.*;\n"

func springLogin(call string) map[string]string {
	return map[string]string{
		"src/main/java/app/AuthController.java": siteSpringHead + "@RestController\npublic class AuthController {\n  private final AuthService authService;\n  @PostMapping(\"/login\")\n  public String login(@RequestBody Creds c) {\n    " + call + "\n  }\n}\n",
	}
}

// AUTHN-002 is also reported at the password check a login route calls, where
// attempt counting belongs.
func TestCheckSiteIsReported(t *testing.T) {
	nestCtl := "@Controller('auth')\nexport class AuthController {\n  constructor(private readonly authService: AuthService) {}\n  @Post('login')\n  login(@Body() dto: LoginDto) { return this.authService.validate(dto); }\n  @Post('profile')\n  profile(@Body() dto: PrefsDto) { return this.authService.other(dto); }\n}\n"
	nestSvc := "import { Injectable } from '@nestjs/common';\n@Injectable()\nexport class AuthService {\n  async validate(dto) {\n    return bcrypt.compare(dto.password, 'h');\n  }\n  async other(dto) {\n    return bcrypt.compare(dto.old, 'h');\n  }\n}\n"
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"express: service in another file", map[string]string{
			"server.js":       expressHead + "const authService = require('./auth.service');\napp.post('/login', async (req, res) => { const u = await authService.login(req.body); res.json(u); });\napp.listen(3000);\n",
			"auth.service.js": "exports.login = async function login(body) {\n  const u = await find(body.email);\n  return bcrypt.compare(body.password, u.hash);\n};\n"},
			[]string{"auth.service.js:3"}},
		{"express: named handler calls a local helper", express("async function verify(pw, hash) {\n  return bcrypt.compare(pw, hash);\n}\napp.post('/login', async (req, res) => { res.json(await verify(req.body.password, 'h')); });\n"),
			[]string{"server.js:" + fmt.Sprint(strings.Count(expressHead, "\n")+2)}},
		{"express: a function named like a check is not a check", express("function checkPassword(a, b) {\n  return a === b;\n}\napp.post('/login', async (req, res) => { res.json(await checkPassword(req.body.password, 'h')); });\n"), nil},
		{"express: check inside the handler's own body, below the registration", express("app.post('/login', async (req, res) => {\n  const u = await db.user(req.body.email);\n  if (!(await bcrypt.compare(req.body.password, u.hash))) return res.status(401).end();\n  res.json({ token: sign(u) });\n});\n"),
			[]string{"server.js:" + fmt.Sprint(strings.Count(expressHead, "\n")+3)}},
		{"express: check on the registration line is the route's own line", express("app.post('/login', " + bcryptLogin + ");\n"), nil},
		{"express: named handler defined in another file", map[string]string{
			"server.js":                     expressHead + "const { login } = require('./controllers/authController');\napp.post('/login', login);\n",
			"controllers/authController.js": "exports.login = async function login(req, res) {\n  const u = await find(req.body.email);\n  if (!(await bcrypt.compare(req.body.password, u.hash))) return res.status(401).end();\n  res.end();\n};\n"},
			[]string{"controllers/authController.js:3"}},
		{"express: second hop within the callee's file", map[string]string{
			"server.js":       expressHead + "const authService = require('./auth.service');\napp.post('/login', async (req, res) => { res.json(await authService.login(req.body)); });\n",
			"auth.service.js": "async function check(body) {\n  return bcrypt.compare(body.password, 'h');\n}\nexports.login = async function login(body) {\n  return check(body);\n};\n"},
			[]string{"auth.service.js:2"}},
		{"express: second hop does not leave the callee's file", map[string]string{
			"server.js":       expressHead + "const authService = require('./auth.service');\napp.post('/login', async (req, res) => { res.json(await authService.login(req.body)); });\n",
			"auth.service.js": "const { check } = require('./check');\nexports.login = async function login(body) {\n  return check(body);\n};\n",
			"check.js":        "exports.check = async function check(body) {\n  return bcrypt.compare(body.password, 'h');\n};\n"}, nil},
		{"express: lockout in a second-hop helper", map[string]string{
			"server.js":       expressHead + "const authService = require('./auth.service');\napp.post('/login', async (req, res) => { res.json(await authService.login(req.body)); });\n",
			"auth.service.js": "async function check(body) {\n  if (failedAttempts(body) > 3) throw new Error('x');\n  return bcrypt.compare(body.password, 'h');\n}\nexports.login = async function login(body) {\n  return check(body);\n};\n"}, nil},
		{"next: route handler's own check", map[string]string{
			"app/api/login/route.ts": "export async function POST(req: Request) {\n  const u = await find(await req.json());\n  if (!(await bcrypt.compare(pw, u.hash))) return new Response(null, { status: 401 });\n  return Response.json({});\n}\n"},
			[]string{"app/api/login/route.ts:3"}},
		{"fastapi: own body check", map[string]string{
			"main.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.post('/login')\ndef login(p: str):\n    ok = verify_password(p, 'h')\n    return ok\n"},
			[]string{"main.py:5"}},
		{"python: second hop by name", map[string]string{
			"main.py": "from flask import Flask\nfrom svc import verify_user\napp = Flask(__name__)\n@app.route('/login', methods=['POST'])\ndef login():\n    return verify_user('p')\n",
			"svc.py":  "def helper(p):\n    return pwd_context.verify(p, 'h')\n\ndef verify_user(p):\n    return helper(p)\n"},
			[]string{"svc.py:2"}},
		{"python: second hop does not leave the callee's module", map[string]string{
			"main.py":  "from flask import Flask\nfrom svc import verify_user\napp = Flask(__name__)\n@app.route('/login', methods=['POST'])\ndef login():\n    return verify_user('p')\n",
			"svc.py":   "def verify_user(p):\n    return helper(p)\n",
			"other.py": "def helper(p):\n    return pwd_context.verify(p, 'h')\n"}, nil},
		{"django: second hop within the helper's module", djProject("urlpatterns = [path('login/', views.login_view)]\n",
			"from .helpers import verify\n\ndef login_view(request):\n    return verify(request.POST['p'])\n",
			"shop/helpers.py", "from django.contrib.auth.hashers import check_password\n\ndef inner(p):\n    return check_password(p, 'h')\n\ndef verify(p):\n    return inner(p)\n"),
			[]string{"shop/helpers.py:4"}},
		{"django: second hop does not leave the helper's module", djProject("urlpatterns = [path('login/', views.login_view)]\n",
			"from .helpers import verify\n\ndef login_view(request):\n    return verify(request.POST['p'])\n",
			"shop/helpers.py", "def verify(p):\n    return inner(p)\n",
			"shop/inner.py", "from django.contrib.auth.hashers import check_password\n\ndef inner(p):\n    return check_password(p, 'h')\n"), nil},
		{"spring: the controller method's own check", map[string]string{
			"src/main/java/app/AuthController.java": siteSpringHead + "@RestController\npublic class AuthController {\n  @PostMapping(\"/login\")\n  public String login(@RequestBody Creds c) {\n    boolean ok = passwordEncoder.matches(c.password, \"h\");\n    return ok ? \"t\" : null;\n  }\n}\n"},
			[]string{"src/main/java/app/AuthController.java:7"}},
		{"nest: second hop through this.validateUser", map[string]string{
			"src/auth.controller.ts": nestHead + "@Controller('auth')\nexport class AuthController {\n  constructor(private readonly authService: AuthService) {}\n  @Post('login')\n  login(@Body() dto: LoginDto) { return this.authService.login(dto); }\n}\n",
			"src/auth.service.ts":    "import { Injectable } from '@nestjs/common';\n@Injectable()\nexport class AuthService {\n  async login(dto) {\n    return this.validateUser(dto);\n  }\n  async validateUser(dto) {\n    return bcrypt.compare(dto.password, 'h');\n  }\n  async unrelated(dto) {\n    return bcrypt.compare(dto.old, 'h');\n  }\n}\n"},
			[]string{"src/auth.service.ts:8"}},
		{"nest: the controller method's own check", map[string]string{
			"src/auth.controller.ts": nestHead + "@Controller('auth')\nexport class AuthController {\n  @Post('login')\n  async login(@Body() dto: LoginDto) {\n    return bcrypt.compare(dto.password, 'h');\n  }\n}\n"},
			[]string{"src/auth.controller.ts:6"}},
		{"spring: second hop within the service class", func() map[string]string {
			f := springLogin("return authService.login(c);")
			f["src/main/java/app/AuthService.java"] = "package app;\nclass AuthService {\n  String login(Creds c) {\n    return validate(c);\n  }\n  String validate(Creds c) {\n    return passwordEncoder.matches(c.password, \"h\") ? \"t\" : null;\n  }\n  String unrelated(Creds c) {\n    return passwordEncoder.matches(c.password, \"x\") ? \"t\" : null;\n  }\n}\n"
			return f
		}(), []string{"src/main/java/app/AuthService.java:7"}},
		{"spring: no third hop", func() map[string]string {
			f := springLogin("return authService.login(c);")
			f["src/main/java/app/AuthService.java"] = "package app;\nclass AuthService {\n  String login(Creds c) { return step(c); }\n  String step(Creds c) { return this.deep(c); }\n  String deep(Creds c) {\n    return passwordEncoder.matches(c.password, \"h\") ? \"t\" : null;\n  }\n}\n"
			return f
		}(), nil},
		{"spring: second hop does not leave the class", func() map[string]string {
			f := springLogin("return authService.login(c);")
			f["src/main/java/app/AuthService.java"] = "package app;\nclass AuthService {\n  Other other;\n  String login(Creds c) { return other.validate(c); }\n}\n"
			f["src/main/java/app/Other.java"] = "package app;\nclass Other {\n  String validate(Creds c) { return passwordEncoder.matches(c.password, \"h\") ? \"t\" : null; }\n}\n"
			return f
		}(), nil},
		{"spring: a reset service that only clears the lock is not a limit", func() map[string]string {
			f := springLogin("return authService.completePasswordReset(c);")
			f["src/main/java/app/AuthService.java"] = "package app;\nclass AuthService {\n  String completePasswordReset(Creds c) {\n    user.setLockedUntil(null);\n    user.setFailedAttempts(0);\n    return passwordEncoder.matches(c.password, \"h\") ? \"t\" : null;\n  }\n}\n"
			return f
		}(), []string{"src/main/java/app/AuthService.java:6"}},
		{"python: clearing a lock is not a limit", map[string]string{
			"main.py": "from flask import Flask\napp = Flask(__name__)\n@app.route('/login', methods=['POST'])\ndef login():\n    user.locked_until = None\n    user.failed_attempts = 0\n    return verify_password('p', 'h')\n"},
			[]string{"main.py:7"}},
		{"spring: counting failures and clearing on success is a limit", func() map[string]string {
			f := springLogin("return authService.login(c);")
			f["src/main/java/app/AuthService.java"] = "package app;\nclass AuthService {\n  String login(Creds c) {\n    if (!passwordEncoder.matches(c.password, \"h\")) { user.setFailedAttempts(user.getFailedAttempts() + 1); return null; }\n    user.setFailedAttempts(0);\n    user.setLockedUntil(null);\n    return \"t\";\n  }\n}\n"
			return f
		}(), nil},
		{"js: comparison against zero is not a clear, and still a limit", express("app.post('/login', async (req, res) => {\n  if (user.failedAttempts == 0) { await bcrypt.compare(req.body.password, 'h'); }\n  res.end();\n});\n"), nil},
		{"express: second-hop helper that only clears a lock is not a limit", map[string]string{
			"server.js":       expressHead + "const authService = require('./auth.service');\napp.post('/login', async (req, res) => { res.json(await authService.login(req.body)); });\n",
			"auth.service.js": "async function check(body) {\n  user.lockedUntil = null;\n  return bcrypt.compare(body.password, 'h');\n}\nexports.login = async function login(body) {\n  return check(body);\n};\n"},
			[]string{"auth.service.js:3"}},
		{"spring: lockout in a second-hop method", func() map[string]string {
			f := springLogin("return authService.login(c);")
			f["src/main/java/app/AuthService.java"] = "package app;\nclass AuthService {\n  String login(Creds c) { return validate(c); }\n  String validate(Creds c) {\n    if (failedAttempts(c) > 3) throw new Locked();\n    return passwordEncoder.matches(c.password, \"h\") ? \"t\" : null;\n  }\n}\n"
			return f
		}(), nil},
		{"nest: the method the handler calls", map[string]string{
			"src/auth.controller.ts": nestHead + nestCtl, "src/auth.service.ts": nestSvc},
			[]string{"src/auth.service.ts:5"}},
		{"nest: route not named for a credential gets no site", map[string]string{
			"src/auth.controller.ts": nestHead + "@Controller('users')\nexport class UsersController {\n  constructor(private readonly authService: AuthService) {}\n  @Post(':id/profile')\n  profile(@Body() dto: PrefsDto) { return this.authService.validate(dto); }\n}\n",
			"src/auth.service.ts":    nestSvc}, nil},
		{"django: helper in another module", djProject("urlpatterns = [path('login/', views.login_view)]\n",
			"from .helpers import verify\n\ndef login_view(request):\n    return verify(request.POST['p'])\n",
			"shop/helpers.py", "from django.contrib.auth.hashers import check_password\n\ndef verify(p):\n    return check_password(p, 'h')\n"),
			[]string{"shop/helpers.py:4"}},
		{"flask: helper in another module", map[string]string{
			"app.py":  "from flask import Flask, request\nfrom auth import verify_user\napp = Flask(__name__)\n@app.route('/login', methods=['POST'])\ndef login():\n    return verify_user(request.form['p'])\n",
			"auth.py": "def verify_user(p):\n    return pwd_context.verify(p, 'h')\n"},
			[]string{"auth.py:2"}},
		{"fastapi: helper in another module", map[string]string{
			"main.py": "from fastapi import FastAPI\nfrom auth import verify_user\napp = FastAPI()\n@app.post('/login')\ndef login(p: str):\n    return verify_user(p)\n",
			"auth.py": "def verify_user(p):\n    return pwd_context.verify(p, 'h')\n"},
			[]string{"auth.py:2"}},
		{"spring: service method", func() map[string]string {
			f := springLogin("return authService.login(c);")
			f["src/main/java/app/AuthService.java"] = "package app;\nclass AuthService {\n  String login(Creds c) {\n    User u = repo.find(c.name);\n    if (!passwordEncoder.matches(c.password, u.hash)) throw new Denied();\n    return \"t\";\n  }\n}\n"
			return f
		}(), []string{"src/main/java/app/AuthService.java:5"}},
		{"spring: implementation of the declared interface", func() map[string]string {
			f := springLogin("return authService.login(c);")
			f["src/main/java/app/AuthService.java"] = "package app;\ninterface AuthService { String login(Creds c); }\n"
			f["src/main/java/app/AuthServiceImpl.java"] = "package app;\nclass AuthServiceImpl implements AuthService {\n  public String login(Creds c) {\n    return passwordEncoder.matches(c.password, \"h\") ? \"t\" : null;\n  }\n}\n"
			return f
		}(), []string{"src/main/java/app/AuthServiceImpl.java:4"}},
		{"spring: a method the handler does not call", func() map[string]string {
			f := springLogin("return authService.login(c);")
			f["src/main/java/app/AuthService.java"] = "package app;\nclass AuthService {\n  String login(Creds c) { return \"t\"; }\n  boolean other(Creds c) { return passwordEncoder.matches(c.password, \"h\"); }\n}\n"
			return f
		}(), nil},
		{"spring: receiver of unknown type resolves nothing", func() map[string]string {
			f := springLogin("return mystery.login(c);")
			f["src/main/java/app/AuthService.java"] = "package app;\nclass AuthService implements Auditable {\n  String login(Creds c) { return passwordEncoder.matches(c.password, \"h\") ? \"t\" : null; }\n}\n"
			return f
		}(), nil},

		// The check is where attempt counting belongs, so a limit read in the callee removes it.
		{"callee counts attempts", map[string]string{
			"server.js":       expressHead + "const authService = require('./auth.service');\napp.post('/login', async (req, res) => { res.json(await authService.login(req.body)); });\n",
			"auth.service.js": "exports.login = async function login(body) {\n  if (locked(body.email)) throw new Error('failedAttempts');\n  return bcrypt.compare(body.password, 'h');\n};\n"}, nil},
		{"spring callee counts attempts", func() map[string]string {
			f := springLogin("return authService.login(c);")
			f["src/main/java/app/AuthService.java"] = "package app;\nclass AuthService {\n  String login(Creds c) {\n    if (failedAttempts(c) > 5) throw new Locked();\n    return passwordEncoder.matches(c.password, \"h\") ? \"t\" : null;\n  }\n}\n"
			return f
		}(), nil},
		{"limiter on the route", map[string]string{
			"server.js":       expressHead + "const authService = require('./auth.service');\nconst loginLimiter = makeLimiter();\napp.post('/login', loginLimiter, async (req, res) => { res.json(await authService.login(req.body)); });\n",
			"auth.service.js": "exports.login = async function login(body) {\n  return bcrypt.compare(body.password, 'h');\n};\n"}, nil},
		{"check in a test file", map[string]string{
			"server.js":            expressHead + "const authService = require('./test/auth.service');\napp.post('/login', async (req, res) => { res.json(await authService.login(req.body)); });\n",
			"test/auth.service.js": "exports.login = async function login(body) {\n  return bcrypt.compare(body.password, 'h');\n};\n"}, nil},
		{"issuing route is AUTHN-003 and gets no site", map[string]string{
			"server.js":       expressHead + "const authService = require('./auth.service');\napp.post('/register', async (req, res) => { res.json(await authService.login(req.body)); });\n",
			"auth.service.js": "exports.login = async function login(body) {\n  return bcrypt.compare(body.password, 'h');\n};\n"}, nil},
		{"one check reached from two routes", map[string]string{
			"server.js":       expressHead + "const authService = require('./auth.service');\napp.post('/login', async (req, res) => { res.json(await authService.login(req.body)); });\napp.post('/admin/login', async (req, res) => { res.json(await authService.login(req.body)); });\n",
			"auth.service.js": "exports.login = async function login(body) {\n  return bcrypt.compare(body.password, 'h');\n};\n"},
			[]string{"auth.service.js:2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, fs := scanFiles(t, tc.files)
			if got := checkSiteFindings(fs); !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			for _, f := range fs {
				if f.RuleID == UnthrottledIssueRuleID && f.Location.FilePath != "server.js" {
					t.Errorf("AUTHN-003 reported in a callee: %s:%d", f.Location.FilePath, f.Location.StartLine)
				}
				if f.Metadata["site"] != "credential check" {
					continue
				}
				if f.RuleID != BruteForceRuleID || f.Severity != findings.SeverityMedium || f.Confidence != findings.ConfidenceMedium || f.Metadata["cwe"] != "CWE-307" || f.Metadata["route"] == "" {
					t.Errorf("malformed check-site finding: %+v", f)
				}
			}
		})
	}
}

// The route finding stays where it was, with its site named.
func TestRouteFindingNamesItsSite(t *testing.T) {
	_, fs := scanFiles(t, express("app.post('/login', "+bcryptLogin+");\n"))
	n := 0
	for _, f := range fs {
		if f.RuleID == BruteForceRuleID {
			n++
			if f.Metadata["site"] != "route" {
				t.Errorf("site = %q, want route", f.Metadata["site"])
			}
		}
	}
	if n != 1 {
		t.Errorf("got %d AUTHN-002 findings, want 1", n)
	}
}
