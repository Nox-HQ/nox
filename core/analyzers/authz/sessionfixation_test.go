package authz

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func fixationLines(t *testing.T, path string, lang lexctx.Lang, src string) []int {
	t.Helper()
	var out []int
	for _, f := range scanSessionFixation(path, lang, []byte(src)) {
		if f.RuleID != SessionFixationRuleID || f.Metadata["cwe"] != "CWE-384" {
			t.Fatalf("unexpected finding %+v", f)
		}
		out = append(out, f.Location.StartLine)
	}
	return out
}

func TestSessionFixation(t *testing.T) {
	const (
		java = lexctx.LangJava
		kt   = lexctx.LangKotlin
		js   = lexctx.LangJavaScript
		py   = lexctx.LangPython
		php  = lexctx.LangPHP
		cs   = lexctx.LangCSharp
		golg = lexctx.LangGo
	)
	javaFn := func(name, body string) string {
		return "class A {\n  String " + name + "(HttpServletRequest request) {\n" + body + "  }\n}\n"
	}
	for _, tc := range []struct {
		name, path string
		lang       lexctx.Lang
		src        string
		want       []int
	}{
		// ---- reported ----
		{"servlet login", "LoginServlet.java", java, javaFn("doPost",
			"    HttpSession session = request.getSession(true);\n    if (authUser(userid, password)) {\n      session.setAttribute(\"userid\", userid);\n    }\n"), []int{5}},
		{"context key, any method", "AuthController.java", java, javaFn("reset",
			"    var user = auth.reset(token);\n    request.getSession(true).setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context);\n"), []int{4}},
		{"context key, literal", "AuthController.java", java, javaFn("continueSession",
			"    request.getSession(true).setAttribute(\"SPRING_SECURITY_CONTEXT\", context);\n"), []int{3}},
		{"saveContext", "AuthService.java", java, javaFn("acceptInvite",
			"    context.setAuthentication(authentication);\n    contextRepository.saveContext(context, request, response);\n"), []int{4}},
		{"helper named for the sign-in", "WebSupport.java", java, javaFn("signIn",
			"    HttpSession session = request.getSession(true);\n    session.setAttribute(SessionAuthFilter.TOKEN_ATTR, jwt);\n    session.setAttribute(SessionAuthFilter.EMAIL_ATTR, email);\n"), []int{4}},
		{"webflux attributes", "AuthController.java", java, javaFn("login",
			"    session.getAttributes().put(\"userId\", body.get(\"userId\"));\n"), []int{3}},
		{"password reset signs in", "WebController.java", java, javaFn("resetPassword", "    var result = api.publicPost(\"/internal/auth/login\", creds);\n    request.getSession().setAttribute(\"token\", result.get(\"token\"));\n"), []int{4}},
		{"magic link mints a session", "AuthController.java", java, javaFn("magicLink", "    String token = decisionClient.mintSession(user.getUsername());\n    session.put(\"token\", token);\n"), []int{4}},
		{"registration stores the access token", "AuthController.java", java, javaFn("register", "    session.setAttribute(\"token\", t.get(\"accessToken\"));\n"), []int{3}},
		{"e-mail on a login route", "routes.js", js, "app.post('/login', (req, res) => {\n  req.session.email = email;\n});\n", []int{2}},
		{"e-mail after a password check", "auth.js", js, "async function recoverAccount(req, res) {\n  if (!(await bcrypt.compare(answer, user.hash))) { return; }\n  req.session.email = user.email;\n}\n", []int{3}},
		{"user id written by another function", "auth.js", js, "function register(req, res) {\n  req.session.email = req.body.email;\n}\nfunction login(req, res) {\n  req.session.userId = user.id;\n}\n", []int{5}},
		{"e-mail beside the user id", "auth.js", js, "async function register(req, res) {\n  req.session.email = user.email;\n  req.session.userId = user.id;\n}\n", []int{2}},
		{"route in the annotation", "WebController.java", java, "class A {\n  @GetMapping(\"/x\") String x() { return \"x\"; }\n  @PostMapping(\"/reset-password\")\n  String reset(@RequestParam String token) {\n    request.getSession().setAttribute(\"userId\", t);\n  }\n}\n", []int{5}},
		{"annotation of the method before", "WebController.java", java, "class A {\n  @PostMapping(\"/login\") String x() { return \"x\"; }\n  @PostMapping(\"/cart\")\n  String cart(@RequestParam String token) {\n    request.getSession().setAttribute(\"token\", t);\n  }\n}\n", nil},
		{"route in the decorator", "views.py", py, "from flask_session import Session\n\n@app.route('/login', methods=['POST'])\ndef index():\n    session['user_id'] = user.id\n", []int{5}},
		{"route in the attribute", "HomeController.cs", cs, "class A {\n  [HttpPost(\"/login\")]\n  public IActionResult Index(LoginModel m) {\n    HttpContext.Session.SetString(\"UserId\", user.Id);\n  }\n}\n", []int{4}},
		{"callback inside the handler", "session.js", js, "function H() {\n  this.handleLoginRequest = (req, res) => {\n    dao.find(u, (err, user) => {\n      req.session.userId = user._id;\n    });\n  };\n  this.signup = (req, res) => { req.session.regenerate(() => {}); };\n}\n", []int{4}},
		{"password change checks the password", "account.js", js, "async function changePassword(req, res) {\n  if (!(await bcrypt.compare(old, user.hash))) { return; }\n  req.session.user = updated;\n}\n", nil},
		{"write inside a string", "auth.js", js, "function login(req, res) {\n  const help = \"set req.session.userId = user.id here\";\n}\n", nil},
		{"context write inside a string", "A.java", java, javaFn("login", "    String help = \"call repo.saveContext(ctx, req, res)\";\n"), nil},
		{"decorator of the def before", "views.py", py, "from flask_session import Session\n\n@app.route('/login')\ndef a():\n    pass\n\n@app.route('/cart')\ndef b():\n    session['user_id'] = x\n", nil},
		{"no decorator, one on the def before", "views.py", py, "from flask_session import Session\n\n@app.route('/login')\ndef a():\n    pass\n\ndef b():\n    session['user_id'] = x\n", nil},
		{"session handed over", "AuthController.java", java, javaFn("continueSession", "    session.setAttribute(Interceptor.IDENTITY_ID_ATTR, handoff.identityId());\n"), []int{3}},
		{"jakarta mechanism", "PortalAuthMechanism.java", java, javaFn("validateRequest", "    webSession.setAttribute(\"of.portal.userId\", user.getId());\n    context.notifyContainerAboutLogin(principal, groups);\n"), []int{3}},
		{"kotlin", "AuthController.kt", kt,
			"class A {\n  fun login(request: HttpServletRequest): String {\n    val session = request.getSession(true)\n    session.setAttribute(\"userId\", user.id)\n    return \"ok\"\n  }\n}\n", []int{4}},
		{"express", "auth.js", js, "async function login(req, res) {\n  const ok = await bcrypt.compare(p, user.hash);\n  req.session.userId = user._id;\n}\n", []int{3}},
		{"express, renewal only in a comment", "auth.js", js, "async function login(req, res) {\n  // req.session.regenerate(() => {})\n  req.session.userId = user._id;\n}\n", []int{3}},
		{"express recovery, event by check", "auth.ts", js, "export async function completeRecovery(req: Request, res: Response) {\n  if (user.recoveryCode !== recoveryCode) { return; }\n  await userRepo().update(user.id, { passwordHash });\n  req.session.userId = user.id;\n}\n", []int{4}},
		{"django", "views.py", py, "def login(request):\n    if check_password(p, user.password):\n        request.session['user_id'] = user.id\n", []int{3}},
		{"aiohttp", "views.py", py, "from aiohttp_session import get_session\n\nasync def index(request):\n    session = await get_session(request)\n    if user and user.check_password(password):\n        session['user_id'] = user.id\n", []int{6}},
		{"php", "login.php", php, "<?php\nfunction login($u, $p) {\n  if (password_verify($p, $row['hash'])) {\n    $_SESSION['user_id'] = $row['id'];\n  }\n}\n", []int{4}},
		{"php page without a function", "login.php", php, "<?php\nsession_start();\nif (password_verify($_POST['p'], $row['hash'])) {\n  $_SESSION['user_id'] = $row['id'];\n}\n", []int{4}},
		{"csharp", "AccountController.cs", cs, "class A {\n  public IActionResult Login(LoginModel m) {\n    HttpContext.Session.SetString(\"UserId\", user.Id);\n    return Ok();\n  }\n}\n", []int{3}},
		{"go scs", "auth.go", golg, "package a\n\nfunc (a *App) login(w http.ResponseWriter, r *http.Request) {\n\ta.sessionManager.Put(r.Context(), \"userID\", id)\n}\n", []int{4}},
		{"go fiber", "auth.go", golg, "package a\n\nfunc Login(c *fiber.Ctx) error {\n\tsess, _ := store.Get(c)\n\tsess.Set(\"user_id\", u.ID)\n\treturn sess.Save()\n}\n", []int{5}},
		{"two sign-ins, one renews", "auth.js", js, "async function login(req, res) {\n  await new Promise((r) => req.session.regenerate(r));\n  req.session.userId = user.id;\n}\nasync function quickLogin(req, res) {\n  req.session.userId = user.id;\n}\n", []int{6}},

		// ---- not reported ----
		{"changeSessionId", "LoginServlet.java", java, javaFn("login", "    request.changeSessionId();\n    session.setAttribute(\"userId\", id);\n"), nil},
		{"invalidate then new", "LoginServlet.java", java, javaFn("login", "    request.getSession().invalidate();\n    request.getSession(true).setAttribute(\"userId\", id);\n"), nil},
		{"strategy", "LoginServlet.java", java, javaFn("login", "    sessionAuthenticationStrategy.onAuthentication(auth, request, response);\n    contextRepository.saveContext(context, request, response);\n"), nil},
		{"request-scoped repository", "TokenFilter.java", java, "class A {\n  RequestAttributeSecurityContextRepository contextRepository;\n  void doFilterInternal(HttpServletRequest request) {\n    contextRepository.saveContext(context, request, response);\n  }\n}\n", nil},
		{"stateless repository", "TokenFilter.java", java, "class A {\n  NullSecurityContextRepository contextRepository;\n  void doFilterInternal(HttpServletRequest request) {\n    contextRepository.saveContext(context, request, response);\n  }\n}\n", nil},
		{"the caller renews", "WebSupport.java", java, "class A {\n  void login(HttpServletRequest request) {\n    request.changeSessionId();\n    signIn(request, jwt);\n  }\n  void signIn(HttpServletRequest request, String jwt) {\n    request.getSession().setAttribute(\"token\", jwt);\n  }\n}\n", nil},
		{"a helper renews", "LoginServlet.java", java, javaFn("login", "    renewSession(request);\n    session.setAttribute(\"userId\", id);\n"), nil},
		{"invalidates a session held in a local", "LoginServlet.java", java, javaFn("login", "    HttpSession old = request.getSession(false);\n    if (old != null) { old.invalidate(); }\n    request.getSession(true).setAttribute(\"userId\", id);\n"), nil},
		{"invalidates something else", "LoginServlet.java", java, javaFn("login", "    cache.invalidate();\n    request.getSession(true).setAttribute(\"userId\", id);\n"), []int{4}},
		{"kotlin safe call", "Login.kt", kt, "class A {\n  fun login(request: HttpServletRequest) {\n    val old = request.getSession(false)\n    old?.invalidate()\n    request.getSession(true).setAttribute(\"userId\", id)\n  }\n}\n", nil},
		{"promisified regenerate", "auth.js", js, "async function login(req, res) {\n  await promisify(req.session.regenerate).call(req.session);\n  req.session.userId = user.id;\n}\n", nil},
		{"promisified bound regenerate", "auth.js", js, "async function login(req, res) {\n  const renew = util.promisify(req.session.regenerate.bind(req.session));\n  await renew();\n  req.session.userId = user.id;\n}\n", nil},
		{"laravel auth helper", "LoginController.php", php, "<?php\nclass A {\n  public function login($r) {\n    auth()->login($user);\n    session()->put('user_id', $user->id);\n  }\n}\n", nil},
		{"laravel guard", "LoginController.php", php, "<?php\nclass A {\n  public function login($r) {\n    if (Auth::guard('admin')->attempt($c)) {\n      session()->put('role', 'admin');\n    }\n  }\n}\n", nil},
		{"laravel put without a framework login", "LoginController.php", php, "<?php\nclass A {\n  public function login($r) {\n    session()->put('user_id', $user->id);\n  }\n}\n", []int{4}},
		{"reset request remembers the e-mail", "auth.js", js, "async function resetPasswordRequest(req, res) {\n  req.session.email = req.body.email;\n  res.redirect('/enter-code');\n}\n", nil},
		{"registration remembers the e-mail", "RegisterServlet.java", java, javaFn("register", "    mailer.sendCode(email);\n    session.setAttribute(\"email\", email);\n"), nil},
		{"reset link token kept in the session", "views.py", py, "def reset_password(request, token):\n    request.session['token'] = token\n    return redirect('reset_form')\n", nil},
		{"profile update", "ProfileServlet.java", java, javaFn("updateProfile", "    session.setAttribute(\"user\", updated);\n"), nil},
		{"not an identity", "LoginServlet.java", java, javaFn("login", "    session.setAttribute(\"loginError\", msg);\n    session.setAttribute(\"csrfToken\", t);\n"), nil},
		{"request attribute", "LoginServlet.java", java, javaFn("login", "    request.setAttribute(\"userId\", id);\n"), nil},
		{"pending second factor", "auth.js", js, "async function login(req, res) {\n  req.session.pendingUserId = user.id;\n}\n", nil},
		{"regenerate", "auth.js", js, "function login(req, res) {\n  req.session.regenerate(() => {\n    req.session.userId = user.id;\n  });\n}\n", nil},
		{"logout", "auth.js", js, "function login(req, res) {\n  req.session.userId = null;\n}\n", nil},
		{"comparison", "auth.js", js, "function login(req, res) {\n  if (req.session.userId == id) { return; }\n}\n", nil},
		{"test", "auth.test.js", js, "function login(req, res) {\n  req.session.userId = user.id;\n}\n", nil},
		{"spring success handler", "Handler.java", java, javaFn("onAuthenticationSuccess", "    session.setAttribute(\"userId\", id);\n"), nil},
		{"micronaut clear keeps the id", "AuthController.java", java, javaFn("login", "    session.clear();\n    session.put(\"token\", token);\n"), []int{4}},
		{"route callback", "routes.js", js, "module.exports = function (app) {\n  app.post('/login', (req, res) => {\n    req.session.user = user;\n  });\n  app.post('/other', (req, res) => { req.session.regenerate(() => {}); });\n};\n", []int{3}},
		{"route callback of another route", "routes.js", js, "app.post('/cart', (req, res) => {\n  req.session.user = user;\n});\n", nil},
		{"django cycle_key", "views.py", py, "def login(request):\n    request.session.cycle_key()\n    request.session['user_id'] = user.id\n", nil},
		{"django auth login cycles", "views.py", py, "def login_view(request):\n    user = authenticate(request, username=u, password=p)\n    login(request, user)\n    request.session['user_id'] = user.id\n", nil},
		{"flask signs the session into the cookie", "views.py", py, "from flask import session\n\ndef login():\n    session['user_id'] = user.id\n", nil},
		{"aiohttp new_session", "views.py", py, "from aiohttp_session import new_session\n\nasync def login(request):\n    session = await new_session(request)\n    session['user_id'] = user.id\n", nil},
		{"aiohttp cookie storage", "views.py", py, "from aiohttp_session import get_session\nfrom aiohttp_session.cookie_storage import EncryptedCookieStorage\n\nasync def login(request):\n    session = await get_session(request)\n    session['user_id'] = user.id\n", nil},
		{"php regenerate", "login.php", php, "<?php\nfunction login() {\n  session_regenerate_id(true);\n  $_SESSION['user_id'] = $id;\n}\n", nil},
		{"php read", "login.php", php, "<?php\nfunction login() {\n  if ($_SESSION['user_id'] == $id) { return; }\n}\n", nil},
		{"csharp abandon", "AccountController.cs", cs, "class A {\n  public ActionResult Login(LoginModel m) {\n    Session.Abandon();\n    Session[\"UserId\"] = user.Id;\n  }\n}\n", nil},
		{"go renew", "auth.go", golg, "package a\n\nfunc (a *App) login(w http.ResponseWriter, r *http.Request) {\n\ta.sessionManager.RenewToken(r.Context())\n\ta.sessionManager.Put(r.Context(), \"userID\", id)\n}\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := fixationLines(t, tc.path, tc.lang, tc.src)
			if len(got) != len(tc.want) {
				t.Fatalf("lines = %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("lines = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

// A store that keeps the whole session in a signed cookie is set up in another
// file than the handler, so it refutes the JavaScript findings of the project.
func TestSessionFixationSignedCookieStore(t *testing.T) {
	handler := "export async function login(req, res) {\n  req.session.userId = user.id;\n}\n"
	servlet := "class A {\n  void login(HttpServletRequest r) {\n    session.setAttribute(\"userId\", id);\n  }\n}\n"
	for _, tc := range []struct {
		store string
		want  []string
	}{
		{"import session from 'express-session';\n", []string{"A.java", "src/auth.js"}},
		{"import session from 'cookie-session';\n", []string{"A.java"}},
	} {
		_, fs := scanFiles(t, map[string]string{"src/app.js": tc.store, "src/auth.js": handler, "A.java": servlet})
		var got []string
		for _, f := range fs {
			if f.RuleID == SessionFixationRuleID {
				got = append(got, f.Location.FilePath)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: findings in %v, want %v", tc.store, got, tc.want)
		}
	}
}

// Go, C# and PHP reach the analyzer by another path than Java and JavaScript.
func TestSessionFixationThroughTheAnalyzer(t *testing.T) {
	_, fs := scanFiles(t, map[string]string{
		"a.go":  "package a\n\nfunc Login(c *fiber.Ctx) error {\n\tsess.Set(\"user_id\", u.ID)\n\treturn nil\n}\n",
		"a.php": "<?php\nfunction login() {\n  $_SESSION['user_id'] = $id;\n}\n",
		"A.cs":  "class A {\n  public void Login() {\n    Session[\"UserId\"] = user.Id;\n  }\n}\n",
		"a.py":  "def login(request):\n    request.session['user_id'] = user.id\n",
		"A.kt":  "class A {\n  fun login(session: HttpSession) {\n    session.setAttribute(\"userId\", id)\n  }\n}\n",
	})
	var got []string
	for _, f := range fs {
		if f.RuleID == SessionFixationRuleID {
			got = append(got, f.Location.FilePath)
		}
	}
	slices.Sort(got)
	if want := []string{"A.cs", "A.kt", "a.go", "a.php", "a.py"}; !slices.Equal(got, want) {
		t.Errorf("findings in %v, want %v", got, want)
	}
	if r, ok := NewAnalyzer().Rules().ByID(SessionFixationRuleID); !ok || r.Metadata["cwe"] != "CWE-384" {
		t.Errorf("rule not registered: %+v", r)
	}
}
