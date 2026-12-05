package authz

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// AUTHN-002 reports the password check a login route makes or reaches in Go,
// PHP (Laravel), C# (ASP.NET Core), Ruby (Rails) and Rust (actix-web), as it
// does for the languages #1210 covered. In these tables a line that must be
// reported carries the word SITE (in a comment); a case with no such line
// expects no check site. A case marked noRoute also expects that nothing is
// reported at the route: a limiter was in front of it or behind it.

type siteCase struct {
	name    string
	files   map[string]string
	noRoute bool
}

// markedSites lists "file:line" for every line that carries the SITE marker.
func markedSites(files map[string]string) []string {
	var out []string
	for path, src := range files {
		for i, l := range strings.Split(src, "\n") {
			if strings.Contains(l, "SITE") {
				out = append(out, fmt.Sprintf("%s:%d", path, i+1))
			}
		}
	}
	slices.Sort(out)
	return out
}

func runSiteCases(t *testing.T, cases []siteCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, fs := scanFiles(t, tc.files)
			want := markedSites(tc.files)
			if got := checkSiteFindings(fs); !slices.Equal(got, want) {
				t.Errorf("check sites = %q, want %q", got, want)
			}
			routes := 0
			for _, r := range throttleFindings(fs) {
				if strings.HasPrefix(r, "AUTHN-002") {
					routes++
				}
			}
			switch {
			case tc.noRoute && routes != 0:
				t.Errorf("a limiter is in place, but the route is reported: %q", throttleFindings(fs))
			case !tc.noRoute && routes == 0:
				t.Errorf("no AUTHN-002 at the route; findings = %q", throttleFindings(fs))
			}
			for _, f := range fs {
				if f.Metadata["site"] == "credential check" && (f.RuleID != BruteForceRuleID || f.Metadata["cwe"] != "CWE-307" || f.Metadata["route"] == "") {
					t.Errorf("malformed check-site finding: %+v", f)
				}
			}
		})
	}
}

// ---- Go ----

const goAuthHead = ginHead + "import \"golang.org/x/crypto/bcrypt\"\n\n"

func goApp(body string) map[string]string {
	return map[string]string{"cmd/main.go": goAuthHead + body}
}

func TestGoCheckSites(t *testing.T) {
	runSiteCases(t, []siteCase{
		{name: "gin: check in a named handler's body", files: goApp(`func main() {
	r := gin.Default()
	r.POST("/login", login)
}

func login(c *gin.Context) {
	u := find(c)
	if err := bcrypt.CompareHashAndPassword(u.Hash, nil); err != nil { // SITE
		return
	}
}
`)},
		{name: "gin: check in a literal handler, below the registration", files: goApp(`func main() {
	r := gin.Default()
	r.POST("/login", func(c *gin.Context) {
		u := find(c)
		_ = bcrypt.CompareHashAndPassword(u.Hash, nil) // SITE
	})
}
`)},
		{name: "echo: check in the handler", files: map[string]string{"main.go": echoHead + "import \"golang.org/x/crypto/bcrypt\"\n\nfunc main() {\n\te := echo.New()\n\te.POST(\"/login\", login)\n}\n\nfunc login(c echo.Context) error {\n\treturn bcrypt.CompareHashAndPassword(nil, nil) // SITE\n}\n"}},
		{name: "chi: check in the handler", files: map[string]string{"main.go": chiHead + "import \"golang.org/x/crypto/bcrypt\"\n\nfunc main() {\n\tr := chi.NewRouter()\n\tr.Post(\"/login\", login)\n}\n\nfunc login(w http.ResponseWriter, r *http.Request) {\n\t_ = bcrypt.CompareHashAndPassword(nil, nil) // SITE\n}\n"}},
		{name: "net/http: check in the handler", files: map[string]string{"main.go": httpHead + "import \"golang.org/x/crypto/bcrypt\"\n\nfunc main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"POST /login\", login)\n}\n\nfunc login(w http.ResponseWriter, r *http.Request) {\n\t_ = bcrypt.CompareHashAndPassword(nil, nil) // SITE\n}\n"}},
		{name: "one hop: a function of the package in another file", files: map[string]string{
			"cmd/main.go": goAuthHead + "func main() {\n\tr := gin.Default()\n\tr.POST(\"/login\", login)\n}\n\nfunc login(c *gin.Context) {\n\tverify(c)\n}\n",
			"cmd/auth.go": "package main\n\nimport \"golang.org/x/crypto/bcrypt\"\n\nfunc verify(c any) error {\n\treturn bcrypt.CompareHashAndPassword(nil, nil) // SITE\n}\n"}},
		{name: "one hop: a method called through a field", files: goApp(`type Service struct{}

func (s *Service) Authenticate(email string) error {
	return bcrypt.CompareHashAndPassword(nil, nil) // SITE
}

type Handler struct{ svc *Service }

func main() {
	r := gin.Default()
	h := &Handler{}
	r.POST("/login", h.login)
}

func (h *Handler) login(c *gin.Context) {
	_ = h.svc.Authenticate("x")
}
`)},
		{name: "two hops, the second in the callee's file", files: goApp(`func main() {
	r := gin.Default()
	r.POST("/login", login)
}

func login(c *gin.Context) {
	verify(c)
}

func verify(c any) {
	inner(c)
}

func inner(c any) {
	_ = bcrypt.CompareHashAndPassword(nil, nil) // SITE
}
`)},
		{name: "no third hop", files: goApp(`func main() {
	r := gin.Default()
	r.POST("/login", login)
}

func login(c *gin.Context) {
	one(c)
}

func one(c any) {
	two(c)
}

func two(c any) {
	three(c)
}

func three(c any) {
	_ = bcrypt.CompareHashAndPassword(nil, nil)
}
`)},
		{name: "a second hop does not leave the callee's file", files: map[string]string{
			"cmd/main.go":  goAuthHead + "func main() {\n\tr := gin.Default()\n\tr.POST(\"/login\", login)\n}\n\nfunc login(c *gin.Context) {\n\tverify(c)\n}\n",
			"cmd/auth.go":  "package main\n\nfunc verify(c any) {\n\tdeep(c)\n}\n",
			"cmd/other.go": "package main\n\nimport \"golang.org/x/crypto/bcrypt\"\n\nfunc deep(c any) {\n\t_ = bcrypt.CompareHashAndPassword(nil, nil)\n}\n"}},
		{name: "argon2 derivation compared in constant time", files: map[string]string{"cmd/main.go": ginHead + "import (\n\t\"crypto/subtle\"\n\t\"golang.org/x/crypto/argon2\"\n)\n\nfunc main() {\n\tr := gin.Default()\n\tr.POST(\"/login\", login)\n}\n\nfunc login(c *gin.Context) {\n\tk := argon2.IDKey([]byte(\"p\"), nil, 1, 64, 4, 32) // SITE\n\tif subtle.ConstantTimeCompare(k, nil) != 1 {\n\t\treturn\n\t}\n}\n"}},
		{name: "scrypt derivation compared with bytes.Equal", files: map[string]string{"cmd/main.go": ginHead + "import (\n\t\"bytes\"\n\t\"golang.org/x/crypto/scrypt\"\n)\n\nfunc main() {\n\tr := gin.Default()\n\tr.POST(\"/login\", login)\n}\n\nfunc login(c *gin.Context) {\n\tk, _ := scrypt.Key([]byte(\"p\"), nil, 1<<15, 8, 1, 32) // SITE\n\t_ = bytes.Equal(k, nil)\n}\n"}},
		{name: "a key derivation nothing compares is not a check", files: map[string]string{"cmd/main.go": ginHead + "import \"golang.org/x/crypto/argon2\"\n\nfunc main() {\n\tr := gin.Default()\n\tr.POST(\"/login\", login)\n}\n\nfunc login(c *gin.Context) {\n\t_ = argon2.IDKey([]byte(\"p\"), nil, 1, 64, 4, 32)\n}\n"}},
		{name: "a lock cleared in the handler is not a limit", files: goApp(`func main() {
	r := gin.Default()
	r.POST("/login", login)
}

func login(c *gin.Context) {
	u := find(c)
	u.FailedAttempts = 0
	u.LockedUntil = nil
	_ = bcrypt.CompareHashAndPassword(u.Hash, nil) // SITE
}
`)},
		{name: "a check on the registration line is the route's own line", files: goApp(`func main() {
	r := gin.Default()
	r.POST("/login", func(c *gin.Context) { _ = bcrypt.CompareHashAndPassword(nil, nil) })
}
`)},
		{name: "a helper in a test path is not reported", files: map[string]string{
			"cmd/main.go":             goAuthHead + "import \"example.com/app/test/authkit\"\n\nfunc main() {\n\tr := gin.Default()\n\tr.POST(\"/login\", login)\n}\n\nfunc login(c *gin.Context) {\n\tauthkit.Verify(c)\n}\n",
			"test/authkit/authkit.go": "package authkit\n\nimport \"golang.org/x/crypto/bcrypt\"\n\nfunc Verify(c any) error {\n\treturn bcrypt.CompareHashAndPassword(nil, nil)\n}\n"}},
		{name: "limiter middleware on the route", noRoute: true, files: goApp(`func main() {
	r := gin.Default()
	r.POST("/login", limiter.Middleware(), login)
}

func login(c *gin.Context) {
	_ = bcrypt.CompareHashAndPassword(nil, nil)
}
`)},
		{name: "limiter on the router", noRoute: true, files: goApp(`func main() {
	r := gin.Default()
	r.Use(httprate.LimitByIP(10, time.Minute))
	r.POST("/login", login)
}

func login(c *gin.Context) {
	_ = bcrypt.CompareHashAndPassword(nil, nil)
}
`)},
		{name: "limiter on a chi With", noRoute: true, files: map[string]string{"main.go": chiHead + "import \"golang.org/x/crypto/bcrypt\"\n\nfunc main() {\n\tr := chi.NewRouter()\n\tr.With(httprate.LimitByIP(10, time.Minute)).Post(\"/login\", login)\n}\n\nfunc login(w http.ResponseWriter, r *http.Request) {\n\t_ = bcrypt.CompareHashAndPassword(nil, nil)\n}\n"}},
		{name: "limiter in the handler", noRoute: true, files: goApp(`func main() {
	r := gin.Default()
	r.POST("/login", login)
}

func login(c *gin.Context) {
	if !limiter.Allow() {
		return
	}
	_ = bcrypt.CompareHashAndPassword(nil, nil)
}
`)},
		{name: "limiter in the callee", noRoute: true, files: goApp(`func main() {
	r := gin.Default()
	r.POST("/login", login)
}

func login(c *gin.Context) {
	verify(c)
}

var limiter = rate.NewLimiter(1, 3)

func verify(c any) error {
	if !limiter.Allow() {
		return nil
	}
	return bcrypt.CompareHashAndPassword(nil, nil)
}
`)},
		{name: "tollbooth in the second hop", noRoute: true, files: goApp(`func main() {
	r := gin.Default()
	r.POST("/login", login)
}

func login(c *gin.Context) {
	verify(c)
}

func verify(c any) {
	inner(c)
}

func inner(c any) {
	tollbooth.LimitByRequest(nil, nil, nil)
	_ = bcrypt.CompareHashAndPassword(nil, nil)
}
`)},
	})
}

// ---- Laravel ----

const phpCtlHead = "<?php\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\Hash;\nuse Illuminate\\Support\\Facades\\Auth;\nuse Illuminate\\Support\\Facades\\RateLimiter;\n\n"

func laravelApp(route, ctl string) map[string]string {
	return map[string]string{
		"routes/web.php": "<?php\nuse App\\Http\\Controllers\\AuthController;\nuse Illuminate\\Support\\Facades\\Route;\n" + route + "\n",
		"app/Http/Controllers/AuthController.php": phpCtlHead + ctl,
	}
}

const phpLoginRoute = "Route::post('/login', [AuthController::class, 'login']);"

func TestLaravelCheckSites(t *testing.T) {
	runSiteCases(t, []siteCase{
		{name: "Hash::check in the action", files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        $u = User::where('email', $r->email)->first();
        if (!Hash::check($r->password, $u->password)) { // SITE
            return 401;
        }
    }
}
`)},
		{name: "password_verify in the action", files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        return password_verify($r->password, 'h'); // SITE
    }
}
`)},
		{name: "Auth::attempt in the action", files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        return Auth::attempt($r->only('email', 'password')); // SITE
    }
}
`)},
		{name: "auth()->attempt in the action", files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        return auth()->attempt($r->only('email', 'password')); // SITE
    }
}
`)},
		{name: "Auth::guard(..)->attempt in the action", files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        return Auth::guard('api')->attempt($r->only('email', 'password')); // SITE
    }
}
`)},
		{name: "closure route: check below the registration line", files: map[string]string{"routes/web.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::post('/login', function (Request $r) {\n    return Hash::check($r->password, 'h'); // SITE\n});\n"}},
		{name: "one hop: a method of the controller", files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        return $this->verify($r);
    }
    private function verify($r) {
        return Hash::check($r->password, 'h'); // SITE
    }
}
`)},
		{name: "one hop: a method of the parent controller", files: map[string]string{
			"routes/web.php": "<?php\nuse App\\Http\\Controllers\\AuthController;\nRoute::post('/login', [AuthController::class, 'login']);\n",
			"app/Http/Controllers/AuthController.php":     phpCtlHead + "class AuthController extends BaseAuthController {\n    public function login(Request $r) {\n        return self::verify($r);\n    }\n}\n",
			"app/Http/Controllers/BaseAuthController.php": phpCtlHead + "class BaseAuthController extends Controller {\n    protected static function verify($r) {\n        return Hash::check($r->password, 'h'); // SITE\n    }\n}\n"}},
		{name: "two hops in the class", files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        return $this->verify($r);
    }
    private function verify($r) {
        return $this->inner($r);
    }
    private function inner($r) {
        return password_verify($r->password, 'h'); // SITE
    }
}
`)},
		{name: "no third hop", files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        return $this->one($r);
    }
    private function one($r) { return $this->two($r); }
    private function two($r) { return $this->three($r); }
    private function three($r) { return password_verify($r->password, 'h'); }
}
`)},
		{name: "a service held in a typed property", files: map[string]string{
			"routes/web.php": "<?php\nuse App\\Http\\Controllers\\AuthController;\nRoute::post('/login', [AuthController::class, 'login']);\n",
			"app/Http/Controllers/AuthController.php":    phpCtlHead + "class AuthController extends Controller {\n    public function __construct(private CredentialChecker $checker) {}\n    public function login(Request $r) {\n        return $this->checker->verify($r);\n    }\n}\n",
			"app/Http/Controllers/CredentialChecker.php": phpCtlHead + "class CredentialChecker {\n    public function verify($r) {\n        return Hash::check($r->password, 'h'); // SITE\n    }\n}\n"}},
		{name: "a service called at the second hop is not followed", files: map[string]string{
			"routes/web.php": "<?php\nuse App\\Http\\Controllers\\AuthController;\nRoute::post('/login', [AuthController::class, 'login']);\n",
			"app/Http/Controllers/AuthController.php":    phpCtlHead + "class AuthController extends Controller {\n    public function __construct(private CredentialChecker $checker) {}\n    public function login(Request $r) {\n        return $this->go($r);\n    }\n    private function go($r) {\n        return $this->checker->verify($r);\n    }\n}\n",
			"app/Http/Controllers/CredentialChecker.php": phpCtlHead + "class CredentialChecker {\n    public function verify($r) {\n        return Hash::check($r->password, 'h');\n    }\n}\n"}},
		{name: "a method the action does not call", files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        return 1;
    }
    private function unrelated($r) {
        return Hash::check($r->password, 'h');
    }
}
`)},
		{name: "a lock cleared in the action is not a limit", files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        $u->failed_attempts = 0;
        $u->locked_until = null;
        RateLimiter::clear($key);
        return Hash::check($r->password, 'h'); // SITE
    }
}
`)},
		{name: "a lock cleared in a callee is not a limit", files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        return $this->reset($r);
    }
    private function reset($r) {
        $u->failedAttempts = 0;
        return Hash::check($r->password, 'h'); // SITE
    }
}
`)},
		{name: "a check on the route's own line", files: map[string]string{"routes/web.php": "<?php\nRoute::post('/login', fn (Request $r) => Hash::check($r->password, 'h'));\n"}},
		{name: "a controller under a test path", files: map[string]string{
			"routes/web.php":                       "<?php\nRoute::post('/login', [AuthController::class, 'login']);\n",
			"tests/Controllers/AuthController.php": phpCtlHead + "class AuthController extends Controller {\n    public function login(Request $r) {\n        return Hash::check($r->password, 'h');\n    }\n}\n"}},
		{name: "throttle middleware on the route", noRoute: true, files: laravelApp("Route::post('/login', [AuthController::class, 'login'])->middleware('throttle:5,1');", `class AuthController extends Controller {
    public function login(Request $r) {
        return Hash::check($r->password, 'h');
    }
}
`)},
		{name: "throttle middleware on the group", noRoute: true, files: laravelApp("Route::middleware(['throttle:login'])->group(function () {\n    Route::post('/login', [AuthController::class, 'login']);\n});", `class AuthController extends Controller {
    public function login(Request $r) {
        return Hash::check($r->password, 'h');
    }
}
`)},
		{name: "throttle middleware in the controller's constructor", noRoute: true, files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function __construct() {
        $this->middleware('throttle:6,1')->only('login');
    }
    public function login(Request $r) {
        return Hash::check($r->password, 'h');
    }
}
`)},
		{name: "RateLimiter in the action", noRoute: true, files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        if (RateLimiter::tooManyAttempts($key, 5)) { return 429; }
        return Hash::check($r->password, 'h');
    }
}
`)},
		{name: "RateLimiter in a callee", noRoute: true, files: laravelApp(phpLoginRoute, `class AuthController extends Controller {
    public function login(Request $r) {
        return $this->verify($r);
    }
    private function verify($r) {
        RateLimiter::hit($key);
        return Hash::check($r->password, 'h');
    }
}
`)},
	})
}

// ---- ASP.NET Core ----

const csAuthHead = "using Microsoft.AspNetCore.Mvc;\nusing Microsoft.AspNetCore.Identity;\n\nnamespace App.Controllers;\n\n"

func csAuthCtl(body string) map[string]string {
	return map[string]string{"Api/Controllers/AuthController.cs": csAuthHead + body}
}

// csLoginAction wraps an action body in a controller with the usual fields.
func csLoginAction(attrs, body, members string) map[string]string {
	return csAuthCtl(`[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private readonly UserManager<User> _um;
    private readonly SignInManager<User> _sm;
    private readonly IAuthService _auth;

` + attrs + `    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginDto d)
    {
` + body + `
        return Ok();
    }
` + members + `}
`)
}

func TestAspNetCheckSites(t *testing.T) {
	runSiteCases(t, []siteCase{
		{name: "CheckPasswordAsync in the action", files: csLoginAction("", "        var u = await _um.FindByEmailAsync(d.Email);\n        if (!await _um.CheckPasswordAsync(u, d.Password)) return Unauthorized(); // SITE", "")},
		{name: "PasswordSignInAsync in the action", files: csLoginAction("", "        var r = await _sm.PasswordSignInAsync(d.Email, d.Password, false, lockoutOnFailure: false); // SITE", "")},
		{name: "CheckPasswordSignInAsync in the action", files: csLoginAction("", "        var r = await _sm.CheckPasswordSignInAsync(u, d.Password, false); // SITE", "")},
		{name: "VerifyHashedPassword in the action", files: csLoginAction("", "        var r = _hasher.VerifyHashedPassword(u, u.Hash, d.Password); // SITE", "")},
		{name: "BCrypt.Verify in the action", files: csLoginAction("", "        var ok = BCrypt.Verify(d.Password, u.Hash); // SITE", "")},
		{name: "BCrypt.Net.BCrypt.Verify in the action", files: csLoginAction("", "        var ok = BCrypt.Net.BCrypt.Verify(d.Password, u.Hash); // SITE", "")},
		{name: "one hop: a private method of the controller", files: csLoginAction("", "        Check(d);", "    private bool Check(LoginDto d) => BCrypt.Verify(d.Password, \"h\"); // SITE\n")},
		{name: "one hop: a service class the field's type names", files: map[string]string{
			"Api/Controllers/AuthController.cs": csAuthHead + "[ApiController]\n[Route(\"api/auth\")]\npublic class AuthController : ControllerBase\n{\n    private readonly IAuthService _auth;\n    [HttpPost(\"login\")]\n    public async Task<IActionResult> Login(LoginDto d)\n    {\n        return Ok(await _auth.Verify(d));\n    }\n}\n",
			"Api/Services/AuthService.cs":       "namespace App;\n\npublic class AuthService : IAuthService\n{\n    public async Task<bool> Verify(LoginDto d)\n    {\n        var r = await _sm.PasswordSignInAsync(d.Email, d.Password, false, false); // SITE\n        return r.Succeeded;\n    }\n}\n"}},
		{name: "two hops in the class", files: csLoginAction("", "        Check(d);", "    private bool Check(LoginDto d) => Inner(d);\n    private bool Inner(LoginDto d)\n    {\n        return BCrypt.Verify(d.Password, \"h\"); // SITE\n    }\n")},
		{name: "no third hop", files: csLoginAction("", "        One(d);", "    private bool One(LoginDto d) => Two(d);\n    private bool Two(LoginDto d) => Three(d);\n    private bool Three(LoginDto d) => BCrypt.Verify(d.Password, \"h\");\n")},
		{name: "a method the action does not call", files: csLoginAction("", "        var x = 1;", "    private bool Unrelated(LoginDto d) => BCrypt.Verify(d.Password, \"h\");\n")},
		{name: "the declaration of a method named like a check is not a check", files: map[string]string{
			"Api/Controllers/AuthController.cs": csAuthHead + "[ApiController]\n[Route(\"api/auth\")]\npublic class AuthController : ControllerBase\n{\n    private readonly IAuthService _auth;\n    [HttpPost(\"login\")]\n    public async Task<IActionResult> Login(LoginDto d)\n    {\n        return Ok(await _auth.CheckPasswordAsync(d)); // SITE\n    }\n}\n",
			"Api/Services/AuthService.cs":       "namespace App;\n\npublic class AuthService : IAuthService\n{\n    public Task<bool> CheckPasswordAsync(LoginDto d) => Task.FromResult(d.Password == \"x\");\n}\n"}},
		{name: "minimal API lambda", files: csProgram("app.MapPost(\"/login\", async (LoginDto d, UserManager<User> um) =>\n{\n    var u = await um.FindByEmailAsync(d.Email);\n    return await um.CheckPasswordAsync(u, d.Password); // SITE\n});")},
		{name: "minimal API method group of a class", files: func() map[string]string {
			f := csProgram("app.MapPost(\"/login\", AuthHandlers.Login);")
			f["Api/AuthHandlers.cs"] = "namespace App;\n\npublic static class AuthHandlers\n{\n    public static async Task<bool> Login(LoginDto d, SignInManager<User> sm)\n    {\n        var r = await sm.PasswordSignInAsync(d.Email, d.Password, false, false); // SITE\n        return r.Succeeded;\n    }\n}\n"
			return f
		}()},
		{name: "a check on the registration line", files: csProgram("app.MapPost(\"/login\", async (LoginDto d, UserManager<User> um) => await um.CheckPasswordAsync(null, d.Password));")},
		{name: "lockoutOnFailure: false is not a limit", files: csLoginAction("", "        var r = await _sm.PasswordSignInAsync(d.Email, d.Password, false, lockoutOnFailure: false); // SITE", "")},
		{name: "a lockout cleared in the action is not a limit", files: csLoginAction("", "        await _um.ResetAccessFailedCountAsync(u);\n        u.LockoutEnd = null;\n        var ok = BCrypt.Verify(d.Password, u.Hash); // SITE", "")},
		{name: "a lockout cleared in a callee is not a limit", files: csLoginAction("", "        Check(d);", "    private bool Check(LoginDto d)\n    {\n        _um.ResetAccessFailedCountAsync(null);\n        return BCrypt.Verify(d.Password, \"h\"); // SITE\n    }\n")},
		{name: "a service under a test path", files: map[string]string{
			"Api/Controllers/AuthController.cs": csAuthHead + "[ApiController]\n[Route(\"api/auth\")]\npublic class AuthController : ControllerBase\n{\n    private readonly IAuthService _auth;\n    [HttpPost(\"login\")]\n    public async Task<IActionResult> Login(LoginDto d)\n    {\n        return Ok(await _auth.Verify(d));\n    }\n}\n",
			"test/AuthService.cs":               "namespace App;\n\npublic class AuthService : IAuthService\n{\n    public async Task<bool> Verify(LoginDto d)\n    {\n        return BCrypt.Verify(d.Password, \"h\");\n    }\n}\n"}},
		{name: "EnableRateLimiting on the action", noRoute: true, files: csLoginAction("    [EnableRateLimiting(\"login\")]\n", "        var ok = BCrypt.Verify(d.Password, u.Hash);", "")},
		{name: "EnableRateLimiting on the class", noRoute: true, files: csAuthCtl("[EnableRateLimiting(\"login\")]\n[ApiController]\n[Route(\"api/auth\")]\npublic class AuthController : ControllerBase\n{\n    [HttpPost(\"login\")]\n    public async Task<IActionResult> Login(LoginDto d)\n    {\n        var ok = BCrypt.Verify(d.Password, \"h\");\n        return Ok();\n    }\n}\n")},
		{name: "PasswordSignInAsync with the lockout flag positional and true", noRoute: true, files: csLoginAction("", "        var r = await _sm.PasswordSignInAsync(d.Email, d.Password, false, true);", "")},
		{name: "CheckPasswordSignInAsync with the lockout flag positional and true", noRoute: true, files: csLoginAction("", "        var r = await _sm.CheckPasswordSignInAsync(u, d.Password, true);", "")},
		{name: "a service called at the second hop is not followed", files: map[string]string{
			"Api/Controllers/AuthController.cs": csAuthHead + "[ApiController]\n[Route(\"api/auth\")]\npublic class AuthController : ControllerBase\n{\n    private readonly IAuthService _auth;\n    [HttpPost(\"login\")]\n    public async Task<IActionResult> Login(LoginDto d)\n    {\n        return Ok(Check(d));\n    }\n    private bool Check(LoginDto d) => _auth.Verify(d);\n}\n",
			"Api/Services/AuthService.cs":       "namespace App;\n\npublic class AuthService : IAuthService\n{\n    public bool Verify(LoginDto d)\n    {\n        return BCrypt.Verify(d.Password, \"h\");\n    }\n}\n"}},
		{name: "lockoutOnFailure: true", noRoute: true, files: csLoginAction("", "        var r = await _sm.PasswordSignInAsync(d.Email, d.Password, false, lockoutOnFailure: true);", "")},
		{name: "a limiter in a callee", noRoute: true, files: csLoginAction("", "        Check(d);", "    private bool Check(LoginDto d)\n    {\n        if (!_rateLimiter.TryAcquire(d.Email)) return false;\n        return BCrypt.Verify(d.Password, \"h\");\n    }\n")},
		{name: "a limiter in a second-hop method", noRoute: true, files: csLoginAction("", "        Check(d);", "    private bool Check(LoginDto d) => Inner(d);\n    private bool Inner(LoginDto d)\n    {\n        if (_lockout.IsLocked(d.Email)) return false;\n        return BCrypt.Verify(d.Password, \"h\");\n    }\n")},
		{name: "RequireRateLimiting on a minimal endpoint", noRoute: true, files: csProgram("app.MapPost(\"/login\", async (LoginDto d, UserManager<User> um) => await um.CheckPasswordAsync(null, d.Password)).RequireRateLimiting(\"login\");")},
		{name: "RequireRateLimiting on the group", noRoute: true, files: csProgram("var g = app.MapGroup(\"/api\").RequireRateLimiting(\"login\");\ng.MapPost(\"/login\", async (LoginDto d, UserManager<User> um) =>\n{\n    return await um.CheckPasswordAsync(null, d.Password);\n});")},
		{name: "a global limiter", noRoute: true, files: func() map[string]string {
			f := csLoginAction("", "        var ok = BCrypt.Verify(d.Password, u.Hash);", "")
			f["Api/Program.cs"] = "builder.Services.AddRateLimiter(o => o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(c => RateLimitPartition.GetFixedWindowLimiter(\"x\", _ => new())));\n"
			return f
		}()},
	})
}

// ---- Rails ----

const sessionsRoutes = "Rails.application.routes.draw do\n  post '/login', to: 'sessions#create'\nend\n"

func sessionsApp(ctl string) map[string]string {
	return map[string]string{
		"config/routes.rb":                       sessionsRoutes,
		"app/controllers/sessions_controller.rb": ctl,
	}
}

func TestRailsCheckSites(t *testing.T) {
	runSiteCases(t, []siteCase{
		{name: "authenticate in the action", files: sessionsApp(`class SessionsController < ApplicationController
  def create
    user = User.find_by(email: params[:email])
    if user&.authenticate(params[:password]) # SITE
      session[:id] = user.id
    end
  end
end
`)},
		{name: "valid_password? in the action", files: sessionsApp(`class SessionsController < ApplicationController
  def create
    user = User.find_by(email: params[:email])
    user.valid_password?(params[:password]) # SITE
  end
end
`)},
		{name: "BCrypt::Password comparison in the action", files: sessionsApp(`class SessionsController < ApplicationController
  def create
    BCrypt::Password.new(user.digest) == params[:password] # SITE
  end
end
`)},
		{name: "authenticate_by in the action", files: sessionsApp(`class SessionsController < ApplicationController
  def create
    User.authenticate_by(email: params[:email], password: params[:password]) # SITE
  end
end
`)},
		{name: "one hop: a method of the controller", files: sessionsApp(`class SessionsController < ApplicationController
  def create
    check_it(user)
  end

  private

  def check_it(user)
    user.authenticate(params[:password]) # SITE
  end
end
`)},
		{name: "one hop: a method of the superclass", files: map[string]string{
			"config/routes.rb":                            sessionsRoutes,
			"app/controllers/sessions_controller.rb":      "class SessionsController < BaseSessionsController\n  def create\n    check_it(user)\n  end\nend\n",
			"app/controllers/base_sessions_controller.rb": "class BaseSessionsController < ApplicationController\n  def check_it(user)\n    user.authenticate(params[:password]) # SITE\n  end\nend\n"}},
		{name: "one hop: a method of an included concern", files: map[string]string{
			"config/routes.rb":                        sessionsRoutes,
			"app/controllers/sessions_controller.rb":  "class SessionsController < ApplicationController\n  include Credentials\n  def create\n    check_it(user)\n  end\nend\n",
			"app/controllers/concerns/credentials.rb": "module Credentials\n  def check_it(user)\n    user.valid_password?(params[:password]) # SITE\n  end\nend\n"}},
		{name: "two hops in the controller", files: sessionsApp(`class SessionsController < ApplicationController
  def create
    check_it(user)
  end

  def check_it(user)
    inner(user)
  end

  def inner(user)
    user.valid_password?(params[:password]) # SITE
  end
end
`)},
		{name: "no third hop", files: sessionsApp(`class SessionsController < ApplicationController
  def create
    one
  end

  def one
    two
  end

  def two
    three
  end

  def three
    user.valid_password?(params[:password])
  end
end
`)},
		{name: "a method the action does not call", files: sessionsApp(`class SessionsController < ApplicationController
  def create
    head :ok
  end

  def unrelated(user)
    user.authenticate(params[:password])
  end
end
`)},
		{name: "a method called on another receiver is not the controller's own", files: sessionsApp(`class SessionsController < ApplicationController
  def create
    helper.check_it(user)
  end

  def check_it(user)
    user.authenticate(params[:password])
  end
end
`)},
		{name: "a method named like a check is not a check", files: sessionsApp(`class SessionsController < ApplicationController
  def create
    head :ok
  end

  def self.authenticate(email)
    email
  end

  def valid_password?(pw)
    pw.present?
  end
end
`)},
		{name: "a lock cleared in the action is not a limit", files: sessionsApp(`class SessionsController < ApplicationController
  def create
    user.update(failed_attempts: 0, locked_until: nil)
    user.reset_failed_attempts!
    user.authenticate(params[:password]) # SITE
  end
end
`)},
		{name: "a lock cleared in a callee is not a limit", files: sessionsApp(`class SessionsController < ApplicationController
  def create
    unlock(user)
  end

  def unlock(user)
    user.failed_attempts = 0
    user.authenticate(params[:password]) # SITE
  end
end
`)},
		{name: "rate_limit on the controller", noRoute: true, files: sessionsApp(`class SessionsController < ApplicationController
  rate_limit to: 10, within: 3.minutes, only: :create

  def create
    user.authenticate(params[:password])
  end
end
`)},
		{name: "rate_limit for another action does not cover this one", files: sessionsApp(`class SessionsController < ApplicationController
  rate_limit to: 10, within: 3.minutes, only: :destroy

  def create
    user.authenticate(params[:password]) # SITE
  end
end
`)},
		{name: "a throttling callback", noRoute: true, files: sessionsApp(`class SessionsController < ApplicationController
  before_action :throttle_logins, only: :create

  def create
    user.authenticate(params[:password])
  end

  private

  def throttle_logins
    head 429 if too_many_requests?
  end
end
`)},
		{name: "attempt counting in the action", noRoute: true, files: sessionsApp(`class SessionsController < ApplicationController
  def create
    return head(423) if user.failed_attempts > 5
    user.authenticate(params[:password])
  end
end
`)},
		{name: "a limiter in a callee", noRoute: true, files: sessionsApp(`class SessionsController < ApplicationController
  def create
    check_it(user)
  end

  def check_it(user)
    return false if user.failed_attempts > 5
    user.authenticate(params[:password])
  end
end
`)},
		{name: "Rack::Attack configured in an initializer", noRoute: true, files: func() map[string]string {
			f := sessionsApp("class SessionsController < ApplicationController\n  def create\n    user.authenticate(params[:password])\n  end\nend\n")
			f["config/initializers/rack_attack.rb"] = "Rack::Attack.throttle('logins/ip', limit: 5, period: 20.seconds) do |req|\n  req.ip if req.path == '/login'\nend\n"
			return f
		}()},
		{name: "Devise :lockable on the model", noRoute: true, files: func() map[string]string {
			f := sessionsApp("class SessionsController < ApplicationController\n  def create\n    user.valid_password?(params[:password])\n  end\nend\n")
			f["app/models/user.rb"] = "class User < ApplicationRecord\n  devise :database_authenticatable, :lockable\nend\n"
			return f
		}()},
	})
}

// ---- Rust (actix-web) ----

const rsHead = "use actix_web::{post, web, App, HttpResponse};\n\n"

func rsApp(src, run string) map[string]string {
	return map[string]string{"src/main.rs": rsHead + src + "\nfn run() {\n    " + run + "\n}\n"}
}

func TestActixCheckSites(t *testing.T) {
	runSiteCases(t, []siteCase{
		{name: "bcrypt::verify in the handler", files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    let ok = bcrypt::verify(&body.pw, "h").unwrap(); // SITE
    HttpResponse::Ok().finish()
}
`, "App::new().service(login);")},
		{name: "Argon2 verify_password in the handler", files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    let ok = Argon2::default().verify_password(body.pw.as_bytes(), &hash).is_ok(); // SITE
    HttpResponse::Ok().finish()
}
`, "App::new().service(login);")},
		{name: "pbkdf2 verification in the handler", files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    let ok = pbkdf2::pbkdf2_check(&body.pw, "h").is_ok(); // SITE
    HttpResponse::Ok().finish()
}
`, "App::new().service(login);")},
		{name: "a closure handler's body, below the registration", files: rsApp("", `App::new().route("/login", web::post().to(|body: web::Json<Creds>| async move {
        let ok = bcrypt::verify(&body.pw, "h"); // SITE
        HttpResponse::Ok().finish()
    }));`)},
		{name: "one hop: a function of the file", files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    check(&body);
    HttpResponse::Ok().finish()
}

fn check(b: &Creds) -> bool {
    bcrypt::verify(&b.pw, "h").unwrap_or(false) // SITE
}
`, "App::new().service(login);")},
		{name: "one hop: a call nested in another call", files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    HttpResponse::Ok().json(check(&body))
}

fn check(b: &Creds) -> bool {
    bcrypt::verify(&b.pw, "h").unwrap_or(false) // SITE
}
`, "App::new().service(login);")},
		{name: "two hops in the file", files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    check(&body);
    HttpResponse::Ok().finish()
}

fn check(b: &Creds) -> bool {
    inner(b)
}

fn inner(b: &Creds) -> bool {
    bcrypt::verify(&b.pw, "h").unwrap_or(false) // SITE
}
`, "App::new().service(login);")},
		{name: "no third hop", files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    one(&body);
    HttpResponse::Ok().finish()
}

fn one(b: &Creds) -> bool { two(b) }
fn two(b: &Creds) -> bool { three(b) }
fn three(b: &Creds) -> bool { bcrypt::verify(&b.pw, "h").unwrap_or(false) }
`, "App::new().service(login);")},
		{name: "one hop: a function of another file", files: map[string]string{
			"src/main.rs": rsHead + "mod auth;\n\n#[post(\"/login\")]\nasync fn login(body: web::Json<Creds>) -> HttpResponse {\n    auth::check(&body);\n    HttpResponse::Ok().finish()\n}\n\nfn run() {\n    App::new().service(login);\n}\n",
			"src/auth.rs": "use actix_web::HttpResponse;\n\npub fn check(b: &Creds) -> bool {\n    bcrypt::verify(&b.pw, \"h\").unwrap_or(false) // SITE\n}\n"}},
		{name: "a second hop does not leave the callee's file", files: map[string]string{
			"src/main.rs":  rsHead + "mod auth;\n\n#[post(\"/login\")]\nasync fn login(body: web::Json<Creds>) -> HttpResponse {\n    auth::check(&body);\n    HttpResponse::Ok().finish()\n}\n\nfn run() {\n    App::new().service(login);\n}\n",
			"src/auth.rs":  "use actix_web::HttpResponse;\n\npub fn check(b: &Creds) -> bool {\n    deep(b)\n}\n",
			"src/other.rs": "use actix_web::HttpResponse;\n\npub fn deep(b: &Creds) -> bool {\n    bcrypt::verify(&b.pw, \"h\").unwrap_or(false)\n}\n"}},
		{name: "a wrap named in the route attribute", noRoute: true, files: rsApp(`#[post("/login", wrap = "Governor")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    let ok = bcrypt::verify(&body.pw, "h").unwrap();
    HttpResponse::Ok().finish()
}
`, "App::new().service(login);")},
		{name: "a function the handler does not call", files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    HttpResponse::Ok().finish()
}

fn unrelated(b: &Creds) -> bool {
    bcrypt::verify(&b.pw, "h").unwrap_or(false)
}
`, "App::new().service(login);")},
		{name: "the declaration of a function named like a check is not a check", files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    verify_password(&body); // SITE
    HttpResponse::Ok().finish()
}

pub fn verify_password(b: &Creds) -> bool {
    b.pw == "x"
}
`, "App::new().service(login);")},
		{name: "a lock cleared in the handler is not a limit", files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    user.failed_attempts = 0;
    user.locked_until = None;
    let ok = bcrypt::verify(&body.pw, "h").unwrap(); // SITE
    HttpResponse::Ok().finish()
}
`, "App::new().service(login);")},
		{name: "a check on the registration line", files: rsApp("", `App::new().route("/login", web::post().to(|b: web::Json<Creds>| async move { bcrypt::verify(&b.pw, "h") }));`)},
		{name: "Governor wrapped around the app", noRoute: true, files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    let ok = bcrypt::verify(&body.pw, "h").unwrap();
    HttpResponse::Ok().finish()
}
`, "App::new().wrap(Governor::new(&conf)).service(login);")},
		{name: "Governor wrapped around a scope", noRoute: true, files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    let ok = bcrypt::verify(&body.pw, "h").unwrap();
    HttpResponse::Ok().finish()
}
`, `App::new().service(web::scope("/auth").wrap(Governor::new(&conf)).service(login));`)},
		{name: "a limiter in the handler", noRoute: true, files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    if !limiter.check_key(&ip).is_ok() { return HttpResponse::TooManyRequests().finish(); }
    let ok = bcrypt::verify(&body.pw, "h").unwrap();
    HttpResponse::Ok().finish()
}
`, "App::new().service(login);")},
		{name: "a limiter in a callee", noRoute: true, files: rsApp(`#[post("/login")]
async fn login(body: web::Json<Creds>) -> HttpResponse {
    check(&body);
    HttpResponse::Ok().finish()
}

fn check(b: &Creds) -> bool {
    if tower_governor_state.exhausted() { return false; }
    bcrypt::verify(&b.pw, "h").unwrap_or(false)
}
`, "App::new().service(login);")},
	})
}

// A declaration of a function named like a check is never a check, in any of
// the languages that name one the way their idiom does.
func TestPasswordCheckSitesSkipDeclarations(t *testing.T) {
	cases := []struct {
		file, src string
		want      int
	}{
		{"a.go", "func (a *Auth) ComparePasswordAndHash(p string) bool {\n\treturn true\n}\n", 0},
		{"a.go", "func check() {\n\targon2id.ComparePasswordAndHash(p, h)\n}\n", 1},
		{"a.php", "<?php\nclass A {\n  public function password_verify($p) { return true; }\n}\n", 0},
		{"a.php", "<?php\nfunction f() { return password_verify($p, $h); }\n", 1},
		{"a.cs", "class A {\n  public async Task<bool> CheckPasswordAsync(User u, string p) { return true; }\n}\n", 0},
		{"a.cs", "class A {\n  Task<bool> X() { return _um.CheckPasswordAsync(u, p); }\n}\n", 1},
		{"a.rb", "class A\n  def self.authenticate(e)\n  end\n  def valid_password?(p)\n  end\nend\n", 0},
		{"a.rb", "class A\n  def x\n    user.valid_password?(p)\n  end\nend\n", 1},
		{"a.rs", "pub async fn verify_password(p: &str) -> bool { true }\n", 0},
		{"a.rs", "fn x() { Argon2::default().verify_password(p, &h); }\n", 1},
		// `.authenticate(` is a login in Ruby only: Passport's middleware is no check in JavaScript.
		{"a.js", "app.post('/x', passport.authenticate('local'));\n", 0},
	}
	for _, tc := range cases {
		got := passwordCheckSites(tc.file, tc.src, computeLineStarts([]byte(tc.src)), 0, len(tc.src))
		if len(got) != tc.want {
			t.Errorf("%s %q: %d checks, want %d", tc.file, tc.src, len(got), tc.want)
		}
	}
}
