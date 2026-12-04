package authz

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

var (
	cvGoL = lexctx.LangGo
	cvKtL = lexctx.LangKotlin
	cvCSL = lexctx.LangCSharp
	cvPHL = lexctx.LangPHP
	cvRbL = lexctx.LangRuby
)

func runCVCases(t *testing.T, cases []cvCase) {
	t.Helper()
	for _, c := range cases {
		if got := cvLines(c.path, c.lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

func TestClientValueGo(t *testing.T) {
	runCVCases(t, []cvCase{
		{"header in the condition", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get(\"X-Role\") == \"admin\" {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", []int{4}},
		{"header local", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\trole := r.Header.Get(\"X-User-Role\")\n\tif role != \"user\" {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", []int{5}},
		{"if init statement", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tif role := r.Header.Get(\"X-Role\"); role == \"admin\" {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", []int{4}},
		{"cookie value", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tck, err := r.Cookie(\"role\")\n\tif err == nil && ck.Value == \"admin\" {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", []int{5}},
		{"url query", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tif r.URL.Query().Get(\"admin\") == \"true\" {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", []int{4}},
		{"gin header and cookie", "h/a.go", cvGoL,
			"package h\n\nfunc A(c *gin.Context) {\n\trole, _ := c.Cookie(\"role\")\n\tif role == \"admin\" {\n\t\tc.JSON(200, all)\n\t}\n\tif c.GetHeader(\"X-Role\") == \"staff\" {\n\t\tc.JSON(200, all)\n\t}\n}\n", []int{5, 8}},
		{"gin query with default", "h/a.go", cvGoL,
			"package h\n\nfunc A(c *gin.Context) {\n\tif c.DefaultQuery(\"role\", \"user\") == \"admin\" {\n\t\tc.JSON(200, all)\n\t}\n}\n", []int{4}},
		{"echo QueryParam", "h/a.go", cvGoL,
			"package h\n\nfunc A(c echo.Context) error {\n\tif c.QueryParam(\"access\") == \"all\" {\n\t\treturn c.JSON(200, all)\n\t}\n\treturn nil\n}\n", []int{4}},
		{"echo request header", "h/a.go", cvGoL,
			"package h\n\nfunc A(c echo.Context) error {\n\tif c.Request().Header.Get(\"X-Role\") == \"admin\" {\n\t\treturn c.JSON(200, all)\n\t}\n\treturn nil\n}\n", []int{4}},
		{"fiber Get", "h/a.go", cvGoL,
			"package h\n\nfunc A(c *fiber.Ctx) error {\n\tif c.Get(\"X-Role\") == \"admin\" {\n\t\treturn c.JSON(all)\n\t}\n\treturn nil\n}\n", []int{4}},
		{"EqualFold", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\trole := r.Header.Get(\"X-Role\")\n\tif strings.EqualFold(role, \"admin\") {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", []int{5}},
		{"ToLower wrapper", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\trole := r.Header.Get(\"X-Role\")\n\tif strings.ToLower(role) == \"admin\" {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", []int{5}},
		{"switch with role-like arms", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tswitch r.Header.Get(\"X-Role\") {\n\tcase \"admin\":\n\t\tfmt.Fprint(w, secret)\n\tdefault:\n\t\tw.WriteHeader(403)\n\t}\n}\n", []int{4}},
		{"switch on a local", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\ttier := r.URL.Query().Get(\"tier\")\n\tswitch tier {\n\tcase \"gold\", \"platinum\":\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", []int{5}},
		{"FormValue in a GET handler", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tif r.Method == http.MethodGet && r.FormValue(\"role\") == \"admin\" {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", []int{4}},
		{"switch through ToLower", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\trole := r.Header.Get(\"X-Role\")\n\tswitch strings.ToLower(role) {\n\tcase \"admin\":\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", []int{5}},
		// negatives
		{"a call that only takes the header as an argument", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tx := lookup(r.Header.Get(\"X-Role\"))\n\tif x == \"zzz\" {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", nil},
		{"FormValue in a POST handler", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tif r.FormValue(\"role\") == \"admin\" {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", nil},
		{"role from the session", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tsess := store.Get(r)\n\tif r.Header.Get(\"Accept\") == \"x\" || sess.Role == \"admin\" {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", nil},
		{"role from verified claims", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tclaims := verify(r.Header.Get(\"Authorization\"))\n\tif claims.Role == \"admin\" {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", nil},
		{"outgoing response header", "h/a.go", cvGoL,
			"package h\n\nfunc A() {\n\tresp, _ := http.Get(u)\n\tif resp.Header.Get(\"X-Role\") == \"admin\" {\n\t\tuse(resp)\n\t}\n}\n", nil},
		{"body decoded", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tvar in struct{ Role string }\n\tjson.NewDecoder(r.Body).Decode(&in)\n\tif in.Role == \"admin\" && r.Header.Get(\"Accept\") != \"\" {\n\t\tfmt.Fprint(w, secret)\n\t}\n}\n", nil},
		{"empty check", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\trole := r.Header.Get(\"X-Role\")\n\tif role == \"\" {\n\t\thttp.Error(w, \"no\", 400)\n\t}\n}\n", nil},
		{"non-role query", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tif r.URL.Query().Get(\"sort\") == \"asc\" {\n\t\tfmt.Fprint(w, x)\n\t}\n}\n", nil},
		{"query filter branch", "h/a.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\trole := r.URL.Query().Get(\"role\")\n\tq := db.Model(&User{})\n\tif role == \"admin\" {\n\t\tq = q.Where(\"role = ?\", role)\n\t}\n\tq.Find(&us)\n}\n", nil},
		{"test file", "h/a_test.go", cvGoL,
			"package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get(\"X-Role\") == \"admin\" {\n\t}\n}\n", nil},
	})
}

func TestClientValueKotlin(t *testing.T) {
	runCVCases(t, []cvCase{
		{"spring cookie", "src/T.kt", cvKtL,
			"class T {\n  @GetMapping(\"/x\")\n  fun x(@CookieValue(\"plc_profile\") profile: String): String {\n    if (profile == \"executive\") {\n      return \"a\"\n    }\n    return \"b\"\n  }\n}\n", []int{4}},
		{"spring header", "src/T.kt", cvKtL,
			"class T {\n  @PostMapping(\"/x\")\n  fun x(@RequestHeader(\"X-Role\") role: String): String {\n    if (role == \"admin\") {\n      return \"a\"\n    }\n    return \"b\"\n  }\n}\n", []int{4}},
		{"spring RequestParam GET", "src/T.kt", cvKtL,
			"class T {\n  @GetMapping(\"/x\")\n  fun x(@RequestParam role: String): String {\n    if (role.equals(\"admin\")) {\n      return \"a\"\n    }\n    return \"b\"\n  }\n}\n", []int{4}},
		{"ktor header", "src/R.kt", cvKtL,
			"fun Route.r() {\n  get(\"/x\") {\n    val role = call.request.headers[\"X-Role\"]\n    if (role == \"admin\") {\n      call.respond(all)\n    }\n  }\n}\n", []int{4}},
		{"ktor cookie in condition", "src/R.kt", cvKtL,
			"fun Route.r() {\n  get(\"/x\") {\n    if (call.request.cookies[\"role\"] == \"admin\") {\n      call.respond(all)\n    }\n  }\n}\n", []int{3}},
		{"ktor query in listOf", "src/R.kt", cvKtL,
			"fun Route.r() {\n  get(\"/x\") {\n    val tier = call.request.queryParameters[\"tier\"]\n    if (tier in listOf(\"gold\", \"platinum\")) {\n      call.respond(all)\n    }\n  }\n}\n", []int{4}},
		{"servlet getHeader", "src/R.kt", cvKtL,
			"fun f(request: HttpServletRequest): String {\n  val role = request.getHeader(\"X-Role\")\n  if (\"admin\" == role) {\n    return \"a\"\n  }\n  return \"b\"\n}\n", []int{3}},
		{"when with role-like arms", "src/R.kt", cvKtL,
			"fun Route.r() {\n  get(\"/x\") {\n    val role = call.request.headers[\"X-Role\"]\n    when (role) {\n      \"admin\" -> call.respond(all)\n      else -> call.respond(none)\n    }\n  }\n}\n", []int{4}},
		// negatives
		{"spring RequestParam POST", "src/T.kt", cvKtL,
			"class T {\n  @PostMapping(\"/x\")\n  fun x(@RequestParam role: String): String {\n    if (role == \"admin\") {\n      return \"a\"\n    }\n    return \"b\"\n  }\n}\n", nil},
		{"request body", "src/T.kt", cvKtL,
			"class T {\n  @PostMapping(\"/x\")\n  fun x(@RequestBody dto: Invite, @RequestHeader(\"Accept\") a: String): String {\n    if (dto.role == \"admin\") {\n      return \"a\"\n    }\n    return \"b\"\n  }\n}\n", nil},
		{"principal role", "src/T.kt", cvKtL,
			"class T {\n  @GetMapping(\"/x\")\n  fun x(principal: Principal, @RequestHeader(\"Accept\") a: String): String {\n    if (principal.role == \"admin\") {\n      return \"a\"\n    }\n    return \"b\"\n  }\n}\n", nil},
		{"null check", "src/R.kt", cvKtL,
			"fun Route.r() {\n  get(\"/x\") {\n    val role = call.request.headers[\"X-Role\"]\n    if (role == null) {\n      call.respond(400)\n    }\n  }\n}\n", nil},
		{"not in rejects malformed", "src/R.kt", cvKtL,
			"fun Route.r() {\n  get(\"/x\") {\n    val role = call.request.queryParameters[\"role\"]\n    if (role !in listOf(\"admin\", \"user\")) {\n      call.respond(HttpStatusCode.BadRequest, \"invalid role\")\n    }\n  }\n}\n", nil},
		{"jwt claims", "src/R.kt", cvKtL,
			"fun Route.r() {\n  get(\"/x\") {\n    val claims = call.principal<JWTPrincipal>()\n    if (claims?.payload?.getClaim(\"role\")?.asString() == \"admin\" && call.request.headers[\"Accept\"] != null) {\n      call.respond(all)\n    }\n  }\n}\n", nil},
	})
}

func TestClientValueCSharp(t *testing.T) {
	runCVCases(t, []cvCase{
		{"header local", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  public IActionResult Get() {\n    var role = Request.Headers[\"X-Role\"].ToString();\n    if (role == \"admin\") {\n      return Ok(all);\n    }\n    return Forbid();\n  }\n}\n", []int{4}},
		{"cookie in condition", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  public IActionResult Get() {\n    if (Request.Cookies[\"role\"] == \"admin\") {\n      return Ok(all);\n    }\n    return Forbid();\n  }\n}\n", []int{3}},
		{"query Equals", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  public IActionResult Get() {\n    string tier = Request.Query[\"tier\"];\n    if (tier.Equals(\"gold\")) {\n      return Ok(all);\n    }\n    return Forbid();\n  }\n}\n", []int{4}},
		{"string.Equals", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  public IActionResult Get() {\n    var role = HttpContext.Request.Headers[\"X-Role\"].FirstOrDefault();\n    if (string.Equals(role, \"admin\", StringComparison.OrdinalIgnoreCase)) {\n      return Ok(all);\n    }\n    return Forbid();\n  }\n}\n", []int{4}},
		{"FromHeader param", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  [HttpGet]\n  public IActionResult Get([FromHeader(Name = \"X-Role\")] string role) {\n    if (role == \"admin\") {\n      return Ok(all);\n    }\n    return Forbid();\n  }\n}\n", []int{4}},
		{"FromQuery param", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  [HttpGet]\n  public IActionResult Get([FromQuery] string role) {\n    if (role != \"user\") {\n      return Ok(all);\n    }\n    return Forbid();\n  }\n}\n", []int{4}},
		{"TryGetValue", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  public IActionResult Get() {\n    if (Request.Headers.TryGetValue(\"X-Role\", out var role) && role == \"admin\") {\n      return Ok(all);\n    }\n    return Forbid();\n  }\n}\n", []int{3}},
		{"switch", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  public IActionResult Get() {\n    var role = Request.Headers[\"X-Role\"].ToString();\n    switch (role) {\n      case \"admin\":\n        return Ok(all);\n      default:\n        return Forbid();\n    }\n  }\n}\n", []int{4}},
		{"ternary", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  public IActionResult Get() {\n    var data = Request.Cookies[\"role\"] == \"admin\" ? full : partial;\n    return Ok(data);\n  }\n}\n", []int{3}},
		// negatives
		{"user claims", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  public IActionResult Get() {\n    var h = Request.Headers[\"Accept\"];\n    if (User.IsInRole(\"admin\") || User.FindFirst(\"role\")?.Value == \"admin\") {\n      return Ok(all);\n    }\n    return Forbid();\n  }\n}\n", nil},
		{"form body", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  public IActionResult Post() {\n    var h = Request.Headers[\"Accept\"];\n    var role = Request.Form[\"role\"];\n    if (role == \"admin\") {\n      return Ok(all);\n    }\n    return Forbid();\n  }\n}\n", nil},
		{"FromBody dto", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  [HttpPost]\n  public IActionResult Post([FromBody] Invite dto, [FromHeader] string accept) {\n    if (dto.Role == \"admin\") {\n      return Ok(all);\n    }\n    return Forbid();\n  }\n}\n", nil},
		{"null check", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  public IActionResult Get() {\n    var role = Request.Headers[\"X-Role\"].ToString();\n    if (string.IsNullOrEmpty(role) || role == null) {\n      return BadRequest();\n    }\n    return Ok();\n  }\n}\n", nil},
		{"theme cookie", "Controllers/A.cs", cvCSL,
			"class A : Controller {\n  public IActionResult Get() {\n    if (Request.Cookies[\"theme\"] == \"dark\") {\n      return Ok(all);\n    }\n    return Ok();\n  }\n}\n", nil},
		{"tests project", "Svc.Tests/A.cs", cvCSL,
			"class A : Controller {\n  public IActionResult Get() {\n    if (Request.Cookies[\"role\"] == \"admin\") {\n      return Ok(all);\n    }\n    return Ok();\n  }\n}\n", nil},
	})
}

func TestClientValuePHP(t *testing.T) {
	runCVCases(t, []cvCase{
		{"cookie admin", "web/a.php", cvPHL,
			"<?php\nif ($_COOKIE['admin'] == '1') {\n    show_panel();\n}\n", []int{2}},
		{"get role local", "web/a.php", cvPHL,
			"<?php\nfunction f() {\n    $role = $_GET['role'] ?? '';\n    if ($role === 'admin') {\n        return all();\n    }\n}\n", []int{4}},
		{"server header", "web/a.php", cvPHL,
			"<?php\n$role = $_SERVER['HTTP_X_ROLE'];\nif ($role !== 'user') {\n    show_panel();\n}\n", []int{3}},
		{"getallheaders", "web/a.php", cvPHL,
			"<?php\nif (getallheaders()['X-Role'] == 'admin') {\n    show_panel();\n}\n", []int{2}},
		{"laravel header", "app/Http/Controllers/A.php", cvPHL,
			"<?php\nclass A {\n    public function index(Request $request) {\n        $role = $request->header('X-Role');\n        if ($role == 'admin') {\n            return view('all');\n        }\n    }\n}\n", []int{5}},
		{"laravel cookie and query", "app/Http/Controllers/A.php", cvPHL,
			"<?php\nclass A {\n    public function index(Request $request) {\n        if ($request->cookie('role') === 'admin') {\n            return view('all');\n        }\n        if (request()->query('tier') === 'gold') {\n            return view('gold');\n        }\n    }\n}\n", []int{4, 7}},
		{"symfony headers get", "src/A.php", cvPHL,
			"<?php\nclass A {\n    public function index(Request $request) {\n        if ($request->headers->get('X-Role') === 'admin') {\n            return new Response('x');\n        }\n    }\n}\n", []int{4}},
		{"in_array literals", "web/a.php", cvPHL,
			"<?php\n$role = $_COOKIE['role'];\nif (in_array($role, ['admin', 'owner'], true)) {\n    show_panel();\n}\n", []int{3}},
		{"elseif", "web/a.php", cvPHL,
			"<?php\n$x = 1;\nif ($x) {\n} elseif ($_GET['access'] == 'all') {\n    show();\n}\n", []int{4}},
		{"switch", "web/a.php", cvPHL,
			"<?php\n$role = $_COOKIE['role'];\nswitch ($role) {\n    case 'admin':\n        show();\n        break;\n}\n", []int{3}},
		// negatives
		{"POST body", "web/a.php", cvPHL,
			"<?php\n$h = $_SERVER['HTTP_ACCEPT'];\n$role = $_POST['role'];\nif ($role == 'admin') {\n    show();\n}\n", nil},
		{"request input", "app/Http/Controllers/A.php", cvPHL,
			"<?php\nclass A {\n    public function store(Request $request) {\n        $h = $request->header('Accept');\n        if ($request->input('role') === 'admin') {\n            return 1;\n        }\n    }\n}\n", nil},
		{"session role", "web/a.php", cvPHL,
			"<?php\n$h = $_COOKIE['theme'];\nif ($_SESSION['role'] == 'admin') {\n    show();\n}\n", nil},
		{"auth user", "app/Http/Controllers/A.php", cvPHL,
			"<?php\nclass A {\n    public function index(Request $request) {\n        $h = $request->header('Accept');\n        if (auth()->user()->role === 'admin') {\n            return 1;\n        }\n    }\n}\n", nil},
		{"isset check", "web/a.php", cvPHL,
			"<?php\n$role = $_GET['role'];\nif (!isset($role) || $role === null) {\n    exit;\n}\n", nil},
		{"in_array identifier", "web/a.php", cvPHL,
			"<?php\n$role = $_GET['role'];\nif (in_array($role, ALL_ROLES)) {\n    ok();\n}\n", nil},
		{"query filter branch", "web/a.php", cvPHL,
			"<?php\n$role = $_GET['role'];\nif ($role == 'admin') {\n    $q->where('role', $role);\n}\n", nil},
		{"theme", "web/a.php", cvPHL,
			"<?php\nif ($_GET['theme'] == 'dark') {\n    dark();\n}\n", nil},
		{"tests dir", "tests/AuthTest.php", cvPHL,
			"<?php\nif ($_COOKIE['admin'] == '1') {\n    show_panel();\n}\n", nil},
	})
}

func TestClientValueRuby(t *testing.T) {
	runCVCases(t, []cvCase{
		{"cookie local", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def index\n    role = cookies[:role]\n    if role == \"admin\"\n      render json: all\n    end\n  end\nend\n", []int{4}},
		{"cookie in condition", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def update\n    if cookies[\"role\"] == \"admin\"\n      render json: all\n    end\n  end\nend\n", []int{3}},
		{"request headers", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def update\n    if request.headers[\"X-Role\"] == \"admin\"\n      render json: all\n    end\n  end\nend\n", []int{3}},
		{"env HTTP header", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def update\n    role = request.env[\"HTTP_X_ROLE\"]\n    return head :forbidden unless role == \"admin\"\n    render json: all\n  end\nend\n", []int{4}},
		{"params in a read action", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def show\n    if params[:role] == \"admin\"\n      render json: all\n    end\n  end\nend\n", []int{3}},
		{"ivar from params in index", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def index\n    @tier = params[:tier]\n    if @tier == \"gold\"\n      render json: all\n    end\n  end\nend\n", []int{4}},
		{"modifier if", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def update\n    role = cookies[:role]\n    render json: all if role == \"admin\"\n  end\nend\n", []int{4}},
		{"include? with %w", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def update\n    role = request.headers[\"X-Role\"]\n    if %w[admin owner].include?(role)\n      render json: all\n    end\n  end\nend\n", []int{4}},
		{"case when", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def update\n    role = cookies[:role]\n    case role\n    when \"admin\"\n      render json: all\n    else\n      head :forbidden\n    end\n  end\nend\n", []int{4}},
		{"eql? and downcase", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def update\n    role = cookies[:role].to_s\n    if role.downcase.eql?(\"admin\")\n      render json: all\n    end\n  end\nend\n", []int{4}},
		// negatives
		{"modifier if that only filters", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def update\n    role = cookies[:role]\n    scope = scope.where(role: role) if role == \"admin\"\n    render json: scope\n  end\nend\n", nil},
		{"signed cookie", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def update\n    h = request.headers[\"Accept\"]\n    if cookies.signed[:role] == \"admin\"\n      render json: all\n    end\n  end\nend\n", nil},
		{"encrypted cookie", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def update\n    h = request.headers[\"Accept\"]\n    role = cookies.encrypted[:role]\n    if role == \"admin\"\n      render json: all\n    end\n  end\nend\n", nil},
		{"params in a write action", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def create\n    if params[:role] == \"admin\"\n      render json: all\n    end\n  end\nend\n", nil},
		{"current_user", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def update\n    h = request.headers[\"Accept\"]\n    if current_user.role == \"admin\"\n      render json: all\n    end\n  end\nend\n", nil},
		{"session role", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def update\n    h = cookies[:theme]\n    if session[:role] == \"admin\"\n      render json: all\n    end\n  end\nend\n", nil},
		{"nil check", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def index\n    role = params[:role]\n    if role.nil? || role == nil\n      head :bad_request\n    end\n  end\nend\n", nil},
		{"membership in constant", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def index\n    role = params[:role]\n    if ROLES.include?(role)\n      render json: all\n    end\n  end\nend\n", nil},
		{"query filter branch", "app/controllers/a_controller.rb", cvRbL,
			"class AController < ApplicationController\n  def index\n    role = params[:role]\n    scope = User.all\n    if role == \"admin\"\n      scope = scope.where(role: role)\n    end\n    render json: scope\n  end\nend\n", nil},
		{"spec file", "spec/controllers/a_spec.rb", cvRbL,
			"describe A do\n  def index\n    if cookies[:role] == \"admin\"\n      x\n    end\n  end\nend\n", nil},
	})
}

// JavaScript's switch on a client value reads like the others.
func TestClientValueSwitchJS(t *testing.T) {
	runCVCases(t, []cvCase{
		{"switch case", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const role = req.headers['x-role'];\n  switch (role) {\n    case 'admin':\n      return res.send('x');\n  }\n});\n", []int{3}},
		{"switch on session role", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const h = req.headers['accept'];\n  switch (req.user.role) {\n    case 'admin':\n      return res.send('x');\n  }\n});\n", nil},
	})
}
