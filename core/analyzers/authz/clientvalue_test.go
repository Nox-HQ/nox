package authz

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

func cvLines(path string, lang lexctx.Lang, src string) []int {
	var got []int
	for _, f := range scanClientValue(path, lang, []byte(src)) {
		got = append(got, f.Location.StartLine)
	}
	return got
}

type cvCase struct {
	name, path string
	lang       lexctx.Lang
	src        string
	want       []int
}

var (
	cvJSL   = lexctx.LangJavaScript
	cvPyL   = lexctx.LangPython
	cvJavaL = lexctx.LangJava
)

// A role-like value read from a header, a cookie or the query string and
// compared with a literal is an access decision any caller can set.
func TestClientValueDecisionIsReported(t *testing.T) {
	for _, c := range []cvCase{
		{"django badge from cookie or header", "ops/views.py", cvPyL,
			"def ops(request):\n    badge = request.COOKIES.get(\"ops_badge\") or request.headers.get(\"x-ops-badge\", \"\")\n    if badge == \"lead\":\n        return JsonResponse({\"lane\": \"elevated\"})\n    return JsonResponse({})\n", []int{3}},
		{"fastapi badge", "app/main.py", cvPyL,
			"@app.get('/ops')\nasync def ops(request: Request):\n    badge = request.cookies.get(\"ops_badge\") or request.headers.get(\"x-ops-badge\", \"\")\n    if badge == \"lead\":\n        return {\"lane\": \"elevated\"}\n", []int{4}},
		{"fastapi Header parameter", "app/main.py", cvPyL,
			"@app.get('/ops')\nasync def ops(x_role: str = Header(None)):\n    if x_role == 'admin':\n        return {'ok': 1}\n", []int{3}},
		{"django cookie admin is 1", "shop/views.py", cvPyL,
			"def panel(request):\n    if request.COOKIES.get('admin') == \"1\":\n        return render(request, 'panel.html')\n", []int{2}},
		{"django query action admin", "shop/views.py", cvPyL,
			"def panel(request):\n    if request.GET.get('action') == 'admin':\n        return render(request, 'panel.html')\n", []int{2}},
		{"django META header", "shop/views.py", cvPyL,
			"def panel(request):\n    if request.META['HTTP_X_USER_ROLE'] != 'user':\n        return render(request, 'panel.html')\n", []int{2}},
		{"flask args in list", "shop/app.py", cvPyL,
			"def panel():\n    role = request.args.get('role')\n    if role in ('admin', 'owner'):\n        return 'ok'\n", []int{3}},
		{"ts header local with or", "src/partner.ts", cvJSL,
			"router.get('/p', async (req: Request, res: Response) => {\n  const partnerRole = req.headers['x-partner-role'];\n  const staff = await load(req);\n  if (partnerRole == \"admin\" || staff.role == \"admin\") {\n    return res.json(all);\n  }\n  res.sendStatus(403);\n});\n", []int{4}},
		{"ts query cast", "src/ops.ts", cvJSL,
			"export async function handler(req: Request, res: Response) {\n  const requestedRole = req.query.role as string;\n  const result = await check(req);\n  if (requestedRole === 'ops_admin' && result.access) {\n    return res.json(data);\n  }\n}\n", []int{4}},
		{"ts req.header tier", "src/vendor.ts", cvJSL,
			"app.get('/v', (req, res) => {\n  const tier = req.header('x-vendor-tier');\n  if (tier === \"trusted_partner\") {\n    return res.json(rates);\n  }\n});\n", []int{3}},
		{"js source in the condition", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  if (req.headers['x-admin'] === 'true') {\n    return res.send('secret');\n  }\n});\n", []int{2}},
		{"js header dot access", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  if (req.headers.role !== 'user') {\n    return res.send('secret');\n  }\n});\n", []int{2}},
		{"js cookie", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  if (req.cookies.role === 'admin') {\n    return res.send('secret');\n  }\n});\n", []int{2}},
		{"js destructured query", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const { role } = req.query;\n  if (role === 'admin') {\n    return res.send('secret');\n  }\n});\n", []int{3}},
		{"js one alias", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const raw = req.headers['x-user-role'];\n  const r = raw.toLowerCase();\n  if (r === 'admin') {\n    return res.send('secret');\n  }\n});\n", []int{4}},
		{"js ternary", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const data = req.cookies.role === 'admin' ? full : partial;\n  res.json(data);\n});\n", []int{2}},
		{"next headers()", "app/api/route.ts", cvJSL,
			"export async function GET(request: Request) {\n  const role = request.headers.get('x-role');\n  if (role === 'admin') {\n    return Response.json(all);\n  }\n}\n", []int{3}},
		{"next searchParams", "app/api/route.ts", cvJSL,
			"export async function GET(request: Request) {\n  const url = new URL(request.url);\n  if (url.searchParams.get('admin') === 'true') {\n    return Response.json(all);\n  }\n}\n", []int{3}},
		{"nest Headers param", "src/a.controller.ts", cvJSL,
			"@Controller('a')\nexport class A {\n  @Get()\n  list(@Headers('x-role') role: string) {\n    if (role === 'admin') {\n      return this.all();\n    }\n  }\n}\n", []int{5}},
		{"js literal array includes", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const role = req.headers['x-role'];\n  if (['admin', 'owner'].includes(role)) {\n    return res.send('x');\n  }\n});\n", []int{3}},
		{"java getHeader equals", "src/A.java", cvJavaL,
			"class A {\n  String get(HttpServletRequest request) {\n    String role = request.getHeader(\"X-Role\");\n    if (\"admin\".equals(role)) {\n      return all();\n    }\n    return none();\n  }\n}\n", []int{4}},
		{"java getHeader in condition", "src/A.java", cvJavaL,
			"class A {\n  String get(HttpServletRequest request) {\n    if (request.getHeader(\"X-Role\").equals(\"admin\")) {\n      return all();\n    }\n    return none();\n  }\n}\n", []int{3}},
		{"spring cookie, literal decides", "src/T.java", cvJavaL,
			"class T {\n  @GetMapping(\"/transfer\")\n  String transfer(@CookieValue(\"plc_transfer_profile\") String profile, Model m) {\n    if (\"executive\".equals(profile)) {\n      return \"fast\";\n    }\n    return \"slow\";\n  }\n}\n", []int{4}},
		{"spring RequestHeader", "src/T.java", cvJavaL,
			"class T {\n  @PostMapping(\"/x\")\n  String x(@RequestHeader(\"X-Access-Level\") String level) {\n    if (level.equals(\"admin\")) {\n      return \"a\";\n    }\n    return \"b\";\n  }\n}\n", []int{4}},
		{"spring RequestParam on GET", "src/T.java", cvJavaL,
			"class T {\n  @GetMapping(\"/x\")\n  String x(@RequestParam(\"role\") String role) {\n    if (role.equals(\"admin\")) {\n      return \"a\";\n    }\n    return \"b\";\n  }\n}\n", []int{4}},
		{"get call: the header name, not get, is the key", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const v = req.headers.get('x-role');\n  if (v === 'zzz') {\n    return res.send('x');\n  }\n});\n", []int{3}},
		{"one finding per line", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  if (req.headers['x-role'] === 'admin' || req.headers['x-role'] === 'owner') {\n    return res.send('x');\n  }\n});\n", []int{2}},
	} {
		if got := cvLines(c.path, c.lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

// Counterexamples: the value is server-side, the request body, a null or
// membership check, a query filter, not a role, or the file is not production
// code.
func TestClientValueCounterexamples(t *testing.T) {
	for _, c := range []cvCase{
		{"body subscript", "src/a.js", cvJSL,
			"app.post('/invite', (req, res) => {\n  const h = req.headers['accept'];\n  const role = req.body['role'];\n  if (role === 'admin') {\n    return res.send('x');\n  }\n});\n", nil},
		{"a call that only takes the header as an argument", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const x = lookup(req.headers['x-role']);\n  if (x === 'zzz') {\n    return res.send('x');\n  }\n});\n", nil},
		{"boolean assignment is not a branch", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const ok = req.query.role === 'admin' && cfg?.on;\n  res.send(ok);\n});\n", nil},
		{"typeof on a role", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const role = req.query.role;\n  if (typeof role === 'object') {\n    return res.send('x');\n  }\n});\n", nil},
		{"session role", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  if (req.user.role === 'admin') {\n    return res.send('x');\n  }\n});\n", nil},
		{"django user", "shop/views.py", cvPyL,
			"def v(request):\n    if request.user.is_staff == 'admin':\n        return ok()\n", nil},
		{"session dict", "shop/views.py", cvPyL,
			"def v(request):\n    role = request.session['role']\n    if role == 'admin':\n        return ok()\n", nil},
		{"body role", "src/a.js", cvJSL,
			"app.post('/invite', (req, res) => {\n  const h = req.headers['accept'];\n  const role = req.body.role;\n  if (role === 'admin') {\n    return res.send('x');\n  }\n});\n", nil},
		{"django POST role", "shop/views.py", cvPyL,
			"def v(request):\n    role = request.POST.get('role')\n    if role == 'admin':\n        return ok()\n", nil},
		{"fastapi json body", "app/main.py", cvPyL,
			"async def v(request: Request):\n    body = await request.json()\n    role = body.get('role')\n    if role == 'admin':\n        return ok()\n", nil},
		{"verified token claims", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const claims = jwt.verify(req.headers.authorization.split(' ')[1], key);\n  if (claims.role === 'admin') {\n    return res.send('x');\n  }\n});\n", nil},
		{"null check", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const role = req.headers['x-role'];\n  if (!role) {\n    return res.sendStatus(400);\n  }\n  if (role == null) { return; }\n});\n", nil},
		{"typeof check", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const role = req.query.role;\n  if (typeof role === 'string') {\n    return res.send('x');\n  }\n});\n", nil},
		{"membership in an identifier", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const role = req.query.role;\n  if (ALL_ROLES.includes(role)) {\n    return res.send('x');\n  }\n});\n", nil},
		{"python membership in choices", "shop/views.py", cvPyL,
			"def v(request):\n    role = request.GET.get('role')\n    if role in Role.values:\n        return ok()\n", nil},
		{"not in rejects malformed", "shop/views.py", cvPyL,
			"def v(request):\n    role = request.GET.get('role')\n    if role not in ('admin', 'user'):\n        return HttpResponseBadRequest('invalid role')\n", nil},
		{"query filter branch js", "src/a.js", cvJSL,
			"app.get('/a', async (req, res) => {\n  const role = req.query.role;\n  const where = {};\n  if (role === 'admin') {\n    where.role = role;\n  }\n  res.json(await db.find(where));\n});\n", nil},
		{"query filter branch python", "shop/views.py", cvPyL,
			"def v(request):\n    role = request.GET.get('role')\n    qs = User.objects.all()\n    if role == 'admin':\n        qs = qs.filter(role=role)\n    return list_users(qs)\n", nil},
		{"non-role query", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  if (req.query.sort === 'asc') {\n    return res.send('x');\n  }\n  const format = req.query.format;\n  if (format == 'json') { return res.json({}); }\n});\n", nil},
		{"theme cookie", "shop/views.py", cvPyL,
			"def v(request):\n    if request.COOKIES.get('theme') == 'dark':\n        return render(request, 'dark.html')\n", nil},
		{"Accept header", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  if (req.headers['accept'] === 'admin') {\n    return res.send('x');\n  }\n  if (req.header('content-type') == 'application/json') { return; }\n});\n", nil},
		{"authorization bearer", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const auth = req.headers.authorization;\n  if (auth.startsWith('Bearer ')) {\n    return res.send('x');\n  }\n});\n", nil},
		{"csrf token comparison", "src/a.js", cvJSL,
			"app.post('/a', (req, res) => {\n  if (req.headers['x-csrf-token'] === 'admin') {\n    return res.send('x');\n  }\n});\n", nil},
		{"role from a lookup by id", "src/a.js", cvJSL,
			"app.get('/a', async (req, res) => {\n  const user = await User.findById(req.session.userId);\n  if (user.role === 'admin') {\n    return res.send('x');\n  }\n});\n", nil},
		{"role-like local in another function", "src/a.js", cvJSL,
			"function a(req) {\n  const role = req.headers['x-role'];\n  return role;\n}\nfunction b(role) {\n  if (role === 'admin') {\n    return 1;\n  }\n}\n", nil},
		{"role in a string", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const role = req.headers['x-role'];\n  if (flag === \"role === 'admin'\") {\n    return res.send(role);\n  }\n});\n", nil},
		{"role in a comment", "src/a.js", cvJSL,
			"app.get('/a', (req, res) => {\n  const role = req.headers['x-role'];\n  // if (role === 'admin') {\n  res.send(role);\n});\n", nil},
		{"spring RequestParam on POST", "src/T.java", cvJavaL,
			"class T {\n  @PostMapping(\"/x\")\n  String x(@RequestParam(\"role\") String role) {\n    if (role.equals(\"admin\")) {\n      return \"a\";\n    }\n    return \"b\";\n  }\n}\n", nil},
		{"spring session attribute", "src/T.java", cvJavaL,
			"class T {\n  String x(HttpSession session) {\n    String role = (String) session.getAttribute(\"role\");\n    if (\"admin\".equals(role)) {\n      return \"a\";\n    }\n    return \"b\";\n  }\n}\n", nil},
	} {
		if got := cvLines(c.path, c.lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

func TestClientValueSkipsNonProductionPaths(t *testing.T) {
	src := "app.get('/a', (req, res) => {\n  if (req.headers['x-role'] === 'admin') {\n    return res.send('x');\n  }\n});\n"
	for _, p := range []string{"src/a.test.js", "test/a.js", "src/a.spec.ts", "tests/a.js", "examples/a.js", "docs/a.js",
		"src/seed.js", "fixtures/a.js", "src/mock-server.js", "node_modules/x/a.js", "vendor/a.js", "public/a.min.js", "src/__mocks__/a.js"} {
		if got := cvLines(p, cvJSL, src); got != nil {
			t.Errorf("%s: reported %v", p, got)
		}
	}
	if got := cvLines("src/a.js", cvJSL, src); !slices.Equal(got, []int{2}) {
		t.Errorf("control: %v", got)
	}
}

func TestClientValueFindingFields(t *testing.T) {
	src := "def v(request):\n    badge = request.COOKIES.get('ops_badge')\n    if badge == 'lead':\n        return ok()\n"
	fs := scanClientValue("v.py", cvPyL, []byte(src))
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1", len(fs))
	}
	f := fs[0]
	if f.RuleID != ClientValueRuleID || f.Metadata["cwe"] != "CWE-807" || f.Metadata["source"] != "cookie" || f.Metadata["name"] != "ops_badge" {
		t.Errorf("finding = %+v", f)
	}
	if strings.Contains(f.Message, "lead") || f.Severity != findings.SeverityHigh || f.Confidence != findings.ConfidenceMedium {
		t.Errorf("message or severity: %+v", f)
	}
}

// The rule is default-on and reaches a scan through the analyzer, for every
// language it reads.
func TestClientValueRunsInAScan(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"views.py":   "def v(request):\n    if request.COOKIES.get('admin') == '1':\n        return ok()\n",
		"route.js":   "app.get('/a', (req, res) => {\n  if (req.headers['x-role'] === 'admin') {\n    return res.send('x');\n  }\n});\n",
		"T.java":     "class T {\n  String x(HttpServletRequest request) {\n    if (\"admin\".equals(request.getHeader(\"X-Role\"))) {\n      return \"a\";\n    }\n    return \"b\";\n  }\n}\n",
		"h.go":       "package h\n\nfunc A(w http.ResponseWriter, r *http.Request) {\n\tif r.Header.Get(\"X-Role\") == \"admin\" {\n\t\tfmt.Fprint(w, x)\n\t}\n}\n",
		"A.cs":       "class A : Controller {\n  public IActionResult Get() {\n    if (Request.Cookies[\"role\"] == \"admin\") {\n      return Ok(all);\n    }\n    return Forbid();\n  }\n}\n",
		"a.php":      "<?php\nif ($_COOKIE['admin'] == '1') {\n    show();\n}\n",
		"a.rb":       "class A < ApplicationController\n  def update\n    if cookies[:role] == \"admin\"\n      render json: all\n    end\n  end\nend\n",
		"T.kt":       "class T {\n  @GetMapping(\"/x\")\n  fun x(@RequestHeader(\"X-Role\") role: String): String {\n    if (role == \"admin\") {\n      return \"a\"\n    }\n    return \"b\"\n  }\n}\n",
		"clean_a.js": "app.get('/a', (req, res) => {\n  if (req.user.role === 'admin') {\n    return res.send('x');\n  }\n});\n",
	}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, f := range scanRoot(t, dir, false) {
		if f.RuleID == ClientValueRuleID {
			got = append(got, f.Location.FilePath)
		}
	}
	sort.Strings(got)
	if want := []string{"A.cs", "T.java", "T.kt", "a.php", "a.rb", "h.go", "route.js", "views.py"}; !slices.Equal(got, want) {
		t.Errorf("files = %v, want %v", got, want)
	}
}
