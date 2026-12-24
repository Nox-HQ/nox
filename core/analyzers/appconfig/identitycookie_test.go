package appconfig

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

func identityCookieLines(path, src string) []int {
	var out []int
	for _, f := range scanIdentityCookies(path, []byte(src)) {
		out = append(out, f.Location.StartLine)
	}
	return out
}

func javaIn(body string) string {
	return "class C {\n  void h(HttpServletResponse response, User user) {\n" + body + "\n  }\n}\n"
}

func TestIdentityCookieReported(t *testing.T) {
	for name, c := range map[string]struct{ path, src string }{
		"java base64 of id and role through locals": {"C.java", javaIn(`    String value = Base64.getUrlEncoder().withoutPadding()
        .encodeToString((co + "|" + user.getRole()).getBytes(StandardCharsets.UTF_8));
    response.addCookie(new Cookie("scope", value));`)},
		"java local named role": {"C.java", javaIn(`    String role = CurrentSession.get().getRole();
    String value = co + "|" + role;
    ResponseCookie c = ResponseCookie.from("cpDocScope", value).path("/").build();`)},
		"java two-step context": {"C.java", javaIn(`    String ctx = deskOfficer + "|" + deskRole;
    Cookie c = new Cookie("servicing_ctx", Base64.getUrlEncoder().encodeToString(ctx.getBytes()));`)},
		"java operator header": {"C.java", javaIn(`    Cookie cookie = new Cookie("hrp_operator", operator);`)},
		"java org and user": {"C.java", javaIn(`    String v = orgId + ":" + principal.userId();
    response.addCookie(new jakarta.servlet.http.Cookie("crm_ws", v));`)},
		"java builder value":                {"C.java", javaIn(`    var c = ResponseCookie.from("r").value(user.role().name()).build();`)},
		"java acting user":                  {"C.java", javaIn(`    response.addCookie(new Cookie("ws", actor.getId() + "|" + workspace));`)},
		"java file with a long line":        {"C.java", javaIn(`    response.addCookie(new Cookie("ws", user.getRole()));` + "\n    log(" + strings.Repeat("a, ", 500) + "a);")},
		"python plain json":                 {"s.py", "import json\n\ndef h(response, user):\n    v = json.dumps({'id': user.id})\n    response.set_cookie('u', v)\n"},
		"python imported dumps":             {"s.py", "from json import dumps\n\ndef h(response, user):\n    response.set_cookie('u', dumps({'id': user.id}))\n"},
		"python encoding named":             {"s.py", "def h(response, user):\n    response.set_cookie('u', user.role.encode('utf-8'))\n"},
		"java encoder local":                {"C.java", javaIn("    var enc = Base64.getEncoder();\n    response.addCookie(new Cookie(\"ws\", enc.encodeToString(user.getRole().getBytes())));")},
		"java mapper field":                 {"C.java", "class C {\n  private final ObjectMapper objectMapper;\n  void h(User user) {\n    response.addCookie(new Cookie(\"ws\", objectMapper.writeValueAsString(user)));\n  }\n}\n"},
		"csharp json":                       {"A.cs", "class A {\n  void H() {\n    Response.Cookies.Append(\"ws\", JsonSerializer.Serialize(user));\n  }\n}\n"},
		"unsigned options variable":         {"a.js", "const opts = { httpOnly: true };\nfunction f(req, res) {\n  res.cookie('role', user.role, opts);\n}\n"},
		"unknown options variable":          {"a.js", "function f(req, res) {\n  res.cookie('role', user.role, opts);\n}\n"},
		"another function's signed options": {"a.js", "function g(res) {\n  const opts = { signed: true };\n  res.cookie('a', b, opts);\n}\nfunction f(req, res) {\n  const opts = { httpOnly: true };\n  res.cookie('role', user.role, opts);\n}\n"},
		"php serialize":                     {"a.php", "<?php\nfunction h($user) {\n  setcookie('u', serialize($user->role));\n}\n"},
		"scala new":                         {"A.scala", "object A {\n  def h = response.addCookie(new Cookie(\"role\", user.role))\n}\n"},
		"js object over lines":              {"a.ts", "function h(res) {\n  const v = JSON.stringify({\n    id: user.id,\n    role: user.role\n  })\n  res.cookie('ws', v)\n}\n"},
		"js role or nothing":                {"a.ts", "function h(res) {\n  res.cookie('ws', role ? role : 'none');\n}\n"},
		"kotlin joined list":                {"C.kt", "fun h(r: Resp) {\n  val v = listOf(\n    user.id,\n    user.role\n  ).joinToString(\"|\")\n  r.addCookie(Cookie(\"ws\", v))\n}\n"},
		"jax-rs":                            {"C.java", javaIn(`    NewCookie c = new NewCookie("view", patientId + "|" + role);`)},
		"jax-rs builder":                    {"C.java", javaIn(`    NewCookie c = new NewCookie.Builder("view").value(user.getRole()).build();`)},
		"kotlin template":                   {"C.kt", "fun h(response: HttpServletResponse) {\n  val v = \"${user.id}|$role\"\n  response.addCookie(Cookie(\"ws\", v))\n}\n"},
		"ktor":                              {"C.kt", "fun h() {\n  call.response.cookies.append(\"role\", user.role)\n}\n"},
		"python json base64":                {"s.py", "def create(response, username):\n    session = base64.b64encode(json.dumps({'username': username}).encode())\n    response.set_cookie('vulpy_session', session)\n"},
		"python keywords":                   {"s.py", "def create(response, user):\n    response.set_cookie(key='r', value=f\"{user.id}:{user.role}\", httponly=True)\n"},
		"express object":                    {"a.ts", "app.post('/x', (req, res) => {\n  res.cookie('ctx', JSON.stringify({ userId: user.id, role: user.role }), { httpOnly: true });\n});\n"},
		"express whole user":                {"a.js", "app.post('/x', (req, res) => {\n  res.cookie('ctx', JSON.stringify(user));\n});\n"},
		"next options object":               {"a.ts", "export async function POST() {\n  cookies().set({ name: 'role', value: user.role, httpOnly: true });\n}\n"},
		"next store":                        {"a.ts", "export async function POST() {\n  const store = await cookies();\n  store.set('user_role', role);\n}\n"},
		"js template":                       {"a.ts", "function h(res) {\n  const v = Buffer.from(`${orgId}|${user.role}`).toString('base64');\n  res.cookie('ws', v);\n}\n"},
		"hono":                              {"a.ts", "import { setCookie } from 'hono/cookie';\napp.get('/', (c) => {\n  setCookie(c, 'role', user.role, { httpOnly: true });\n});\n"},
		"set-cookie header":                 {"a.js", "function h(res) {\n  res.setHeader('Set-Cookie', `role=${user.role}; Path=/; HttpOnly`);\n}\n"},
		"go literal":                        {"a.go", "package a\nfunc h(w http.ResponseWriter) {\n\tv := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(\"%s|%s\", orgID, user.Role)))\n\thttp.SetCookie(w, &http.Cookie{Name: \"ws\", Value: v})\n}\n"},
		"gin":                               {"a.go", "package a\nfunc h(c *gin.Context) {\n\tc.SetCookie(\"role\", user.Role, 3600, \"/\", \"\", true, true)\n}\n"},
		"csharp interpolation":              {"A.cs", "class A {\n  void H() {\n    var v = Convert.ToBase64String(Encoding.UTF8.GetBytes($\"{user.Id}|{user.Role}\"));\n    Response.Cookies.Append(\"ws\", v);\n  }\n}\n"},
		"php":                               {"a.php", "<?php\nfunction h($user) {\n  $v = base64_encode(json_encode(['role' => $user->role]));\n  setcookie('ws', $v);\n}\n"},
		"php quoted":                        {"a.php", "<?php\nfunction h($id, $role) {\n  setcookie('ws', \"$id|$role\");\n}\n"},
		"rails":                             {"a.rb", "def create\n  cookies[:role] = user.role\nend\n"},
		"rails hash":                        {"a.rb", "def create\n  cookies.permanent[:ws] = { value: \"#{user.id}|#{user.role}\", httponly: true }\nend\n"},
		"scala":                             {"A.scala", "object A {\n  def h = Ok.withCookies(Cookie(\"role\", user.role))\n}\n"},
		"rust":                              {"a.rs", "fn h(jar: CookieJar) {\n    let v = format!(\"{}|{}\", org_id, user.role);\n    jar.add(Cookie::new(\"ws\", v));\n}\n"},
		"rust inline format":                {"a.rs", "fn h(jar: CookieJar) {\n    let v = format!(\"{org_id}|{role}\");\n    jar.add(Cookie::build((\"ws\", v)));\n}\n"},
		"swift vapor":                       {"a.swift", "func h() {\n  response.cookies[\"role\"] = HTTPCookies.Value(string: user.role)\n}\n"},
	} {
		if got := identityCookieLines(c.path, c.src); len(got) != 1 {
			t.Errorf("%s: lines %v, want one finding\n%s", name, got, c.src)
		}
	}
}

func TestIdentityCookieNotReported(t *testing.T) {
	for name, c := range map[string]struct{ path, src string }{
		"opaque reference": {"C.java", javaIn(`    String ref = store.open(user.getRole());
    response.addCookie(new Cookie("desk", ref));`)},
		"signed inline": {"C.java", javaIn(`    response.addCookie(new Cookie("ws", signer.sign(userId + "|" + role)));`)},
		"signed through local": {"C.java", javaIn(`    String v = seal(userId + "|" + role);
    response.addCookie(new Cookie("ws", v));`)},
		"signature appended": {"C.java", javaIn(`    String body = userId + "|" + role;
    response.addCookie(new Cookie("ws", body + "." + hmac(body)));`)},
		"role local is signed": {"C.java", javaIn(`    String role = signer.sign(user.getRole());
    response.addCookie(new Cookie("ws", role));`)},
		"token":                   {"C.java", javaIn(`    response.addCookie(new Cookie("access", loginResponse.getToken()));`)},
		"preference":              {"C.java", javaIn(`    response.addCookie(new Cookie("theme", user.getTheme()));`)},
		"cleared":                 {"C.java", javaIn(`    response.addCookie(new Cookie("role", ""));`)},
		"constant":                {"C.java", javaIn(`    response.addCookie(new Cookie("role", "guest"));`)},
		"local of another method": {"C.java", "class C {\n  void a() {\n    String v = user.getRole();\n  }\n  void b(String v) {\n    response.addCookie(new Cookie(\"x\", v));\n  }\n}\n"},
		"last assignment wins": {"C.java", javaIn(`    String v = user.getRole();
    v = theme;
    response.addCookie(new Cookie("x", v));`)},
		"organisation alone":              {"C.java", javaIn(`    response.addCookie(new Cookie("current_org", String.valueOf(orgId)));`)},
		"remembered user name":            {"C.java", javaIn(`    response.addCookie(new Cookie("remember_username", username));`)},
		"in a comment":                    {"C.java", javaIn(`    // new Cookie("role", user.getRole())`)},
		"in a test":                       {"src/test/java/CTest.java", javaIn(`    request.addCookie(new Cookie("role", user.getRole()));`)},
		"express signed option":           {"a.js", "function h(res) {\n  res.cookie('role', user.role, { signed: true });\n}\n"},
		"jwt encode":                      {"s.py", "def h(response, user):\n    response.set_cookie('s', jwt.encode({'role': user.role}, KEY))\n"},
		"itsdangerous":                    {"s.py", "def h(response, user):\n    response.set_cookie('s', serializer.dumps({'role': user.role}))\n"},
		"python def":                      {"s.py", "def set_cookie(name, role):\n    pass\n"},
		"python other function":           {"s.py", "def a(user):\n    v = user.role\n\ndef b(response, v):\n    response.set_cookie('x', v)\n"},
		"assignment is no sign":           {"a.js", "function h(res) {\n  res.cookie('layout', assignment.layout);\n}\n"},
		"oauth client id":                 {"a.js", "function h(res) {\n  res.cookie('cid', clientId);\n}\n"},
		"rails signed":                    {"a.rb", "def create\n  cookies.signed[:role] = user.role\nend\n"},
		"rails encrypted":                 {"a.rb", "def create\n  cookies.permanent.encrypted[:role] = user.role\nend\n"},
		"rust private jar":                {"a.rs", "fn h(jar: PrivateCookieJar) {\n    jar.add(Cookie::new(\"role\", user.role));\n}\n"},
		"go request cookie":               {"a.go", "package a\nfunc h(req *http.Request) {\n\treq.AddCookie(&http.Cookie{Name: \"role\", Value: user.Role})\n}\n"},
		"itsdangerous local":              {"s.py", "def login():\n    s = URLSafeSerializer(app.secret_key)\n    v = s.dumps({'id': user.id})\n    resp.set_cookie('u', v)\n"},
		"itsdangerous module level":       {"s.py", "s = URLSafeSerializer(app.config['K'])\n\ndef login():\n    resp.set_cookie('u', s.dumps({'id': user.id}))\n"},
		"itsdangerous attribute":          {"s.py", "class A:\n    def __init__(self):\n        self.box = Fernet(KEY)\n\n    def login(self):\n        resp.set_cookie('u', self.box.encode(user.role))\n"},
		"receiver not placed":             {"s.py", "def login(box):\n    resp.set_cookie('u', box.dumps({'id': user.id}))\n"},
		"bare encode helper":              {"a.js", "function f(res) {\n  res.cookie('u', encode(user.role));\n}\n"},
		"identity local dumped by signer": {"s.py", "def login():\n    s = TimestampSigner(KEY)\n    role = s.dumps(user.role)\n    resp.set_cookie('u', role)\n"},
		"jose encoder":                    {"C.java", javaIn("    var enc = new NimbusJwtEncoder(jwks);\n    response.addCookie(new Cookie(\"ws\", enc.encode(user.getRole())));")},
		"gorilla securecookie":            {"a.go", "package a\nvar sc = securecookie.New(k, nil)\nfunc h(w http.ResponseWriter) {\n\tv, _ := sc.Encode(\"ws\", user.Role)\n\thttp.SetCookie(w, &http.Cookie{Name: \"ws\", Value: v})\n}\n"},
		"looked up by identity":           {"C.java", javaIn("    response.addCookie(new Cookie(\"ws\", refs.get(user.getId())));")},
		"signed options, module level":    {"a.js", "const opts = { signed: true, httpOnly: true };\nfunction f(req, res) {\n  res.cookie('role', user.role, opts);\n}\n"},
		"signed options, same function":   {"a.ts", "function f(req, res) {\n  const opts: CookieOptions = {\n    httpOnly: true,\n    signed: true,\n  };\n  res.cookie('role', user.role, opts);\n}\n"},
		"signed options, spread":          {"a.js", "const base = { signed: true };\nfunction f(req, res) {\n  res.cookie('role', user.role, { ...base, maxAge: 5 });\n}\n"},
		"compared, not assigned":          {"s.py", "def login(box):\n    resp.set_cookie('u', box.dumps(user.role))\n\ndef other(box):\n    return box == json\n"},
		"constant json":                   {"a.js", "function h(res) {\n  res.cookie('ws', '{\"role\": \"guest\"}');\n}\n"},
		"constant object":                 {"a.js", "function h(res) {\n  res.cookie('ws', JSON.stringify({ role: 'guest', theme: theme }));\n}\n"},
		"constant dict":                   {"s.py", "def h(response):\n    response.set_cookie('ws', json.dumps({'role': 'guest'}))\n"},
		"outgoing cookie header":          {"a.js", "function h() {\n  return fetch(u, { headers: { Cookie: `role=${user.role}; theme=dark` } });\n}\n"},
		"minified script":                 {"a.js", "function h(res) { res.cookie('role', user.role); }" + strings.Repeat(" f(a);", 300) + "\n"},
		"koa signs":                       {"a.js", "const Koa = require('koa');\nfunction h(ctx) {\n  ctx.cookies.set('role', user.role);\n}\n"},
		"role service":                    {"a.js", "function h(res) {\n  res.cookie('c', roleColor);\n}\n"},
		"browser cookie":                  {"a.js", "function h() {\n  document.cookie = `role=${user.role}; path=/`;\n}\n"},
		"property of the same name":       {"C.java", javaIn("    this.v = user.getRole();\n    response.addCookie(new Cookie(\"x\", v));")},
		"comparison":                      {"C.java", javaIn("    if (v == user.getRole()) { return; }\n    response.addCookie(new Cookie(\"x\", v));")},
		"adonis signs":                    {"a.ts", "import type { HttpContext } from '@adonisjs/core/http'\nfunction h({ response }: HttpContext) {\n  response.cookie('role', user.role)\n}\n"},
	} {
		if got := identityCookieLines(c.path, c.src); len(got) != 0 {
			t.Errorf("%s: lines %v, want none\n%s", name, got, c.src)
		}
	}
}

func TestIdentityCookieReachesFiles(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"src/C.java": javaIn(`    response.addCookie(new Cookie("role", user.getRole()));`),
		"a.php":      "<?php\nsetcookie('role', $user->role);\n",
		"a.rs":       "fn h(jar: CookieJar) {\n    jar.add(Cookie::new(\"role\", user.role));\n}\n",
		"A.scala":    "object A {\n  def h = Ok.withCookies(Cookie(\"role\", user.role))\n}\n",
		"a.swift":    "func h() {\n  response.cookies[\"role\"] = .init(string: user.role)\n}\n",
	}
	var arts []discovery.Artifact
	for p, c := range files {
		abs := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
		arts = append(arts, discovery.Artifact{Path: p, AbsPath: abs})
	}
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range fs.Findings() {
		if f.RuleID == RuleIdentityCookie {
			got[f.Location.FilePath]++
			if f.Metadata["cwe"] != "CWE-565" {
				t.Errorf("cwe = %q", f.Metadata["cwe"])
			}
		}
	}
	for p := range files {
		if got[p] != 1 {
			t.Errorf("%s: %d findings, want 1", p, got[p])
		}
	}
	if r, ok := NewAnalyzer().Rules().ByID(RuleIdentityCookie); !ok || r.Remediation == "" {
		t.Error("APPCFG-015 is not registered")
	}
}

// The rule reads a bounded amount around each cookie, so its work grows with
// the file and not with its square, on many lines and on one. The work is
// counted, not timed: on a slow runner the clock said otherwise (#1426). The
// second limit sees what the first cannot, because only so many cookies are read
// per file: work repeated for each of them.
//
// It is not parallel: workcount counts for the whole process.
func TestIdentityCookieWork(t *testing.T) {
	for name, unit := range map[string]string{
		"writes":           "response.addCookie(new Cookie(\"ws\", value));\n",
		"one line":         "response.addCookie(new Cookie(\"ws\", value)); ",
		"assignments":      "value = value + a + b; response.addCookie(new Cookie(\"ws\", value));\n",
		"unclosed":         "response.addCookie(new Cookie(\"ws\", (value;\n",
		"unplaced verbs":   "v = " + strings.Repeat("json.dumps(a) + ", 80) + "b; response.addCookie(new Cookie(\"ws\", v));\n",
		"distinct owners":  "s1 = Base64.x(s2); s2 = Base64.y(s1); response.addCookie(new Cookie(\"ws\", s1.encode(s2.encode(role + s1.encode(s2)))));\n",
		"nested receivers": "new Cookie(\"ws\", " + strings.Repeat("a(b).", 300) + "encode(c));\n",
		"open braces":      "{ v = w; new Cookie(\"ws\", v);\n",
		"no end in sight":  "v = a + b\nnew Cookie(\"ws\", v)\n",
		"one field, often": "{ s = Json.x(a); } new Cookie(\"ws\", s.encode(role));\n",
	} {
		t.Run(name, func(t *testing.T) {
			work := func(size int) int64 {
				src := []byte("class C {\n" + strings.Repeat(unit, size/len(unit)))
				stop := workcount.Start()
				identityCookies(lexctx.LangJava, src)
				return stop()[workcount.CookieScan]
			}
			small, large := work(25_000), work(100_000)
			if small == 0 || large > 5*small || small > 50*25_000 {
				t.Errorf("%d bytes read for 25 KB and %d for 100 KB", small, large)
			}
		})
	}
}
