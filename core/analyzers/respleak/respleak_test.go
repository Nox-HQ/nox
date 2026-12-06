package respleak

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func lines(path string, lang lexctx.Lang, src string) []int {
	var out []int
	for _, f := range ScanFile(path, lang, []byte(src)) {
		out = append(out, f.Location.StartLine)
	}
	return out
}

func TestScanFile(t *testing.T) {
	cases := []struct {
		name string
		path string
		lang lexctx.Lang
		src  string
		want []int
	}{
		// ---- JavaScript / TypeScript
		{"express stored secret read back", "routes/webhooks.ts", lexctx.LangJavaScript, `
router.get('/webhooks/:id', async (req, res) => {
  const w = await repo.find(req.params.id);
  res.json({ id: w.id, url: w.url, signingSecret: w.signingSecret });
});`, []int{4}},
		{"fastify forgot-password returns reset token", "routes/auth.ts", lexctx.LangJavaScript, `
fastify.post('/forgot', async (request, reply) => {
  const resetToken = crypto.randomBytes(32).toString('hex');
  return {
    message: 'If an account exists, a link was sent.',
    resetToken: resetToken,
  };
});`, []int{6}},
		{"nest service returns reset token in response-shaped object", "auth/auth.service.ts", lexctx.LangJavaScript, `
export class AuthService {
  async forgotPassword(email: string) {
    const token = randomUUID();
    return {
      message: 'If an account with that email exists, a reset link has been sent.',
      resetToken: token,
    };
  }
}`, []int{7}},
		{"service return without response shape is not a response", "auth/tokens.ts", lexctx.LangJavaScript, `
export function mintReset() {
  const t = randomUUID();
  return { resetToken: t, expiresAt: Date.now() + 3600 };
}`, nil},
		{"shorthand verifier", "routes/otp.ts", lexctx.LangJavaScript, `
app.post('/otp', (req, res) => {
  const otp = gen();
  res.status(200).json({ sent: true, otp });
});`, []int{4}},
		{"creation returns a fresh key once", "routes/keys.ts", lexctx.LangJavaScript, `
app.post('/api-keys', async (req, res) => {
  const raw = randomBytes(24).toString('hex');
  res.status(201).json({ id: key.id, apiKey: raw });
});`, nil},
		{"masked and boolean reads", "routes/webhooks.ts", lexctx.LangJavaScript, `
app.get('/webhooks', (req, res) => {
  res.json({ webhooks: hooks.map((w) => ({ id: w.id, secret: ` + "`whsec_…${w.secret.slice(-4)}`" + `, hasSecret: w.secret != null })) });
});`, nil},
		{"undefined unless generated", "app/api/users/route.ts", lexctx.LangJavaScript, `
export async function GET(req) {
  return NextResponse.json({ id: user.id, tempPassword: supplied ? undefined : password });
}`, nil},
		{"masked through a call", "routes/settings.ts", lexctx.LangJavaScript, `
app.get('/settings', (req, res) => {
  res.json({ url: cfg.url, signingSecret: maskSecret(cfg.signingSecret) });
});`, nil},
		{"literal placeholder value", "routes/settings.ts", lexctx.LangJavaScript, `
app.get('/settings', (req, res) => {
  res.json({ url: cfg.url, password: '********', apiKey: null });
});`, nil},
		{"key inside an ordinary call's argument", "routes/session.ts", lexctx.LangJavaScript, `
app.get('/session', async (req, res) => {
  res.json(await auth.verify({ email: req.query.email, password: pw }));
});`, nil},
		{"stored secret in a service return is not reported", "services/settings.ts", lexctx.LangJavaScript, `
export function settingsView() {
  return { message: 'ok', apiKey: cfg.apiKey };
}`, nil},
		{"secret in a string or comment is not a key", "routes/auth.ts", lexctx.LangJavaScript, `
app.get('/x', (req, res) => {
  // res.json({ secret: cfg.secret })
  return res.status(400).send({ error: 'email, password, and name are required' });
});`, nil},
		{"password passed into a call inside the response", "routes/login.ts", lexctx.LangJavaScript, `
app.get('/login', (req, res) => res.json(auth.login(body.email, body.password)));`, nil},
		{"toJSON serialises a secret field", "models/user.ts", lexctx.LangJavaScript, `
class User {
  toJSON() {
    return { id: this.id, password: this.password };
  }
}`, []int{4}},

		// ---- Python
		{"flask jsonify stored secret", "app/views.py", lexctx.LangPython, `
@app.route('/integrations/<int:id>')
def integration(id):
    i = Integration.query.get(id)
    return jsonify(id=i.id, api_key=i.api_key)
`, []int{5}},
		{"model serialize includes password", "app/models.py", lexctx.LangPython, `
class User(db.Model):
    def serialize(self):
        return {
            'username': self.username,
            'password': self.password,
        }
`, []int{6}},
		{"fastapi create returns raw key", "app/main.py", lexctx.LangPython, `
@router.post('/keys', status_code=201)
def create_key():
    raw = secrets.token_urlsafe(32)
    return {"id": key.id, "api_key": raw}
`, nil},
		{"view returns reset token", "app/auth.py", lexctx.LangPython, `
@bp.route('/forgot', methods=['POST'])
def forgot():
    token = make_token(user)
    return {"message": "sent", "reset_token": token}
`, []int{5}},
		{"python boolean about the secret", "app/views.py", lexctx.LangPython, `
@app.get('/settings')
def settings():
    return jsonify(webhook_secret_set=bool(cfg.secret), webhook_url=cfg.url)
`, nil},

		// ---- Java
		{"spring returns a stored signing secret", "web/ApiController.java", lexctx.LangJava, `
@RestController
class ApiController {
  @GetMapping("/webhooks/{id}")
  Map<String, Object> webhook(@PathVariable long id) {
    var e = repo.find(id);
    return Map.of("name", e.getName(), "url", e.getUrl(), "signingSecret", e.getSecret());
  }
}`, []int{7}},
		{"spring verification code in response", "web/AuthController.java", lexctx.LangJava, `
@RestController
class AuthController {
  @PostMapping("/otp") Map<String,Object> otp(){ String code = gen(); return Map.of("channel", "sms", "sent", true, "verificationCode", code); }
}`, []int{4}},
		{"spring DTO built from a stored secret", "web/AdminController.java", lexctx.LangJava, `
@RestController
class AdminController {
  @GetMapping("/core") CoreLinkView core() {
    return new CoreLinkView(company.getCoreCompanyId(), coreBaseUrl, cfg.getCoreApiKey());
  }
}`, []int{5}},
		{"spring map filled and returned", "web/ApiV1Controller.java", lexctx.LangJava, `
@RestController
class ApiV1Controller {
  @GetMapping("/endpoints") List<Map<String,Object>> list() {
    for (var endpoint : all) {
      Map<String,Object> row = new HashMap<>();
      row.put("url", endpoint.getUrl());
      row.put("signingSecret", endpoint.getSecret());
    }
  }
}`, []int{8}},
		{"outbound request body is not a response", "web/WebController.java", lexctx.LangJava, `
@Controller
class WebController {
  @PostMapping("/login") String login(String email, String password) {
    api.post("/auth/login", Map.of("email", email, "password", password));
    return "redirect:/";
  }
}`, nil},
		{"boolean read of the secret", "web/AdminApiController.java", lexctx.LangJava, `
@RestController
class AdminApiController {
  @GetMapping("/settings") Map<String,Object> s() {
    body.put("webhookSecretSet", setting.getSecret() != null && !setting.getSecret().isBlank());
    return body;
  }
}`, nil},
		{"map put outside a controller is not a response", "service/Mailer.java", lexctx.LangJava, `
class Mailer {
  void send() { body.put("password", tempPassword); }
}`, nil},

		// ---- Kotlin
		{"kotlin mapOf returns stored secret", "web/WebhookController.kt", lexctx.LangKotlin, `
@RestController
class WebhookController {
  @GetMapping("/hooks/{id}")
  fun hook(@PathVariable id: Long): Map<String, Any> {
    val w = repo.find(id)
    return mapOf("url" to w.url, "signingSecret" to w.signingSecret)
  }
}`, []int{7}},

		// ---- Go
		{"gin returns stored secret", "internal/http/webhooks.go", lexctx.LangGo, `
func (h *Handler) Get(c *gin.Context) {
	w := h.repo.Find(c.Param("id"))
	c.JSON(http.StatusOK, gin.H{"url": w.URL, "secret": w.Secret})
}`, []int{4}},
		{"gin create returns raw key once", "internal/http/keys.go", lexctx.LangGo, `
func (h *Handler) Create(c *gin.Context) {
	out := h.issue()
	c.JSON(http.StatusCreated, gin.H{"key": out.Key, "apiKey": out.Raw})
}`, nil},
		{"go encoder returns reset token", "internal/http/auth.go", lexctx.LangGo, `
func forgot(w http.ResponseWriter, r *http.Request) {
	tok := newToken()
	json.NewEncoder(w).Encode(map[string]string{"message": "sent", "resetToken": tok})
}`, []int{4}},

		// ---- C#
		{"aspnet returns stored secret", "Controllers/WebhookController.cs", lexctx.LangCSharp, `
[HttpGet("{id}")]
public IActionResult Get(int id) {
    var w = _db.Webhooks.Find(id);
    return Ok(new { w.Url, Secret = w.Secret });
}`, []int{5}},
		{"aspnet create returns new key", "Controllers/KeysController.cs", lexctx.LangCSharp, `
[HttpPost]
public IActionResult Create() {
    var raw = Generate();
    return Created("/keys/1", new { ApiKey = raw });
}`, nil},

		// ---- PHP
		{"laravel returns reset token", "app/Http/Controllers/AuthController.php", lexctx.LangPHP, `<?php
class AuthController extends Controller {
    public function forgot(Request $r) {
        $token = Str::random(60);
        return response()->json(['message' => 'sent', 'reset_token' => $token]);
    }
}`, []int{5}},
		{"php outbound json_encode is not a response", "demo/import.php", lexctx.LangPHP, `<?php
http('POST', "$cms/api/auth/login", [], json_encode(['username' => 'admin', 'password' => $password]));
`, nil},

		// ---- Ruby
		{"rails renders stored secret", "app/controllers/webhooks_controller.rb", lexctx.LangRuby, `
class WebhooksController < ApplicationController
  def show
    w = Webhook.find(params[:id])
    render json: { url: w.url, secret: w.secret }
  end
end`, []int{5}},
		{"rails renders verification code", "app/controllers/otp_controller.rb", lexctx.LangRuby, `
class OtpController < ApplicationController
  def create
    code = SecureRandom.random_number(10**6)
    render json: { sent: true, verification_code: code }
  end
end`, []int{5}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := lines(tc.path, tc.lang, strings.TrimPrefix(tc.src, "\n"))
			shift := 0
			if strings.HasPrefix(tc.src, "\n") {
				shift = 1 // the leading newline is trimmed; want counts it
			}
			want := make([]int, len(tc.want))
			for i, l := range tc.want {
				want[i] = l - shift
			}
			if len(got) != len(want) {
				t.Fatalf("lines = %v, want %v", got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("lines = %v, want %v", got, want)
				}
			}
		})
	}
}

func TestNameClass(t *testing.T) {
	cases := map[string]byte{
		"signingSecret": kindStored, "datasourcePwd": kindStored, "api_key": kindStored, "coreInternalKey": kindStored,
		"resetToken": kindVerifier, "verification_code": kindVerifier, "otp": kindVerifier, "smscode": kindVerifier,
		"passwordHash": 0, "secretLast4": 0, "apiKeyPrefix": 0, "isPasswordSet": 0, "suggestedSecret": 0,
		"newPassword": 0, "token": 0, "accessToken": 0, "webhookSecretSet": 0, "secretName": 0,
	}
	for n, want := range cases {
		if got := nameClass(n); got != want {
			t.Errorf("nameClass(%q) = %q, want %q", n, got, want)
		}
	}
}

func TestRuleCatalogued(t *testing.T) {
	rs := NewAnalyzer().Rules()
	r, ok := rs.ByID(RuleID)
	if !ok || r.Metadata["cwe"] != "CWE-200" {
		t.Fatalf("rule %s not catalogued with CWE-200", RuleID)
	}
}
