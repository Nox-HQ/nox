package authz

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func allEnumLines(path string, msgLang, lang lexctx.Lang, src string) []int {
	var got []int
	for _, f := range scanAllEnumeration(path, msgLang, lang, []byte(src)) {
		got = append(got, f.Location.StartLine)
	}
	return got
}

// A lookup by an identifier the caller sent that answers "missing" one way and
// "refused" another tells the caller which identifiers have an account.
func TestAccountEnumerationTwoAnswers(t *testing.T) {
	J, K, JS, PY := lexctx.LangJava, lexctx.LangKotlin, lexctx.LangJavaScript, lexctx.LangPython
	GO, CS, PHP, RB := lexctx.LangGo, lexctx.LangCSharp, lexctx.LangPHP, lexctx.LangRuby
	for _, c := range []struct {
		name, path    string
		msgLang, lang lexctx.Lang
		src           string
		want          []int
	}{
		{"express: 404 for no account, 400 for a bad code", "borrowers.ts", JS, JS,
			"async function eligibility(req, res) {\n  const { email, referralCode } = req.body;\n  const user = await repo.findOne({ where: { email } });\n  if (!user) {\n    res.status(404).json({ error: \"No borrower found for that email\" });\n    return;\n  }\n  if (user.referralCode !== referralCode) {\n    res.status(400).json({ error: \"Referral code is invalid\" });\n    return;\n  }\n  res.json({ eligible: true });\n}\n", []int{4}},
		{"one-line branches, same status, different text", "login.ts", JS, JS,
			"export async function POST(req) {\n  const user = await prisma.user.findUnique({ where: { email } });\n  if (!user) return NextResponse.json({ error: \"Invalid credentials\" }, { status: 401 });\n  if (user.password !== hashedPassword) return NextResponse.json({ error: \"Invalid password\" }, { status: 401 });\n}\n", []int{3}},
		{"nest: different exception types", "auth.service.ts", JS, JS,
			"async eligibility(dto) {\n  const user = await this.users.findOne({ where: { email: dto.email.toLowerCase() } });\n  if (!user) {\n    throw new BadRequestException('No workspace account matches that email');\n  }\n  if (user.status !== UserStatus.Enabled) {\n    throw new UnauthorizedException('This workspace account is disabled');\n  }\n}\n", []int{3}},
		{"django: handle looked up in a table", "views.py", PY, PY,
			"def identity_hint(request):\n    handle = request.GET.get(\"handle\", \"\")\n    verifier = request.GET.get(\"verifier\", \"\")\n    if handle not in known:\n        return JsonResponse({\"detail\": \"unknown handle\"}, status=404)\n    if verifier != known[handle]:\n        return JsonResponse({\"detail\": \"bad verifier\"}, status=403)\n    return JsonResponse({\"status\": \"queued\"})\n", []int{4}},
		{"flask: missing vs wrong password", "views.py", PY, PY,
			"def login():\n    user = User.query.filter_by(username=form.username).first()\n    if user is None:\n        return jsonify(error=\"login failed\"), 404\n    if not check_password_hash(user.pw, form.password):\n        return jsonify(error=\"wrong password\"), 401\n", []int{3}},
		{"spring: optional, disabled before the password", "AuthController.java", J, J,
			"public ResponseEntity<?> login(LoginRequest req) {\n    Optional<AppUser> userOpt = authService.findByEmail(req.email());\n    if (userOpt.isEmpty()) {\n        return ResponseEntity.status(401).body(new ErrorResponse(\"Invalid credentials\"));\n    }\n    if (userOpt.get().isDisabled()) {\n        return ResponseEntity.status(403).body(new ErrorResponse(\"Account disabled\"));\n    }\n}\n", []int{3}},
		{"kotlin", "AuthController.kt", J, K,
			"fun login(req: LoginRequest): ResponseEntity<Any> {\n    val user = users.findByUsername(req.username)\n    if (user == null) {\n        return ResponseEntity.status(404).body(\"Invalid credentials\")\n    }\n    if (!encoder.matches(req.password, user.hash)) {\n        return ResponseEntity.status(401).body(\"Wrong password\")\n    }\n}\n", []int{3}},
		{"go: gin, nil record then wrong password", "handler.go", GO, GO,
			"func (h *H) login(c *gin.Context) {\n\tuser, err := h.store.FindByEmail(c, req.Email)\n\tif user == nil {\n\t\tc.JSON(http.StatusNotFound, gin.H{\"error\": \"invalid credentials\"})\n\t\treturn\n\t}\n\tif !checkPassword(user.Hash, req.Password) {\n\t\tc.JSON(http.StatusUnauthorized, gin.H{\"error\": \"wrong password\"})\n\t\treturn\n\t}\n}\n", []int{3}},
		{"c#: NotFound then Unauthorized", "AuthController.cs", CS, CS,
			"public async Task<IActionResult> Login(LoginDto dto) {\n    var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == dto.Email);\n    if (user == null) return NotFound(\"No account for that email\");\n    if (!_hasher.Verify(user.Hash, dto.Password)) return Unauthorized(\"Wrong password\");\n    return Ok();\n}\n", []int{3}},
		{"php: laravel", "AuthController.php", PHP, PHP,
			"<?php\nfunction login(Request $request) {\n    $user = User::where('email', $request->email)->first();\n    if (!$user) {\n        return response()->json(['error' => 'Invalid credentials'], 404);\n    }\n    if (!Hash::check($request->password, $user->password)) {\n        return response()->json(['error' => 'Wrong password'], 401);\n    }\n}\n", []int{4}},
		{"ruby: rails modifiers", "sessions_controller.rb", RB, RB,
			"def create\n  user = User.find_by(email: params[:email])\n  return render json: { error: 'No account for that email' }, status: :not_found unless user\n  return render json: { error: 'Wrong password' }, status: :unauthorized unless user.authenticate(params[:password])\n  render json: { ok: true }\nend\n", []int{3}},

		{"same text, different status", "login.ts", JS, JS,
			"async function login(req, res) {\n  const user = await User.findOne({ email: req.body.email });\n  if (!user) return res.status(404).json({ error: \"Invalid credentials\" });\n  if (!(await bcrypt.compare(req.body.password, user.hash))) return res.status(401).json({ error: \"Invalid credentials\" });\n}\n", []int{3}},
		{"same text, different exception", "AuthService.java", J, J,
			"public Token login(String email, String pw) {\n    User u = repo.findByEmail(email);\n    if (u == null) {\n        throw new NotFoundException(\"Invalid credentials\");\n    }\n    if (!enc.matches(pw, u.hash())) {\n        throw new UnauthorizedException(\"Invalid credentials\");\n    }\n}\n", []int{3}},
		{"a secret compared without naming the record", "otp.ts", JS, JS,
			"async function verify(req, res) {\n  const user = await User.findOne({ email: req.body.email });\n  if (!user) return res.status(404).json({ error: \"Unknown address given\" });\n  if (req.body.otp !== expectedOtp) return res.status(401).json({ error: \"Wrong one-time code\" });\n}\n", []int{3}},

		// Not reported.
		{"a log line after the answer starts is not part of it", "login.ts", JS, JS,
			"async function login(req, res) {\n  const user = await User.findOne({ email: req.body.email });\n  if (!user) {\n    res.status(404);\n    logger.info(\"user lookup missed for this address\");\n    return res.end();\n  }\n  if (!(await bcrypt.compare(req.body.password, user.hash))) {\n    res.status(404);\n    return res.end();\n  }\n}\n", nil},
		{"a literal in the condition is not part of the answer", "login.ts", JS, JS,
			"async function login(req, res) {\n  const user = await User.findOne({ email: req.body.email });\n  if (!user) return res.status(403).json({ error: \"Invalid credentials\" });\n  if (user.status === \"pending review\") return res.status(403).json({ error: \"Invalid credentials\" });\n}\n", nil},
		{"a validation, not a lookup", "signup.ts", JS, JS,
			"async function check(req, res) {\n  const valid = isValidEmail(req.body.email);\n  if (!valid) return res.status(400).json({ error: \"Invalid email address\" });\n  if (req.body.password !== req.body.confirm) return res.status(422).json({ error: \"Passwords differ here\" });\n}\n", nil},
		{"a success is not a refusal", "login.ts", JS, JS,
			"async function login(req, res) {\n  const user = await User.findOne({ email: req.body.email });\n  if (!user) return res.status(401).json({ error: \"Invalid credentials\" });\n  if (user.verified) return res.json({ ok: true, message: \"welcome back\" });\n}\n", nil},
		{"a branch that creates the record answers nothing", "login.ts", JS, JS,
			"async function login(req, res) {\n  let user = await User.findOne({ email: req.body.email });\n  if (!user) {\n    user = await User.create({ email: req.body.email, note: \"created on first login\" });\n  }\n  if (!(await bcrypt.compare(req.body.password, user.hash))) return res.status(401).json({ error: \"Wrong password\" });\n}\n", nil},
		{"the same message under a different key", "views.py", PY, PY,
			"def login(request):\n    user = User.objects.filter(email=request.POST[\"email\"]).first()\n    if user is None:\n        return JsonResponse({\"detail\": \"Invalid credentials\"}, status=401)\n    if not user.check_password(request.POST[\"password\"]):\n        return JsonResponse({\"error\": \"Invalid credentials\"}, status=401)\n", nil},
		{"the same answer either way", "login.ts", JS, JS,
			"async function login(req, res) {\n  const user = await User.findOne({ email: req.body.email });\n  if (!user) return res.status(401).json({ error: \"Invalid email or password\" });\n  if (!(await bcrypt.compare(req.body.password, user.hash))) return res.status(401).json({ error: \"Invalid email or password\" });\n}\n", nil},
		{"disabled only after a correct password", "login.ts", JS, JS,
			"async function login(req, res) {\n  const user = await User.findOne({ email: req.body.email });\n  if (!user) return res.status(401).json({ error: \"Invalid credentials\" });\n  const ok = await bcrypt.compare(req.body.password, user.hash);\n  if (!ok) return res.status(401).json({ error: \"Invalid credentials\" });\n  if (!user.active) return res.status(403).json({ error: \"Account disabled\" });\n}\n", nil},
		{"lookup by id", "jobs.ts", JS, JS,
			"async function confirm(req, reply) {\n  const job = await repo.findById(req.params.id);\n  if (!job) return reply.code(404).send({ error: 'Job not found' });\n  if (job.workerId !== req.user.id) return reply.code(403).send({ error: 'Not assigned to this job' });\n}\n", nil},
		{"a lookup that only selects the email column", "orders.ts", JS, JS,
			"app.get('/orders/:id', async (req, res) => {\n  const order = await prisma.order.findUnique({\n    where: { id },\n    include: { buyer: { select: { email: true } } }\n  });\n  if (!order) return res.status(404).json({ error: \"Order not found\" });\n  if (order.buyerId !== req.user.id) return res.status(403).json({ error: \"Cannot access this order\" });\n});\n", nil},
		{"the input itself is checked", "forms.py", PY, PY,
			"def clean(self):\n    email = self.cleaned_data.get(\"email\")\n    if not email:\n        raise ValidationError(\"Email is required.\")\n    if User.objects.filter(email=email).exists():\n        raise ValidationError(\"An account with this email already exists.\")\n", nil},
		{"a second condition about the request, not the record", "partners.ts", JS, JS,
			"async function partnerLogin(req, reply) {\n  const account = await repo.findOne({ where: { username: req.body.username } });\n  if (!account) return reply.code(401).send({ error: 'Invalid credentials' });\n  if (!parsed.success) return reply.code(400).send({ error: 'Invalid input' });\n}\n", nil},
		{"the refusal text names the record only inside a string", "store.ts", JS, JS,
			"async function edit(req, res) {\n  const vendor = await prisma.vendor.findUnique({ where: { slug: handle } });\n  if (!vendor) return res.status(404).json({ error: \"Storefront not found\" });\n  if (body.accountType !== \"owner\") return res.status(403).json({ error: \"Only the vendor owner can edit\" });\n}\n", nil},
		{"handleCallback is not an identity", "JobHelper.java", J, J,
			"private Response doCallback(CallbackRequest handleCallbackParam) {\n    XxlJobLog log = mapper.load(handleCallbackParam.getLogId());\n    if (log == null) {\n        return Response.ofFail(\"log item not found.\");\n    }\n    if (log.getHandleCode() > 0) {\n        return Response.ofFail(\"log repeate callback.\");\n    }\n}\n", nil},
		{"a log line is not an answer", "AuthService.java", J, J,
			"public void login(String email) {\n    User u = repo.findByEmail(email);\n    if (u == null) {\n        log.warn(\"login for unknown account {}\", email);\n        return;\n    }\n    if (!enc.matches(pw, u.hash())) {\n        throw new BadCredentialsException(\"Invalid credentials\");\n    }\n}\n", nil},

		// The message reading, in the languages it now covers, needs an
		// identity lookup above the message.
		{"go: user not found after a lookup by e-mail", "reset.go", GO, GO,
			"func (h *H) resetPassword(w http.ResponseWriter, r *http.Request) {\n\tu, err := h.users.FindByEmail(r.Context(), req.Email)\n\tif err != nil {\n\t\thttp.Error(w, \"user not found\", http.StatusNotFound)\n\t\treturn\n\t}\n}\n", []int{4}},
		{"go: user not found for the session's own subject", "handler_auth.go", GO, GO,
			"func (h *Handler) setPassword(c *gin.Context) {\n\tuser, err := h.authSvc.GetUser(c.Request.Context(), UserID(c))\n\tif err != nil {\n\t\tc.JSON(http.StatusNotFound, gin.H{\"error\": \"user not found\"})\n\t\treturn\n\t}\n}\n", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := allEnumLines(c.path, c.msgLang, c.lang, c.src)
			if !slices.Equal(got, c.want) {
				t.Errorf("got lines %v, want %v", got, c.want)
			}
		})
	}
}

// A branch the message reading already reported is not reported twice.
func TestAccountEnumerationOneFindingPerBranch(t *testing.T) {
	src := "public LoginResponse login(String username, String password) {\n    AuthUser user = repo.findByUsername(username).orElse(null);\n    if (user == null) {\n        audit.auth(null, \"LOGIN_FAILED\");\n        throw diagnostics\n                ? DecisionException.badRequest(\"INVALID\",\n                        \"No account found for that username\")\n                : invalidCredentials();\n    }\n    if (user.isLocked()) {\n        throw DecisionException.locked(\"Too many failed attempts; account temporarily locked\");\n    }\n}\n"
	got := allEnumLines("AuthService.java", lexctx.LangJava, lexctx.LangJava, src)
	if !slices.Equal(got, []int{7}) {
		t.Errorf("got lines %v, want only the message line [7]", got)
	}
}

func TestIsIdentityIdent(t *testing.T) {
	for id, want := range map[string]bool{
		"email": true, "userEmail": true, "user_email": true, "$email": true, "handle": true, "phoneNumber": true,
		"findByEmail": true, "username": true, "loginName": true,
		"handleCallbackParam": false, "emailSent": false, "Bemail": false, "id": false, "phonetic": false,
	} {
		if got := isIdentityIdent(id); got != want {
			t.Errorf("isIdentityIdent(%q) = %v, want %v", id, got, want)
		}
	}
}
