package authz

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func pwLines(path string, lang lexctx.Lang, src string) []int {
	var got []int
	for _, f := range scanPasswordChange(path, lang, []byte(src)) {
		got = append(got, f.Location.StartLine)
	}
	return got
}

type pwCase struct {
	name, path string
	lang       lexctx.Lang
	src        string
	want       []int
}

// A function that writes a user's new password hash and does not end the
// user's other sessions or tokens leaves whoever holds one logged in.
func TestPasswordChangeKeepsSessions(t *testing.T) {
	JS, PY := lexctx.LangJavaScript, lexctx.LangPython
	for _, c := range []pwCase{
		{"express prisma: the hash local flows to update", "routes/account.js", JS,
			"router.post('/change-password', requireAuth, async (req, res) => {\n  const passwordHash = await bcrypt.hash(req.body.newPassword, 12);\n  await prisma.user.update({ where: { id: req.user.id }, data: { passwordHash } });\n  res.json({ ok: true });\n});\n", []int{2}},
		{"express prisma: hash written inline in the data object", "routes/account.js", JS,
			"router.put('/password', async (req, res) => {\n  await prisma.user.update({\n    where: { id: req.user.id },\n    data: { passwordHash: await bcrypt.hash(req.body.password, 12) },\n  });\n  res.sendStatus(204);\n});\n", []int{4}},
		{"nest service assigns then saves", "users/users.service.ts", JS,
			"@Injectable()\nexport class UsersService {\n  async changePassword(id: string, dto: ChangePasswordDto): Promise<void> {\n    const user = await this.users.findOneByOrFail({ id });\n    user.passwordHash = await bcrypt.hash(dto.newPassword, 10);\n    await this.users.save(user);\n  }\n}\n", []int{5}},
		{"next server action with drizzle", "app/actions/account.ts", JS,
			"'use server'\nexport async function changePassword(formData: FormData) {\n  const hashed = await hash(String(formData.get('password')));\n  await db.update(users).set({ passwordHash: hashed }).where(eq(users.id, id));\n}\n", []int{4}},
		{"fastify typeorm repo.save", "src/routes/password.ts", JS,
			"app.post('/password', async (request, reply) => {\n  const user = await repo.findOneBy({ id: request.user.id });\n  user.passwordHash = await bcrypt.hash(request.body.next, 12);\n  await repo.save(user);\n  return reply.code(204).send();\n});\n", []int{3}},
		{"mongoose findByIdAndUpdate", "controllers/user.js", JS,
			"exports.changePassword = async (req, res) => {\n  const hash = await bcrypt.hash(req.body.password, 10);\n  await User.findByIdAndUpdate(req.user.id, { passwordHash: hash });\n  res.json({ ok: true });\n};\n", []int{3}},
		{"mongoose $set with a snake case key", "controllers/user.js", JS,
			"exports.changePassword = async (req, res) => {\n  const hashed = await bcrypt.hash(req.body.password, 10);\n  await User.updateOne({ _id: req.user.id }, { $set: { password_hash: hashed } });\n};\n", []int{3}},
		{"raw sql update", "db/users.js", JS,
			"async function setPassword(pool, id, hash) {\n  await pool.query(\"UPDATE users SET password_hash = $1 WHERE id = $2\", [hash, id]);\n}\n", []int{2}},
		{"raw sql update with other columns first", "db/users.js", JS,
			"async function setPassword(db, id, hash) {\n  await db.run('UPDATE users SET updated_at = ?, hashed_password = ? WHERE id = ?', [now, hash, id]);\n}\n", []int{2}},
		{"knex update with a named local", "services/auth.js", JS,
			"async function updatePassword(userId, plain) {\n  const newPasswordHash = await argon2.hash(plain);\n  await knex('users').where({ id: userId }).update({ password_hash: newPasswordHash });\n}\n", []int{2}},
		{"mongoose document password", "models/user.js", JS,
			"async function changePassword(user, next) {\n  user.password = await bcrypt.hash(next, 12);\n  await user.save();\n}\n", []int{2}},
		{"prisma password key with a hash call", "routes/account.js", JS,
			"export async function changePassword(req, res) {\n  await prisma.user.update({ where: { id: req.userId }, data: { password: await bcrypt.hash(req.body.next, 10) } });\n}\n", []int{2}},
		{"reset flow clears only the reset token", "routes/reset.js", JS,
			"export async function resetPassword(token, next) {\n  const rec = await prisma.passwordResetToken.findUnique({ where: { token } });\n  await prisma.user.update({ where: { id: rec.userId }, data: { passwordHash: await bcrypt.hash(next, 12) } });\n  await prisma.passwordResetToken.delete({ where: { id: rec.id } });\n}\n", []int{3}},
		{"typed arrow handler", "src/handlers.ts", JS,
			"export const changePassword = async (req: Request, res: Response): Promise<void> => {\n  const passwordHash = await bcrypt.hash(req.body.next, 12);\n  await prisma.user.update({ where: { id: req.user.id }, data: { passwordHash } });\n  res.end();\n};\n", []int{2}},
		{"write inside a transaction callback", "services/users.ts", JS,
			"export async function changePassword(id: string, next: string) {\n  await prisma.$transaction(async (tx) => {\n    await tx.user.update({ where: { id }, data: { passwordHash: await hash(next) } });\n  });\n}\n", []int{3}},
		{"a revocation comment is not a revocation", "routes/account.js", JS,
			"router.post('/password', async (req, res) => {\n  // TODO: revoke all sessions and bump tokenVersion\n  req.user.passwordHash = await bcrypt.hash(req.body.next, 12);\n  await req.user.save();\n});\n", []int{3}},
		{"the function without revocation beside one with", "svc.js", JS,
			"async function changeA(u, p) {\n  u.passwordHash = await hash(p);\n  await u.save();\n  await revokeAllSessions(u.id);\n}\nasync function changeB(u, p) {\n  u.passwordHash = await hash(p);\n  await u.save();\n}\n", []int{7}},
		{"django set_password and save", "accounts/views.py", PY,
			"def change_password(request):\n    user = request.user\n    user.set_password(request.POST['new'])\n    user.save()\n    return redirect('profile')\n", []int{3}},
		{"django set_password on request.user, class based view", "accounts/views.py", PY,
			"class PasswordView(View):\n    def post(self, request):\n        request.user.set_password(form.cleaned_data['new'])\n        request.user.save()\n        messages.success(request, 'Password changed')\n        return redirect('home')\n", []int{3}},
		{"flask sqlalchemy", "app/auth.py", PY,
			"@bp.route('/password', methods=['POST'])\ndef change_password():\n    current_user.password_hash = generate_password_hash(request.form['new'])\n    db.session.commit()\n    return redirect(url_for('index'))\n", []int{3}},
		{"flask: db.session.flush is persistence, not invalidation", "app/auth.py", PY,
			"def change_password():\n    current_user.password_hash = generate_password_hash(request.form['new'])\n    db.session.flush()\n    db.session.commit()\n", []int{2}},
		{"fastapi hashed_password attribute", "app/api/users.py", PY,
			"@router.put('/me/password')\ndef change_password(body: Body, db: Session = Depends(get_db), user: User = Depends(current)):\n    user.hashed_password = get_password_hash(body.new_password)\n    db.add(user)\n    db.commit()\n    return {'ok': True}\n", []int{3}},
		{"pymongo set with a dict key", "app/users.py", PY,
			"def change_password(uid, new):\n    h = bcrypt.hashpw(new, bcrypt.gensalt())\n    users.update_one({\"_id\": uid}, {\"$set\": {\"password_hash\": h}})\n", []int{3}},
		{"sqlalchemy values with a local", "app/crud.py", PY,
			"async def set_password(db, uid, plain):\n    hashed_password = pwd_context.hash(plain)\n    await db.execute(update(User).where(User.id == uid).values(hashed_password=hashed_password))\n    await db.commit()\n", []int{2}},
		{"python raw sql", "app/db.py", PY,
			"def set_password(cur, uid, h):\n    cur.execute(\"UPDATE users SET password_hash = %s WHERE id = %s\", (h, uid))\n", []int{2}},
		{"django clears only the reset token", "accounts/views.py", PY,
			"def reset_confirm(request, token):\n    rec = PasswordResetToken.objects.get(token=token)\n    rec.user.set_password(request.POST['new'])\n    rec.user.save()\n    PasswordResetToken.objects.filter(user=rec.user).delete()\n", []int{3}},
		{"python: the second def is reported, the first revokes", "views.py", PY,
			"def a(u, p):\n    u.set_password(p)\n    u.save()\n    update_session_auth_hash(request, u)\n\ndef b(u, p):\n    u.set_password(p)\n    u.save()\n", []int{7}},
	} {
		if got := pwLines(c.path, c.lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

// Each case writes a password hash, or looks like it does, and the claim does
// not hold: the function ends the other sessions, creates the account, only
// looks a hash up, or is not server code.
func TestPasswordChangeNotReported(t *testing.T) {
	JS, PY := lexctx.LangJavaScript, lexctx.LangPython
	change := func(extra string) string {
		return "router.post('/password', async (req, res) => {\n  const passwordHash = await bcrypt.hash(req.body.next, 12);\n" + extra +
			"  await prisma.user.update({ where: { id: req.user.id }, data: { passwordHash } });\n});\n"
	}
	pyChange := func(extra string) string {
		return "def change_password(request):\n    user = request.user\n    user.set_password(request.POST['new'])\n" + extra + "    user.save()\n"
	}
	for _, c := range []pwCase{
		// The function invalidates.
		{"deletes the user's sessions", "r.js", JS, change("  await prisma.session.deleteMany({ where: { userId: req.user.id } });\n"), nil},
		{"regenerates the session", "r.js", JS, change("  req.session.regenerate(() => {});\n"), nil},
		{"destroys the session", "r.js", JS, change("  req.session.destroy();\n"), nil},
		{"deletes refresh tokens", "r.js", JS, change("  await prisma.refreshToken.deleteMany({ where: { userId: req.user.id } });\n"), nil},
		{"revokeAll helper", "r.js", JS, change("  await revokeAllTokens(req.user.id);\n"), nil},
		{"a helper that says it revokes sessions", "r.js", JS, change("  await revokeUserSessions(req.user.id);\n"), nil},
		{"invalidateAllSessions helper", "r.js", JS, change("  await invalidateAllSessions(req.user.id);\n"), nil},
		{"invalidateSessions", "r.js", JS, change("  await auth.invalidateSessions(req.user.id);\n"), nil},
		{"logoutAll", "r.js", JS, change("  await logoutAll(req.user.id);\n"), nil},
		{"token version increment", "r.js", JS, change("  await prisma.user.update({ where: { id: 1 }, data: { tokenVersion: { increment: 1 } } });\n"), nil},
		{"token version ++", "r.js", JS, change("  user.tokenVersion++;\n"), nil},
		{"session version", "r.js", JS, change("  await bumpSessionVersion(req.user.id);\n"), nil},
		{"auth version", "r.js", JS, change("  user.authVersion += 1;\n"), nil},
		{"security stamp", "r.js", JS, change("  user.securityStamp = crypto.randomUUID();\n"), nil},
		{"password changed at", "r.js", JS, change("  user.passwordChangedAt = new Date();\n"), nil},
		{"tokens valid after", "r.js", JS, change("  user.tokensValidAfter = Date.now();\n"), nil},
		{"credentials changed at", "r.js", JS, change("  user.credentialsChangedAt = new Date();\n"), nil},
		{"jti rotation", "r.js", JS, change("  user.jti = uuid();\n"), nil},
		{"sql delete from sessions", "r.js", JS, change("  await pool.query(\"DELETE FROM sessions WHERE user_id = $1\", [id]);\n"), nil},
		{"invalidation outside the transaction callback", "s.ts", JS,
			"export async function changePassword(id: string, next: string) {\n  await prisma.$transaction(async (tx) => {\n    await tx.user.update({ where: { id }, data: { passwordHash: await hash(next) } });\n  });\n  await revokeUserSessions(id);\n}\n", nil},
		{"django update_session_auth_hash", "v.py", PY, pyChange("    update_session_auth_hash(request, user)\n"), nil},
		{"django deletes the user's sessions", "v.py", PY, pyChange("    Session.objects.filter(user=user).delete()\n"), nil},
		{"drf deletes the auth token", "v.py", PY, pyChange("    Token.objects.filter(user=user).delete()\n"), nil},
		{"python password_changed_at", "v.py", PY, pyChange("    user.password_changed_at = timezone.now()\n"), nil},
		{"python token_version bump", "v.py", PY, pyChange("    user.token_version += 1\n"), nil},
		{"python revoke helper", "v.py", PY, pyChange("    revoke_all_sessions(user.id)\n"), nil},
		{"flask session clear", "v.py", PY,
			"def change_password():\n    current_user.password_hash = generate_password_hash(request.form['n'])\n    db.session.commit()\n    session.clear()\n", nil},
		{"js quoted passwordChangedAt key", "r.js", JS, "async function changePassword(id, next) {\n  await users.update(id, { \"passwordHash\": await bcrypt.hash(next, 12), \"passwordChangedAt\": new Date() });\n}\n", nil},
		{"python quoted password_changed_at key", "v.py", PY, "def change(uid, new):\n    users.update_one({\"_id\": uid}, {\"$set\": {\"password_hash\": bcrypt.hashpw(new, bcrypt.gensalt()), \"password_changed_at\": now()}})\n", nil},
		// Account creation.
		{"registration by name", "r.js", JS,
			"async function register(req, res) {\n  const passwordHash = await bcrypt.hash(req.body.password, 12);\n  await db.save({ email: req.body.email, passwordHash });\n}\n", nil},
		{"create call", "r.js", JS,
			"router.post('/users', async (req, res) => {\n  await prisma.user.create({ data: { email: req.body.email, passwordHash: await bcrypt.hash(req.body.p, 12) } });\n  await audit.set('x');\n});\n", nil},
		{"new User", "r.js", JS,
			"async function addUser(p) {\n  const u = new User({ passwordHash: await bcrypt.hash(p, 12) });\n  await u.save();\n}\n", nil},
		{"django create_user", "v.py", PY,
			"def make(request):\n    u = User.objects.create_user(email=e)\n    u.set_password(p)\n    u.save()\n", nil},
		{"sqlalchemy User(...) then commit", "v.py", PY,
			"def make(email, p):\n    u = User(email=email, password_hash=generate_password_hash(p))\n    db.session.add(u)\n    db.session.commit()\n", nil},
		{"insert into", "r.js", JS,
			"async function make(pool, h) {\n  await pool.query(\"INSERT INTO users (email, password_hash) VALUES ($1, $2)\", [e, h]);\n  await cache.set('k', 1);\n}\n", nil},
		// A local that is never written to a user record.
		{"login lookup by hashed password", "login.js", JS,
			"async function login(email, password) {\n  const hashedPassword = hashMD5(password);\n  return prisma.user.findUnique({ where: { email, password: hashedPassword } });\n}\n", nil},
		{"login lookup that also updates another column", "login.js", JS,
			"async function login(email, password) {\n  const hashedPassword = hashMD5(password);\n  const u = await prisma.user.findFirst({ where: { email, password: hashedPassword } });\n  await prisma.user.update({ where: { id: u.id }, data: { lastLoginAt: new Date() } });\n  return u;\n}\n", nil},
		{"python local only compared", "v.py", PY,
			"def check(user, attempt):\n    hashed_password = pwd.hash(attempt)\n    ok = hashed_password == user.hashed_password\n    db.session.commit()\n    return ok\n", nil},
		// Destructuring that strips the hash.
		{"rename-and-rest destructuring", "s.ts", JS,
			"export async function publicUser(user) {\n  const { passwordHash: _passwordHash, ...rest } = user;\n  await cache.set(user.id, rest);\n  return rest;\n}\n", nil},
		{"shorthand destructuring", "s.ts", JS,
			"export async function publicUser(user) {\n  const { id, passwordHash, ...rest } = user;\n  await cache.set(id, rest);\n  return rest;\n}\n", nil},
		// No update-shaped persistence.
		{"hash written but nothing persists it", "s.js", JS,
			"async function hashFor(p) {\n  const passwordHash = await bcrypt.hash(p, 12);\n  return { email: 'x', passwordHash };\n}\n", nil},
		{"set_password without save", "v.py", PY,
			"def prepare(user, p):\n    user.set_password(p)\n    return user\n", nil},
		{"the hash and the save are in different functions", "s.js", JS,
			"function build(u, h) {\n  u.passwordHash = h;\n  return u;\n}\nasync function persist(u) {\n  await repo.save(u);\n}\n", nil},
		{"another column is saved", "s.js", JS,
			"async function rename(u, n) {\n  u.name = n;\n  await repo.save(u);\n}\n", nil},
		{"a projection, not a write", "s.js", JS,
			"async function find(id) {\n  await cache.set(id, 1);\n  return prisma.user.findUnique({ where: { id }, select: { passwordHash: true } });\n}\n", nil},
		{"a type annotation, not a write", "s.ts", JS,
			"async function find(id: string) {\n  const row: { id: string; passwordHash: string } = await db.get(id);\n  await cache.set(id, row.id);\n}\n", nil},
		{"a longer name is not the hash", "s.js", JS,
			"async function f(u) {\n  u.passwordHashAlgorithm = 'argon2';\n  await u.save();\n}\n", nil},
		{"in a comment", "s.js", JS,
			"async function f(u) {\n  // u.passwordHash = await hash(p); await repo.save(u);\n  await repo.save(u);\n}\n", nil},
		{"in a string", "s.js", JS,
			"async function f(u) {\n  const doc = 'u.passwordHash = x';\n  await repo.save(u);\n}\n", nil},
		// Not server code under test.
		{"spec file", "users.service.spec.ts", JS, change(""), nil},
		{"test file", "tests/test_views.py", PY, pyChange(""), nil},
		{"seed", "prisma/seed.ts", JS, change(""), nil},
		{"seed in a directory", "db/seeds/users.js", JS, change(""), nil},
		{"migration", "db/migrations/0003_passwords.py", PY, pyChange(""), nil},
		{"fixture", "tests/fixtures/users.js", JS, change(""), nil},
		{"mock", "src/__mocks__/auth.js", JS, change(""), nil},
		{"declaration file", "types/auth.d.ts", JS, change(""), nil},
		{"minified", "dist/app.min.js", JS, change(""), nil},
		{"react component", "src/components/ChangePassword.tsx", JS, change(""), nil},
		{"public js", "public/js/profile.js", JS, change(""), nil},
		{"static js", "app/static/profile.js", JS, change(""), nil},
		{"another language", "svc.rs", lexctx.LangRust, change(""), nil},
	} {
		if got := pwLines(c.path, c.lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPasswordChangeFindingFields(t *testing.T) {
	src := "def change(user, p):\n    user.set_password(p)\n    user.save()\n"
	fs := scanPasswordChange("v.py", lexctx.LangPython, []byte(src))
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1", len(fs))
	}
	f := fs[0]
	if f.RuleID != StaleSessionRuleID || f.Metadata["cwe"] != "CWE-613" || !strings.Contains(f.Message, "without invalidating") {
		t.Errorf("finding = %+v", f)
	}
}
