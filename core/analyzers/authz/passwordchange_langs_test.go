package authz

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// The same proposition as the JavaScript and Python cases, in Go, C#, PHP,
// Ruby, Kotlin and Java.
func TestPasswordChangeOtherLanguagesKeepSessions(t *testing.T) {
	GO, CS, PHP, RB, KT, JV := lexctx.LangGo, lexctx.LangCSharp, lexctx.LangPHP, lexctx.LangRuby, lexctx.LangKotlin, lexctx.LangJava
	for _, c := range []pwCase{
		{"go gorm: attribute set to a bcrypt local, then Save", "handlers/account.go", GO,
			"package handlers\n\nfunc ChangePassword(c *gin.Context) {\n\thashed, err := bcrypt.GenerateFromPassword([]byte(req.New), 12)\n\tif err != nil {\n\t\treturn\n\t}\n\tuser.PasswordHash = string(hashed)\n\tdb.Save(&user)\n}\n", []int{8}},
		{"go gorm: Update with a column name", "svc/user.go", GO,
			"func (s *Service) SetPassword(ctx context.Context, id int64, plain string) error {\n\th, _ := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)\n\treturn s.db.Model(&User{}).Where(\"id = ?\", id).Update(\"password_hash\", string(h)).Error\n}\n", []int{3}},
		{"go gorm: Updates with a struct key", "svc/user.go", GO,
			"func (s *Service) ChangePassword(ctx context.Context, u *User, plain string) error {\n\thash, _ := bcrypt.GenerateFromPassword([]byte(plain), 12)\n\treturn s.db.Model(u).Updates(User{\n\t\tPasswordHash: string(hash),\n\t}).Error\n}\n", []int{4}},
		{"go: plain Password column set to a hash local", "svc/user.go", GO,
			"func (s *Service) ChangePassword(u *User, plain string) error {\n\thashed, _ := bcrypt.GenerateFromPassword([]byte(plain), 12)\n\tu.Password = string(hashed)\n\treturn s.db.Save(u).Error\n}\n", []int{3}},
		{"go database/sql Exec", "store/users.go", GO,
			"func (r *Repo) ChangePassword(ctx context.Context, id int64, plain string) error {\n\thash, _ := bcrypt.GenerateFromPassword([]byte(plain), 12)\n\t_, err := r.db.ExecContext(ctx, \"UPDATE users SET password_hash = $1 WHERE id = $2\", hash, id)\n\treturn err\n}\n", []int{3}},
		{"go sqlx Exec with a plain column and a hash local", "store/users.go", GO,
			"func (r *Repo) ChangePassword(id int64, plain string) error {\n\th, _ := bcrypt.GenerateFromPassword([]byte(plain), 12)\n\t_, err := r.db.Exec(\"UPDATE users SET password = $1 WHERE id = $2\", h, id)\n\treturn err\n}\n", []int{3}},
		{"go gin handler literal", "routes.go", GO,
			"func Routes(r *gin.Engine) {\n\tr.POST(\"/password\", func(c *gin.Context) {\n\t\th, _ := argon2id.CreateHash(pw, argon2id.DefaultParams)\n\t\tuser.PasswordHash = h\n\t\tdb.Save(user)\n\t})\n}\n", []int{4}},
		{"go reset clears only the reset token", "svc/reset.go", GO,
			"func (s *Service) ResetPassword(tok, plain string) error {\n\th, _ := bcrypt.GenerateFromPassword([]byte(plain), 12)\n\tuser.PasswordHash = string(h)\n\tdb.Save(user)\n\treturn db.Delete(&PasswordResetToken{}, \"token = ?\", tok).Error\n}\n", []int{3}},

		{"c# manual hash and SaveChangesAsync", "Controllers/AccountController.cs", CS,
			"public class AccountController : Controller\n{\n    public async Task<IActionResult> Change(ChangeModel m)\n    {\n        var user = await _db.Users.FindAsync(id);\n        user.PasswordHash = _hasher.HashPassword(user, m.New);\n        await _db.SaveChangesAsync();\n        return Ok();\n    }\n}\n", []int{6}},
		{"c# UpdateAsync with a hash local", "Services/UserService.cs", CS,
			"public async Task SetPassword(User user, string plain)\n{\n    var hash = _hasher.HashPassword(user, plain);\n    user.Password = hash;\n    await _repo.UpdateAsync(user);\n}\n", []int{4}},
		{"c# ExecuteUpdate SetProperty", "Services/UserService.cs", CS,
			"public async Task SetPassword(int id, string plain)\n{\n    var hash = _hasher.HashPassword(null, plain);\n    await _db.Users.Where(u => u.Id == id).ExecuteUpdateAsync(s => s.SetProperty(u => u.PasswordHash, hash));\n}\n", []int{4}},
		{"c# dapper sql", "Data/UserStore.cs", CS,
			"public async Task Change(int id, string plain)\n{\n    var hash = _hasher.HashPassword(null, plain);\n    await _conn.ExecuteAsync(\"UPDATE Users SET PasswordHash = @hash WHERE Id = @id\", new { hash, id });\n}\n", []int{4}},

		{"laravel attribute and save", "app/Http/Controllers/PasswordController.php", PHP,
			"<?php\nclass PasswordController {\n    public function update(Request $request) {\n        $user = $request->user();\n        $user->password = Hash::make($request->new);\n        $user->save();\n        return back();\n    }\n}\n", []int{5}},
		{"laravel update with a key", "app/Http/Controllers/PasswordController.php", PHP,
			"<?php\nclass PasswordController {\n    public function update(Request $request) {\n        $request->user()->update(['password' => Hash::make($request->new)]);\n        return back();\n    }\n}\n", []int{4}},
		{"laravel forceFill without a remember token", "app/Actions/Reset.php", PHP,
			"<?php\nfunction reset($user, $password) {\n    $user->forceFill(['password' => bcrypt($password)])->save();\n}\n", []int{3}},
		{"php hash local", "app/Services/Users.php", PHP,
			"<?php\nclass Users {\n    public function changePassword($user, $plain): void {\n        $hash = password_hash($plain, PASSWORD_BCRYPT);\n        $user->password = $hash;\n        $user->save();\n    }\n}\n", []int{5}},
		{"symfony setPassword with a hasher", "src/Service/Users.php", PHP,
			"<?php\nclass Users {\n    public function change(User $user, string $plain): void {\n        $user->setPassword($this->hasher->hashPassword($user, $plain));\n        $this->em->flush();\n    }\n}\n", []int{4}},
		{"laravel reset flow clears only the reset token", "app/Http/Controllers/Reset.php", PHP,
			"<?php\nclass Reset {\n    public function reset($user, $pw) {\n        $user->password = Hash::make($pw);\n        $user->save();\n        DB::table('password_reset_tokens')->where('email', $user->email)->delete();\n    }\n}\n", []int{4}},

		{"rails password assignment and save", "app/controllers/passwords_controller.rb", RB,
			"class PasswordsController < ApplicationController\n  def update\n    user = current_user\n    user.password = params[:password]\n    user.save\n    redirect_to root_path\n  end\nend\n", []int{4}},
		{"rails update with a password key", "app/controllers/passwords_controller.rb", RB,
			"class PasswordsController < ApplicationController\n  def update\n    current_user.update(password: params[:password], password_confirmation: params[:password_confirmation])\n    redirect_to root_path\n  end\nend\n", []int{3}},
		{"rails update! on a multi-line call", "app/services/change_password.rb", RB,
			"class ChangePassword\n  def call(user, pw)\n    user.update!(\n      password: pw,\n    )\n  end\nend\n", []int{4}},
		{"rails password_digest column", "app/models/user.rb", RB,
			"class User < ApplicationRecord\n  def change_password(pw)\n    update_column(:password_digest, BCrypt::Password.create(pw))\n  end\nend\n", []int{3}},
		{"sinatra route block", "app.rb", RB,
			"post '/password' do\n  user.password = params[:new]\n  user.save\n  redirect '/'\nend\n", []int{2}},
		{"rails bypass_sign_in ends no other session", "app/controllers/passwords_controller.rb", RB,
			"class PasswordsController < ApplicationController\n  def update\n    current_user.update(password: params[:password])\n    bypass_sign_in(current_user)\n  end\nend\n", []int{3}},

		{"kotlin encoder, local, save", "src/main/kotlin/UserService.kt", KT,
			"class UserService(private val repo: UserRepository, private val passwordEncoder: PasswordEncoder) {\n    fun changePassword(id: Long, plain: String) {\n        val user = repo.findById(id).orElseThrow()\n        val hash = passwordEncoder.encode(plain)\n        user.passwordHash = hash\n        repo.save(user)\n    }\n}\n", []int{5}},
		{"kotlin copy with a hash call", "src/main/kotlin/UserService.kt", KT,
			"class UserService(private val repo: UserRepository, private val encoder: PasswordEncoder) {\n    fun changePassword(user: User, plain: String) {\n        repo.save(user.copy(password = encoder.encode(plain)))\n    }\n}\n", []int{3}},
		{"java setPassword with encode, repository save", "src/main/java/UserService.java", JV,
			"public class UserService {\n    public void changePassword(Long id, String plain) {\n        User user = userRepository.findById(id).orElseThrow();\n        user.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(user);\n    }\n}\n", []int{4}},
		{"java BCrypt.hashpw and a hash local, saveAndFlush", "src/main/java/UserService.java", JV,
			"public class UserService {\n    @Transactional\n    public void updatePassword(User user, String plain) {\n        String hashed = BCrypt.hashpw(plain, BCrypt.gensalt());\n        user.setPasswordHash(hashed);\n        userRepository.saveAndFlush(user);\n    }\n}\n", []int{5}},
		{"java jdbcTemplate update with an encoded argument", "src/main/java/UserDao.java", JV,
			"public class UserDao {\n    public void change(long id, String plain) {\n        jdbcTemplate.update(\"UPDATE users SET password = ? WHERE id = ?\", encoder.encode(plain), id);\n    }\n}\n", []int{3}},
		{"java entityManager merge", "src/main/java/UserService.java", JV,
			"public class UserService {\n    public void change(User u, String plain) {\n        u.setPassword(passwordEncoder.encode(plain));\n        entityManager.merge(u);\n    }\n}\n", []int{3}},
		{"java revoking a reset token record is not session revocation", "src/main/java/ResetService.java", JV,
			"public class ResetService {\n    public void change(User u, String plain, ResetToken resetToken) {\n        u.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(u);\n        resetToken.setRevokedAt(Instant.now());\n    }\n}\n", []int{3}},
		{"java setActive(true) on a session revokes nothing", "src/main/java/S.java", JV,
			"public class S {\n    public void change(User u, String plain, AuthSession session) {\n        u.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(u);\n        session.setActive(true);\n    }\n}\n", []int{3}},
		{"java setRevoked(false) revokes nothing", "src/main/java/S.java", JV,
			"public class S {\n    public void change(User u, String plain, AuthSession session) {\n        u.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(u);\n        session.setRevoked(false);\n    }\n}\n", []int{3}},
		{"java deactivating the user is not a session", "src/main/java/S.java", JV,
			"public class S {\n    public void change(User u, String plain) {\n        u.setPassword(passwordEncoder.encode(plain));\n        u.setActive(false);\n        userRepository.save(u);\n    }\n}\n", []int{3}},
		{"java completePasswordReset is not registration", "src/main/java/S.java", JV,
			"public class S {\n    public void completePasswordReset(User u, String plain) {\n        u.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(u);\n    }\n}\n", []int{3}},
		{"java reset clears only the reset token", "src/main/java/ResetService.java", JV,
			"public class ResetService {\n    public void resetPassword(String token, String plain) {\n        User u = tokenRepo.findByToken(token).getUser();\n        u.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(u);\n        resetTokenRepository.delete(token);\n    }\n}\n", []int{4}},
	} {
		if got := pwLines(c.path, c.lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

// Each case writes a password, or looks like it does, and the claim does not
// hold in that language.
func TestPasswordChangeOtherLanguagesNotReported(t *testing.T) {
	GO, CS, PHP, RB, KT, JV := lexctx.LangGo, lexctx.LangCSharp, lexctx.LangPHP, lexctx.LangRuby, lexctx.LangKotlin, lexctx.LangJava
	goChange := func(extra string) string {
		return "func ChangePassword(c *gin.Context) {\n\th, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)\n\tuser.PasswordHash = string(h)\n" + extra + "\tdb.Save(&user)\n}\n"
	}
	csChange := func(extra string) string {
		return "public async Task<IActionResult> Change(ChangeModel m)\n{\n    user.PasswordHash = _hasher.HashPassword(user, m.New);\n" + extra + "    await _db.SaveChangesAsync();\n    return Ok();\n}\n"
	}
	phpChange := func(extra string) string {
		return "<?php\nclass C {\n    public function update(Request $r) {\n        $user = $r->user();\n        $user->password = Hash::make($r->new);\n" + extra + "        $user->save();\n    }\n}\n"
	}
	rbChange := func(extra string) string {
		return "class PasswordsController < ApplicationController\n  def update\n    user = current_user\n    user.password = params[:password]\n" + extra + "    user.save\n  end\nend\n"
	}
	ktChange := func(extra string) string {
		return "class S {\n    fun changePassword(user: User, plain: String) {\n        user.passwordHash = encoder.encode(plain)\n" + extra + "        repo.save(user)\n    }\n}\n"
	}
	jvChange := func(extra string) string {
		return "public class S {\n    public void changePassword(User user, String plain) {\n        user.setPassword(passwordEncoder.encode(plain));\n" + extra + "        userRepository.save(user);\n    }\n}\n"
	}
	// Each change helper reports when extra is empty: the control for the
	// invalidation cases below.
	for name, c := range map[string]pwCase{
		"go": {"", "a.go", GO, goChange(""), []int{3}}, "c#": {"", "A.cs", CS, csChange(""), []int{3}},
		"php": {"", "a.php", PHP, phpChange(""), []int{5}}, "ruby": {"", "a.rb", RB, rbChange(""), []int{4}},
		"kotlin": {"", "A.kt", KT, ktChange(""), []int{3}}, "java": {"", "A.java", JV, jvChange(""), []int{3}},
	} {
		if got := pwLines(c.path, c.lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("control %s: lines %v, want %v", name, got, c.want)
		}
	}
	for _, c := range []pwCase{
		// Invalidation, per idiom.
		{"go deletes the user's sessions", "a.go", GO, goChange("\tdb.Where(\"user_id = ?\", id).Delete(&Session{})\n"), nil},
		{"go bumps TokenVersion", "a.go", GO, goChange("\tuser.TokenVersion++\n"), nil},
		{"go revokes through a helper", "a.go", GO, goChange("\tsessions.RevokeAllForUser(ctx, user.ID)\n"), nil},
		{"go redis Del of the session key", "a.go", GO, goChange("\trdb.Del(ctx, \"session:\"+id)\n"), nil},
		{"go records PasswordChangedAt", "a.go", GO, goChange("\tuser.PasswordChangedAt = time.Now()\n"), nil},
		{"c# UpdateSecurityStampAsync", "A.cs", CS, csChange("    await _userManager.UpdateSecurityStampAsync(user);\n"), nil},
		{"c# sets SecurityStamp", "A.cs", CS, csChange("    user.SecurityStamp = Guid.NewGuid().ToString();\n"), nil},
		{"c# abandons the session", "A.cs", CS, csChange("    Session.Abandon();\n"), nil},
		{"c# clears the session", "A.cs", CS, csChange("    HttpContext.Session.Clear();\n"), nil},
		{"c# revokes refresh tokens", "A.cs", CS, csChange("    await _tokens.RevokeAllAsync(user.Id);\n"), nil},
		{"laravel logoutOtherDevices", "a.php", PHP, phpChange("        Auth::logoutOtherDevices($r->new);\n"), nil},
		{"laravel session invalidate", "a.php", PHP, phpChange("        $r->session()->invalidate();\n"), nil},
		{"laravel session regenerate", "a.php", PHP, phpChange("        $r->session()->regenerate();\n"), nil},
		{"laravel sanctum tokens delete", "a.php", PHP, phpChange("        $user->tokens()->delete();\n"), nil},
		{"laravel deletes rows of the sessions table", "a.php", PHP, phpChange("        DB::table('sessions')->where('user_id', $user->id)->delete();\n"), nil},
		{"laravel remember_token rotation", "a.php", PHP, phpChange("        $user->setRememberToken(Str::random(60));\n"), nil},
		{"laravel forceFill with remember_token", "a.php", PHP,
			"<?php\nfunction reset($user, $password) {\n    $user->forceFill(['password' => Hash::make($password), 'remember_token' => Str::random(60)])->save();\n}\n", nil},
		{"rails sign_out_all_scopes", "a.rb", RB, rbChange("    sign_out_all_scopes\n"), nil},
		{"rails reset_session", "a.rb", RB, rbChange("    reset_session\n"), nil},
		{"rails sessions destroy_all", "a.rb", RB, rbChange("    user.sessions.destroy_all\n"), nil},
		{"rails regenerate_auth_token", "a.rb", RB, rbChange("    user.regenerate_auth_token\n"), nil},
		{"rails invalidate_all_sessions!", "a.rb", RB, rbChange("    user.invalidate_all_sessions!\n"), nil},
		{"rails update_column session_token", "a.rb", RB, rbChange("    user.update_column(:session_token, SecureRandom.hex(20))\n"), nil},
		{"kotlin SessionRegistry expireNow", "A.kt", KT, ktChange("        sessionRegistry.getAllSessions(user, false).forEach { it.expireNow() }\n"), nil},
		{"kotlin tokenRepository deleteAllByUser", "A.kt", KT, ktChange("        tokenRepository.deleteAllByUser(user)\n"), nil},
		{"kotlin tokenVersion++", "A.kt", KT, ktChange("        user.tokenVersion++\n"), nil},
		{"kotlin passwordChangedAt", "A.kt", KT, ktChange("        user.passwordChangedAt = Instant.now()\n"), nil},
		{"java SessionInformation expireNow", "A.java", JV, jvChange("        sessionRegistry.getAllSessions(user, false).forEach(SessionInformation::expireNow);\n"), nil},
		{"java FindByIndexNameSessionRepository", "A.java", JV, jvChange("        findByIndexNameSessionRepository.findByPrincipalName(user.getName()).keySet().forEach(sessionRepository::deleteById);\n"), nil},
		{"java refreshTokenRepository delete", "A.java", JV, jvChange("        refreshTokenRepository.delete(user.getId());\n"), nil},
		{"java tokenVersion", "A.java", JV, jvChange("        user.setTokenVersion(user.getTokenVersion() + 1);\n"), nil},
		{"java passwordChangedAt", "A.java", JV, jvChange("        user.setPasswordChangedAt(Instant.now());\n"), nil},

		// Framework APIs that rotate on their own.
		{"identity ChangePasswordAsync", "A.cs", CS,
			"public async Task<IActionResult> Change(ChangeModel m)\n{\n    var r = await _userManager.ChangePasswordAsync(user, m.Old, m.New);\n    await _db.SaveChangesAsync();\n    return Ok();\n}\n", nil},
		{"identity ResetPasswordAsync", "A.cs", CS,
			"public async Task<IActionResult> Reset(ResetModel m)\n{\n    var r = await _userManager.ResetPasswordAsync(user, m.Token, m.New);\n    return Ok();\n}\n", nil},
		{"identity ChangePasswordAsync beside a hash attribute", "A.cs", CS,
			"public async Task Change(User user, string n)\n{\n    user.PasswordHash = _hasher.HashPassword(user, n);\n    await _userManager.ChangePasswordAsync(user, o, n);\n    await _db.SaveChangesAsync();\n}\n", nil},
		{"devise update_with_password", "a.rb", RB,
			"class RegistrationsController < ApplicationController\n  def update\n    current_user.update_with_password(password: params[:password], current_password: params[:current])\n  end\nend\n", nil},
		{"devise reset_password", "a.rb", RB,
			"class PasswordsController < ApplicationController\n  def update\n    user.reset_password(params[:password], params[:password_confirmation])\n    user.save\n  end\nend\n", nil},
		{"devise reset_password! beside an attribute write and a save", "a.rb", RB,
			"class PasswordsController < ApplicationController\n  def update\n    user.password = params[:password]\n    user.reset_password!(params[:password], params[:password_confirmation])\n    user.save\n  end\nend\n", nil},
		{"devise model file", "app/models/user.rb", RB,
			"class User < ApplicationRecord\n  devise :database_authenticatable, :registerable, :recoverable\n  def change_password(pw)\n    self.password = pw\n    save\n    update(password: pw)\n  end\nend\n", nil},

		// Account creation.
		{"go Register", "a.go", GO, "func Register(c *gin.Context) {\n\th, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)\n\tuser := User{Email: e, PasswordHash: string(h)}\n\tdb.Save(&user)\n}\n", nil},
		{"go Create then Save", "a.go", GO, "func (s *Svc) Provision(e, pw string) error {\n\th, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)\n\tu := &User{Email: e}\n\tu.PasswordHash = string(h)\n\tif err := s.db.Create(u).Error; err != nil {\n\t\treturn err\n\t}\n\treturn s.db.Save(&Profile{UserID: u.ID}).Error\n}\n", nil},
		{"go INSERT INTO with an attribute write", "a.go", GO, "func (r *Repo) Provision(u *User, p string) error {\n\th, _ := bcrypt.GenerateFromPassword([]byte(p), 12)\n\tu.PasswordHash = string(h)\n\t_, err := r.db.Exec(\"INSERT INTO users (email, password_hash) VALUES ($1, $2)\", u.Email, u.PasswordHash)\n\treturn err\n}\n", nil},
		{"c# Signup", "A.cs", CS, "public async Task<IActionResult> Signup(Model m)\n{\n    var user = new ApplicationUser { Email = m.Email };\n    user.PasswordHash = _hasher.HashPassword(user, m.Password);\n    await _db.SaveChangesAsync();\n    return Ok();\n}\n", nil},
		{"c# Users.Add", "A.cs", CS, "public async Task Provision(string e, string p)\n{\n    var u = new User();\n    u.PasswordHash = _hasher.HashPassword(u, p);\n    _db.Users.Add(u);\n    await _db.SaveChangesAsync();\n}\n", nil},
		{"php User::create", "a.php", PHP, "<?php\nclass C {\n    public function store(Request $r) {\n        $user = User::create(['email' => $r->email, 'password' => Hash::make($r->password)]);\n        $user->save();\n    }\n}\n", nil},
		{"php register", "a.php", PHP, "<?php\nclass C {\n    public function register(Request $r) {\n        $user = new User;\n        $user->password = Hash::make($r->password);\n        $user->save();\n    }\n}\n", nil},
		{"rails create action", "a.rb", RB, "class UsersController < ApplicationController\n  def create\n    user = User.new\n    user.password = params[:password]\n    user.save\n  end\nend\n", nil},
		{"rails User.create", "a.rb", RB, "class Signup\n  def call(email, pw)\n    User.create(email: email, password: pw)\n  end\nend\n", nil},
		{"rails sign_up", "a.rb", RB, "class Signup\n  def sign_up(user, pw)\n    user.password = pw\n    user.save\n  end\nend\n", nil},
		{"kotlin register", "A.kt", KT, "class S {\n    fun registerUser(plain: String) {\n        val u = User()\n        u.passwordHash = encoder.encode(plain)\n        repo.save(u)\n    }\n}\n", nil},
		{"kotlin builder without a lookup", "A.kt", KT, "class S {\n    fun add(plain: String) {\n        val u = User.builder().email(e).build()\n        u.password = encoder.encode(plain)\n        repo.save(u)\n    }\n}\n", nil},
		{"java new User", "A.java", JV, "public class S {\n    public void add(String plain) {\n        User u = new User();\n        u.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(u);\n    }\n}\n", nil},
		{"java create in the name", "A.java", JV, "public class S {\n    public void createAdmin(String plain) {\n        User u = lookup();\n        u.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(u);\n    }\n}\n", nil},
		{"java builder without a lookup", "A.java", JV, "public class S {\n    public void onboard(String plain) {\n        User u = User.builder().password(passwordEncoder.encode(plain)).build();\n        u.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(u);\n    }\n}\n", nil},

		// Java and Kotlin: mappers, binders and setters are not password changes.
		{"java mapper copies the DTO, no hash", "A.java", JV, "public class UserMapper {\n    public User toEntity(UserDto dto) {\n        User u = new User();\n        u.setPassword(dto.getPassword());\n        return u;\n    }\n}\n", nil},
		{"java binder with a save but no hash", "A.java", JV, "public class S {\n    public void update(User u, UserForm form) {\n        u.setPassword(form.getPassword());\n        userRepository.save(u);\n    }\n}\n", nil},
		{"java hash but no save", "A.java", JV, "public class S {\n    public User prepare(User u, String plain) {\n        u.setPassword(passwordEncoder.encode(plain));\n        return u;\n    }\n}\n", nil},
		{"java hash-named setter taking a parameter, with a save", "A.java", JV, "public class S {\n    public void update(User u, String hash) {\n        u.setPasswordHash(hash);\n        userRepository.save(u);\n    }\n}\n", nil},
		{"java hash and save in different methods", "A.java", JV, "public class S {\n    public User prepare(User u, String plain) {\n        u.setPassword(passwordEncoder.encode(plain));\n        return u;\n    }\n    public void persist(User u) {\n        userRepository.save(u);\n    }\n}\n", nil},
		{"java a Base64 encoder is not a hasher", "A.java", JV, "public class S {\n    public void update(User u, String raw) {\n        u.setPassword(base64Encoder.encode(raw));\n        userRepository.save(u);\n    }\n}\n", nil},
		{"kotlin mapper, no hash", "A.kt", KT, "class UserMapper {\n    fun apply(u: User, dto: UserDto) {\n        u.password = dto.password\n        repo.save(u)\n    }\n}\n", nil},
		{"kotlin hash but no save", "A.kt", KT, "class S {\n    fun prepare(u: User, plain: String): User {\n        u.password = encoder.encode(plain)\n        return u\n    }\n}\n", nil},

		// A plain password column needs a hash value; the rest is the shared claim.
		{"go binder: Password copied from a request", "a.go", GO, "func Bind(u *User, req Req) {\n\tu.Password = req.Password\n\tdb.Save(u)\n}\n", nil},
		{"c# binder: Password copied from a model", "A.cs", CS, "public async Task Bind(User u, Model m)\n{\n    u.Password = m.Password;\n    await _db.SaveChangesAsync();\n}\n", nil},
		{"php binder: password copied from the request", "a.php", PHP, "<?php\nfunction bind($u, $r) {\n    $u->password = $r->password;\n    $u->save();\n}\n", nil},
		{"go hash written but nothing persists", "a.go", GO, "func Hash(u *User, pw string) {\n\th, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)\n\tu.PasswordHash = string(h)\n}\n", nil},
		{"rails assignment but no save", "a.rb", RB, "class S\n  def prepare(user, pw)\n    user.password = pw\n    user\n  end\nend\n", nil},
		{"php attribute but nothing persists", "a.php", PHP, "<?php\nfunction prepare($u, $pw) {\n    $u->password = Hash::make($pw);\n    return $u;\n}\n", nil},
		{"ruby smtp config, not a user", "a.rb", RB, "class Mailer\n  def configure\n    smtp = { address: 'x', password: ENV['P'] }\n    settings.save\n  end\nend\n", nil},
		{"php hash column cleared to null", "a.php", PHP, "<?php\nfunction clear($u) {\n    $u->password_hash = null;\n    $u->save();\n}\n", nil},
		{"go a longer name is not the hash", "a.go", GO, "func F(u *User) {\n\tu.PasswordHashAlgorithm = \"argon2\"\n\tdb.Save(u)\n}\n", nil},
		{"go comment", "a.go", GO, "func F(u *User) {\n\t// u.PasswordHash = h; db.Save(u)\n\tdb.Save(u)\n}\n", nil},
		{"php in a string", "a.php", PHP, "<?php\nfunction f($u) {\n    $doc = '$u->password_hash = x';\n    $u->save();\n}\n", nil},

		// Invalidation recorded as a quoted key.
		{"php quoted passwordChangedAt key", "a.php", PHP, "<?php\nfunction change($account, $new) {\n    $account->update(['password' => password_hash($new, PASSWORD_DEFAULT), 'passwordChangedAt' => gmdate('c')]);\n}\n", nil},
		{"php quoted tokens_valid_after key", "a.php", PHP, "<?php\nfunction change($account, $new) {\n    $account->update([\"password\" => Hash::make($new), \"tokens_valid_after\" => now()]);\n}\n", nil},
		{"go quoted password_changed_at in a map", "a.go", GO, "func Change(id int, pw string) error {\n\th, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)\n\treturn db.Model(&User{}).Where(\"id = ?\", id).Updates(map[string]any{\"password_hash\": string(h), \"password_changed_at\": time.Now()}).Error\n}\n", nil},
		{"ruby quoted token_version key", "a.rb", RB, "class S\n  def change(user, pw)\n    user.update(password: pw, 'token_version' => user.token_version + 1)\n  end\nend\n", nil},
		// Creation through a constructed record, and provisioning contexts.
		{"go Save of a User literal", "a.go", GO, "func (s *S) Apply(ctx context.Context, e, pw string) error {\n\th, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)\n\tu, err := s.repo.Save(ctx, user.User{ID: id, Email: e, PasswordHash: string(h)})\n\t_ = u\n\treturn err\n}\n", nil},
		{"go bootstrap function", "a.go", GO, "func EnsureBootstrapAdmin(ctx context.Context) error {\n\th, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)\n\tadmin.PasswordHash = string(h)\n\treturn db.Save(admin).Error\n}\n", nil},
		{"go provisioning word in the name", "a.go", GO, "func provisionOperator(ctx context.Context) error {\n\th, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)\n\top.PasswordHash = string(h)\n\treturn db.Save(op).Error\n}\n", nil},
		{"java sync service class", "DirectorySyncService.java", JV, "public class DirectorySyncService {\n    public void apply(User u, String plain) {\n        u.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(u);\n    }\n}\n", nil},
		{"java import method", "CsvService.java", JV, "public class CsvService {\n    public void importRow(User u, String plain) {\n        u.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(u);\n    }\n}\n", nil},
		{"kotlin bootstrap class", "BureauAccessBootstrap.kt", KT, "class BureauAccessBootstrap(val repo: R, val encoder: PasswordEncoder) {\n    fun run(u: User, plain: String) {\n        u.password = encoder.encode(plain)\n        repo.save(u)\n    }\n}\n", nil},
		{"kotlin save of a User constructor", "A.kt", KT, "class S {\n    fun apply(e: String, plain: String) {\n        val hash = encoder.encode(plain)\n        draft.password = hash\n        repo.save(User(e, hash))\n    }\n}\n", nil},
		{"java save of new User", "A.java", JV, "public class S {\n    public void apply(String plain) {\n        String h = passwordEncoder.encode(plain);\n        userRepository.save(new User(email, h));\n        other.setPassword(h);\n    }\n}\n", nil},
		{"c# sync class", "UserSyncJob.cs", CS, "class UserSyncJob {\n  public async Task Apply(User u, string p) {\n    u.PasswordHash = _hasher.HashPassword(u, p);\n    await _db.SaveChangesAsync();\n  }\n}\n", nil},
		// The repository layer: handed a hash, only persisting it.
		{"go repository receives the hash", "a.go", GO, "func (r *UserRepo) UpdatePasswordHash(ctx context.Context, id uuid.UUID, hash []byte) error {\n\treturn r.q.UpdateUserPasswordHash(ctx, db.Params{ID: id, PasswordHash: hash})\n}\n", nil},
		{"go sql receives the hash", "a.go", GO, "func (r *Repo) UpdatePassword(ctx context.Context, id int64, hash string) error {\n\t_, err := r.db.ExecContext(ctx, \"UPDATE users SET password_hash = $1 WHERE id = $2\", hash, id)\n\treturn err\n}\n", nil},
		{"c# repository receives the hash", "A.cs", CS, "public async Task SetPassword(int id, string hash)\n{\n    await _db.Users.Where(u => u.Id == id).ExecuteUpdateAsync(s => s.SetProperty(u => u.PasswordHash, hash));\n}\n", nil},
		{"php repository receives the hash", "a.php", PHP, "<?php\nclass R {\n    public function setHash($user, $hash) {\n        $user->password_hash = $hash;\n        $user->save();\n    }\n}\n", nil},

		// Setter-form revocation of a session or token record.
		{"java loop revokes sessions with setRevokedAt", "A.java", JV, "public class S {\n    public void resetPassword(User user, String plain) {\n        user.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(user);\n        for (AuthSession session : authSessionRepository.findAll()) {\n            if (session.getUserAccountId().equals(user.getId()) && session.getRevokedAt() == null) {\n                session.setRevokedAt(Instant.now());\n                authSessionRepository.save(session);\n            }\n        }\n    }\n}\n", nil},
		{"java setRevoked(true) on a typed loop variable", "A.java", JV, "public class S {\n    public void change(User user, String plain) {\n        user.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(user);\n        for (RefreshToken t : tokens.findByUser(user)) {\n            t.setRevoked(true);\n        }\n    }\n}\n", nil},
		{"java receiver named by its declared type", "A.java", JV, "public class S {\n    public void change(User user, String plain) {\n        user.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(user);\n        AuthSession s = store.latest(user);\n        s.setRevoked(true);\n    }\n}\n", nil},
		{"java setExpired(true)", "A.java", JV, "public class S {\n    public void change(User user, String plain) {\n        user.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(user);\n        apiKey.setExpired(true);\n    }\n}\n", nil},
		{"java setActive(false) on a session", "A.java", JV, "public class S {\n    public void change(User user, String plain) {\n        user.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(user);\n        session.setActive(false);\n    }\n}\n", nil},
		{"kotlin revokedAt assignment on a session", "A.kt", KT, "class S {\n    fun change(user: User, plain: String) {\n        user.password = encoder.encode(plain)\n        repo.save(user)\n        sessions.forEach { s: AuthSession -> s.revokedAt = Instant.now() }\n        authSession.revokedAt = Instant.now()\n    }\n}\n", nil},
		{"go RevokedAt on a session", "a.go", GO, "func Change(u *User, pw string) error {\n\th, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)\n\tu.PasswordHash = string(h)\n\tfor _, s := range sessions {\n\t\ts.RevokedAt = time.Now()\n\t}\n\treturn db.Save(u).Error\n}\n", nil},
		{"c# RevokedAt on a session", "A.cs", CS, "class A {\n  public async Task Change(User u, string p) {\n    u.PasswordHash = _hasher.HashPassword(u, p);\n    foreach (var session in sessions) { session.RevokedAt = DateTime.UtcNow; }\n    await _db.SaveChangesAsync();\n  }\n}\n", nil},
		{"php revoked_at on a session", "a.php", PHP, "<?php\nfunction change($u, $p) {\n    $u->password = Hash::make($p);\n    $session->revoked_at = now();\n    $u->save();\n}\n", nil},
		{"ruby session update revoked_at", "a.rb", RB, "class S\n  def change(user, pw)\n    user.update(password: pw)\n    session.update(revoked_at: Time.current)\n  end\nend\n", nil},
		// Invite acceptance and registration completion set a first password.
		{"java acceptInvite", "A.java", JV, "public class S {\n    public void acceptInvite(User u, String plain) {\n        u.setPassword(passwordEncoder.encode(plain));\n        userRepository.save(u);\n    }\n}\n", nil},
		{"go accept_invitation word match", "a.go", GO, "func AcceptInvitation(u *User, pw string) error {\n\th, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)\n\tu.PasswordHash = string(h)\n\treturn db.Save(u).Error\n}\n", nil},
		{"php completeRegistration", "a.php", PHP, "<?php\nclass C {\n    public function completeRegistration($u, $p) {\n        $u->password = Hash::make($p);\n        $u->save();\n    }\n}\n", nil},
		{"ruby complete_signup", "a.rb", RB, "class S\n  def complete_signup(user, pw)\n    user.update(password: pw)\n  end\nend\n", nil},
		{"c# ActivateAccount", "A.cs", CS, "class A {\n  public async Task ActivateAccount(User u, string p) {\n    u.PasswordHash = _hasher.HashPassword(u, p);\n    await _db.SaveChangesAsync();\n  }\n}\n", nil},
		{"kotlin finishOnboarding", "A.kt", KT, "class S {\n    fun finishOnboarding(u: User, plain: String) {\n        u.password = encoder.encode(plain)\n        repo.save(u)\n    }\n}\n", nil},

		// Not server code under test.
		{"go test file", "svc/user_test.go", GO, goChange(""), nil},
		{"c# tests project", "App.Tests/AccountTests.cs", CS, csChange(""), nil},
		{"c# tests suffix", "Account/AccountControllerTests.cs", CS, csChange(""), nil},
		{"php tests dir", "tests/Feature/PasswordTest.php", PHP, phpChange(""), nil},
		{"php factory", "database/factories/UserFactory.php", PHP, phpChange(""), nil},
		{"php seeder", "database/seeders/UserSeeder.php", PHP, phpChange(""), nil},
		{"rails migration", "db/migrate/20240101_passwords.rb", RB, rbChange(""), nil},
		{"rails seeds", "db/seeds.rb", RB, rbChange(""), nil},
		{"rails spec", "spec/controllers/passwords_spec.rb", RB, rbChange(""), nil},
		{"rails spec support", "spec/support/helpers.rb", RB, rbChange(""), nil},
		{"java test", "src/test/java/UserServiceTest.java", JV, jvChange(""), nil},
		{"java test by name", "src/main/java/UserServiceTests.java", JV, jvChange(""), nil},
		{"kotlin test", "src/test/kotlin/UserServiceTest.kt", KT, ktChange(""), nil},
		{"go vendored", "vendor/x/y.go", GO, goChange(""), nil},
		{"go seed", "cmd/seed/main.go", GO, goChange(""), nil},
	} {
		if got := pwLines(c.path, c.lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPasswordChangeOtherLanguagesFindingFields(t *testing.T) {
	src := "func ChangePassword(u *User, p string) {\n\th, _ := bcrypt.GenerateFromPassword([]byte(p), 12)\n\tu.PasswordHash = string(h)\n\tdb.Save(u)\n}\n"
	fs := scanPasswordChange("svc/user.go", lexctx.LangGo, []byte(src))
	if len(fs) != 1 || fs[0].RuleID != StaleSessionRuleID || fs[0].Metadata["cwe"] != "CWE-613" || fs[0].Metadata["language"] == "" {
		t.Errorf("findings = %+v", fs)
	}
}

// Every language reaches the rule through a scan, not only through the
// function the table tests call.
func TestPasswordChangeRunsInAScanForEveryLanguage(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"h.go":     "package h\n\nfunc Change(u *User, p string) {\n\th, _ := bcrypt.GenerateFromPassword([]byte(p), 12)\n\tu.PasswordHash = string(h)\n\tdb.Save(u)\n}\n",
		"A.cs":     "class A {\n  public async Task Change(User u, string p) {\n    u.PasswordHash = _hasher.HashPassword(u, p);\n    await _db.SaveChangesAsync();\n  }\n}\n",
		"a.php":    "<?php\nclass A {\n  public function change($u, $p) {\n    $u->password = Hash::make($p);\n    $u->save();\n  }\n}\n",
		"a.rb":     "class A\n  def change(u, p)\n    u.password = p\n    u.save\n  end\nend\n",
		"T.java":   "class T {\n  void change(User u, String p) {\n    u.setPassword(passwordEncoder.encode(p));\n    userRepository.save(u);\n  }\n}\n",
		"T.kt":     "class T {\n  fun change(u: User, p: String) {\n    u.password = encoder.encode(p)\n    repo.save(u)\n  }\n}\n",
		"clean.go": "package h\n\nfunc Change(u *User, p string) {\n\th, _ := bcrypt.GenerateFromPassword([]byte(p), 12)\n\tu.PasswordHash = string(h)\n\tdb.Save(u)\n\tsessions.RevokeAll(u.ID)\n}\n",
	}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, f := range scanRoot(t, dir, false) {
		if f.RuleID == StaleSessionRuleID {
			got = append(got, f.Location.FilePath)
		}
	}
	sort.Strings(got)
	if want := []string{"A.cs", "T.java", "T.kt", "a.php", "a.rb", "h.go"}; !slices.Equal(got, want) {
		t.Errorf("files = %v, want %v", got, want)
	}
}
