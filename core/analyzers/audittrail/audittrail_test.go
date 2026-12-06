package audittrail

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/lexctx"
)

// sibling is a function, appended after the case's code, that makes an audit
// call, so that the file gate is met and the case is about its own function.
var sibling = map[lexctx.Lang]string{
	lexctx.LangJavaScript: "\nexport async function zzAudited() { await audit('x'); }\n",
	lexctx.LangPython:     "\ndef zz_audited():\n    audit('x')\n",
	lexctx.LangJava:       "\nclass ZZ {\n    public void zzAudited() { audit(\"x\"); }\n}\n",
	lexctx.LangKotlin:     "\nfun zzAudited() { audit(\"x\") }\n",
	lexctx.LangGo:         "\nfunc zzAudited() { audit(\"x\") }\n",
	lexctx.LangCSharp:     "\npublic class ZZ {\n    public void ZzAudited() { Audit(\"x\"); }\n}\n",
	lexctx.LangPHP:        "\nfunction zzAudited() { audit('x'); }\n",
	lexctx.LangRuby:       "\ndef zz_audited\n  audit('x')\nend\n",
}

func lines(path string, lang lexctx.Lang, src string) []int {
	var out []int
	for _, f := range ScanFile(path, lang, []byte(src+sibling[lang])) {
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
		{"express delete user with console.log only", "routes/users.ts", lexctx.LangJavaScript, `
router.delete('/users/:id', requireRole('admin'), async (req, res) => {
  const user = await userRepo.findOneBy({ id: req.params.id });
  await userRepo.remove(user);
  console.log('deleted user', user.id);
  res.status(204).end();
});`, []int{4}},
		{"same handler with an audit call is fine", "routes/users.ts", lexctx.LangJavaScript, `
router.delete('/users/:id', requireRole('admin'), async (req, res) => {
  const user = await userRepo.findOneBy({ id: req.params.id });
  await userRepo.remove(user);
  await audit(req, 'user.delete', 'user', user.id);
  res.status(204).end();
});`, nil},
		{"auditLog repository create counts as an audit call", "routes/users.ts", lexctx.LangJavaScript, `
router.delete('/users/:id', async (req, res) => {
  await userRepo.remove(user);
  await auditRepo().create({ action: 'user.delete' });
});`, nil},
		{"Auditable is not an audit call", "routes/users.ts", lexctx.LangJavaScript, `
router.delete('/users/:id', async (req, res) => {
  await userRepo.remove(user);
  addAuditableFields(form);
});`, []int{3}},
		{"nest service role change via drizzle", "users/users.service.ts", lexctx.LangJavaScript, `
export class UsersService {
  async promote(id: number) {
    await db.update(users).set({ role: 'teaching_assistant' }).where(eq(users.id, id));
    this.logger.log('promoted ' + id);
  }
  async rename(id: number, name: string) {
    await this.audit.record('user.rename', id);
    await db.update(users).set({ name }).where(eq(users.id, id));
  }
}`, []int{4}},
		{"prisma status update on a multi-line call", "routes/disputes.ts", lexctx.LangJavaScript, `
router.post('/disputes/:id/close', async (req, res) => {
  await prisma.dispute.update({
    where: { id: dispute.id },
    data: { status: 'closed' },
  });
});`, nil},
		{"prisma user deactivation", "routes/users.ts", lexctx.LangJavaScript, `
router.post('/users/:id/suspend', async (req, res) => {
  await prisma.user.update({
    where: { id: req.params.id },
    data: { isActive: false },
  });
});`, []int{3}},
		{"login timestamp is not privileged", "routes/auth.ts", lexctx.LangJavaScript, `
router.post('/login', async (req, res) => {
  await prisma.user.update({ where: { id: user.id }, data: { lastLoginAt: new Date(), status: 'online' } });
});`, nil},
		{"session cleanup is housekeeping", "routes/auth.ts", lexctx.LangJavaScript, `
router.post('/logout', async (req, res) => {
  await prisma.session.deleteMany({ where: { token } });
});`, nil},
		{"array remove is not the data layer", "services/cart.service.ts", lexctx.LangJavaScript, `
export class ListService {
  async drop(items, x) {
    items.remove(x);
  }
}`, nil},
		{"delete on a multi-line drizzle chain", "lib/actions.ts", lexctx.LangJavaScript, `
export async function purgeCourse(courseId: number) {
  await db
    .delete(documents)
    .where(eq(documents.courseId, courseId));
}`, []int{4}},

		{"sql insert into an audit table counts", "routes/users.ts", lexctx.LangJavaScript, `
router.delete('/users/:id', async (req, res) => {
  await userRepo.remove(user);
  await pool.query("INSERT INTO audit_log (action) VALUES ('user.delete')");
});`, nil},
		{"refresh-token repository delete is housekeeping", "routes/auth.ts", lexctx.LangJavaScript, `
router.post('/logout', async (req, res) => {
  await refreshTokenRepo.delete({ userId: req.user.id });
});`, nil},
		{"deleting the sessions table is housekeeping", "routes/auth.ts", lexctx.LangJavaScript, `
router.post('/logout-all', async (req, res) => {
  await db.delete(sessions).where(eq(sessions.userId, req.user.id));
});`, nil},
		{"setting a role while creating a user is not a change", "users/users.service.ts", lexctx.LangJavaScript, `
export class UsersService {
  async createUser(dto) {
    const user = new User();
    user.role = dto.role;
    return this.repo.insert(user);
  }
}`, nil},
		{"a non-account property is not an access change", "services/settings.service.ts", lexctx.LangJavaScript, `
export class SettingsService {
  async toggle() {
    config.status = 'maintenance';
  }
}`, nil},
		{"the service's own update method may audit inside", "users/users.service.ts", lexctx.LangJavaScript, `
export class UsersService {
  async toggleActive(userId) {
    return this.update(userId, { isActive: false });
  }
}`, nil},
		{"a raw SQL string update is not read", "routes/users.ts", lexctx.LangJavaScript, `
router.post('/users/:id/suspend', async (req, res) => {
  await db.update("UPDATE users SET status = 'suspended' WHERE id = $1");
});`, nil},
		{"saving a new object literal is a create", "users/users.service.ts", lexctx.LangJavaScript, `
export class UsersService {
  async handle(email) {
    await this.userRepo.save({ email, role: 'member' });
  }
}`, nil},
		{"saving an existing record by id is a change", "users/users.service.ts", lexctx.LangJavaScript, `
export class UsersService {
  async demote(id) {
    await this.userRepo.save({ id, role: 'member' });
  }
}`, []int{4}},
		{"a ticket update filtered by user is not an account change", "tickets/tickets.service.ts", lexctx.LangJavaScript, `
export class TicketsService {
  async close(userId) {
    await this.prisma.ticket.update({ where: { userId }, data: { status: 'closed' } });
  }
}`, nil},

		// ---- Java / Kotlin
		{"spring service disables a user", "svc/UserAdminService.java", lexctx.LangJava, `
public class UserAdminService {
    public User disable(Long id) {
        User u = users.findById(id).orElseThrow();
        u.setStatus(UserStatus.DISABLED);
        return users.save(u);
    }
    public void rename(Long id, String n) {
        auditService.record("user.rename", id);
    }
}`, []int{5}},
		{"http response status is not record state", "web/AdminController.java", lexctx.LangJava, `
public class AdminController {
    public void deny(HttpServletResponse response) {
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
    }
}`, nil},
		{"service call with two arguments may audit inside", "web/AdminController.java", lexctx.LangJava, `
public class AdminController {
    public String toggle(Long id, boolean on) {
        userService.setEnabled(id, on);
        return "redirect:/admin";
    }
}`, nil},
		{"a non-account status is workflow, not access", "service/ImportService.java", lexctx.LangJava, `
public class ImportService {
    public void start(ImportJob job) {
        job.setStatus("RUNNING");
    }
}`, nil},
		{"a single-argument service call may audit inside", "web/AdminController.java", lexctx.LangJava, `
public class AdminController {
    public String promote(Role role) {
        userService.setRole(role);
        return "redirect:/admin";
    }
}`, nil},
		{"a two-argument setter on an account collection is a service method", "web/AdminController.java", lexctx.LangJava, `
public class AdminController {
    public String toggle(Long id, boolean on) {
        members.setEnabled(id, on);
        return "redirect:/admin";
    }
}`, nil},
		{"repository delete", "service/ContactService.java", lexctx.LangJava, `
public class ContactService {
    public void remove(Long id) {
        contactRepository.deleteById(id);
    }
}`, []int{4}},
		{"kotlin role assignment", "service/MemberService.kt", lexctx.LangKotlin, `
class MemberService {
    fun promote(member: Member) {
        member.role = Role.ADMIN
        repo.save(member)
    }
}`, []int{4}},

		// ---- Python
		{"django queryset delete", "clinic/views.py", lexctx.LangPython, `
def delete_patient(request, pk):
    Patient.objects.filter(pk=pk).delete()
    return redirect("patients")
`, []int{3}},
		{"sqlalchemy session delete is the data layer", "app/services.py", lexctx.LangPython, `
def remove_user(user_id):
    user = db.session.get(User, user_id)
    db.session.delete(user)
    db.session.commit()
`, []int{4}},
		{"django superuser flag", "accounts/views.py", lexctx.LangPython, `
def grant_admin(request, pk):
    user = User.objects.get(pk=pk)
    user.is_superuser = True
    user.save()
`, []int{4}},
		{"a template context update is a dict", "clinic/views.py", lexctx.LangPython, `
def dashboard(request):
    context.update({"status": "active", "user": request.user})
    return render(request, "d.html", context)
`, nil},
		{"self assignment inside a model is not a privileged change", "accounts/services.py", lexctx.LangPython, `
class Account:
    def activate(self):
        self.status = "active"
`, nil},
		{"python audit helper", "accounts/views.py", lexctx.LangPython, `
def grant_admin(request, pk):
    user = User.objects.get(pk=pk)
    user.is_superuser = True
    user.save()
    log_audit(request.user, "grant_admin", user)
`, nil},

		// ---- Go
		{"gorm delete of a user", "internal/handlers/users.go", lexctx.LangGo, `
func DeleteUser(c *gin.Context) {
	var user User
	db.Delete(&user, c.Param("id"))
	c.Status(204)
}

func Rename(c *gin.Context) {
	audit.Record(c, "user.rename")
}`, []int{4}},
		{"gorm update of the role column", "internal/handlers/users.go", lexctx.LangGo, `
func Promote(c *gin.Context) {
	db.Model(&user).Update("role", "admin")
}`, []int{3}},
		{"go role field assignment", "internal/handlers/users.go", lexctx.LangGo, `
func Promote(w http.ResponseWriter, r *http.Request) {
	user.Role = "admin"
	store.Save(user)
}`, []int{3}},

		// ---- C#
		{"ef core remove", "Controllers/UsersController.cs", lexctx.LangCSharp, `
public class UsersController : Controller
{
    public async Task<IActionResult> Delete(int id)
    {
        var u = await _db.Users.FindAsync(id);
        _db.Users.Remove(u);
        await _db.SaveChangesAsync();
        return NoContent();
    }
}`, []int{7}},
		{"ef core with audit entry", "Controllers/UsersController.cs", lexctx.LangCSharp, `
public class UsersController : Controller
{
    public async Task<IActionResult> Delete(int id)
    {
        _db.Users.Remove(u);
        _db.AuditLogs.Add(new AuditLog { Action = "user.delete" });
        await _db.SaveChangesAsync();
        return NoContent();
    }
}`, nil},

		// ---- PHP
		{"eloquent user delete", "app/Http/Controllers/UserController.php", lexctx.LangPHP, `<?php
class UserController {
    public function destroy(User $user) {
        $user->delete();
        return redirect('/users');
    }
}`, []int{4}},
		{"eloquent role update with string key", "app/Http/Controllers/UserController.php", lexctx.LangPHP, `<?php
class UserController {
    public function promote(User $user) {
        $user->update(['role' => 'admin']);
    }
}`, []int{4}},

		// ---- Ruby
		{"rails destroy", "app/controllers/users_controller.rb", lexctx.LangRuby, `
class UsersController < ApplicationController
  def destroy
    @user = User.find(params[:id])
    @user.destroy
    redirect_to users_path
  end
end`, []int{5}},
		{"rails role update", "app/controllers/users_controller.rb", lexctx.LangRuby, `
class UsersController < ApplicationController
  def promote
    user = User.find(params[:id])
    user.update!(role: :admin)
  end
end`, []int{5}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := lines(tc.path, tc.lang, tc.src)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("lines = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestFileGate: a file that makes no audit call makes no claim; with one,
// only business files are read, not the data layer.
func TestFileGate(t *testing.T) {
	handler := `
router.delete('/users/:id', async (req, res) => {
  await userRepo.remove(user);
});`
	auditing := handler + `
router.post('/users/:id/rename', async (req, res) => {
  await audit(req, 'user.rename');
});`
	write := func(dir, rel, src string) discovery.Artifact {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		return discovery.Artifact{Path: rel, AbsPath: p}
	}
	count := func(arts ...discovery.Artifact) int {
		fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
		if err != nil {
			t.Fatal(err)
		}
		return len(fs.Findings())
	}
	dir := t.TempDir()
	if n := count(write(dir, "routes/plain.ts", handler)); n != 0 {
		t.Fatalf("file without an audit call: %d findings, want 0", n)
	}
	if n := count(write(dir, "routes/users.ts", auditing)); n != 1 {
		t.Fatalf("file that audits elsewhere: %d findings, want 1", n)
	}
	if n := count(write(dir, "services/userDao.ts", auditing)); n != 0 {
		t.Fatalf("data layer: %d findings, want 0", n)
	}
	if n := count(write(dir, "lib/util.ts", auditing)); n != 0 {
		t.Fatalf("not a handler/service file: %d findings, want 0", n)
	}
}

func TestNoAuditInFileNoClaim(t *testing.T) {
	src := "\nrouter.delete('/users/:id', async (req, res) => {\n  await userRepo.remove(user);\n});"
	if got := ScanFile("routes/users.ts", lexctx.LangJavaScript, []byte(src)); len(got) != 0 {
		t.Fatalf("file with no audit call: %d findings, want 0", len(got))
	}
}

func TestCommentIsNotAnAuditCall(t *testing.T) {
	src := "\n// TODO: audit this\nrouter.delete('/users/:id', async (req, res) => {\n  await userRepo.remove(user);\n});"
	if got := ScanFile("routes/users.ts", lexctx.LangJavaScript, []byte(src)); len(got) != 0 {
		t.Fatalf("a comment is not an audit call: %d findings, want 0", len(got))
	}
}

func TestCountAuditCalls(t *testing.T) {
	src := []byte(`audit(a); this.auditService.record(b); createAuditEntry(c); addAuditableFields(d); db.exec("INSERT INTO audit_log VALUES (1)"); getRepository(AuditLog).save(e)`)
	if n := CountAuditCalls(lexctx.LangJavaScript, src); n != 5 {
		t.Fatalf("CountAuditCalls = %d, want 5", n)
	}
}

func TestRuleCatalogued(t *testing.T) {
	r, ok := NewAnalyzer().Rules().ByID(RuleID)
	if !ok || r.Metadata["cwe"] != "CWE-778" {
		t.Fatalf("%s not catalogued with CWE-778", RuleID)
	}
}
