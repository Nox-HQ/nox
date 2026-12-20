package unboundedread

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

func TestScanFile(t *testing.T) {
	cases := []struct {
		name string
		path string
		src  string
		want []int // reported lines
	}{
		// ---- reported: a request handler's file reads a whole table ----
		{"spring findAll", "src/main/java/a/UserController.java", `@RestController
class UserController {
  @GetMapping("/users")
  public List<User> all() {
    return userRepository.findAll();
  }
}`, []int{5}},
		{"spring findAll then stream filter", "src/main/java/a/MatterController.java", `class MatterController {
  @GetMapping("/m")
  public String m(Model model) {
    model.addAttribute("attorneys", userRepository.findAll().stream()
        .filter(u -> u.isAttorney()).toList());
    return "m";
  }
}`, []int{4}},
		{"jpa getResultList", "src/main/java/a/MessageResource.java", `@Path("/messages")
class MessageResource {
  @GET
  public List<Message> list(@QueryParam("t") long t) {
    return em.createNamedQuery("Message.byThread", Message.class)
        .setParameter("threadId", t)
        .getResultList();
  }
}`, []int{7}},
		{"mybatis-plus service list", "src/main/java/a/RoleController.java", `class RoleController {
  @GetMapping("/all")
  public R all() { return R.ok(roleService.list()); }
}`, []int{3}},
		{"kotlin findAll", "src/main/kotlin/a/TagController.kt", `@RestController
class TagController(private val tags: TagRepository) {
  @GetMapping("/tags")
  fun all() = tags.findAll()
}`, []int{4}},
		{"servlet", "src/main/java/a/ListServlet.java", `public class ListServlet extends HttpServlet {
  protected void doGet(HttpServletRequest req, HttpServletResponse res) {
    List<Order> all = orderDao.findAll();
  }
}`, []int{3}},
		{"express prisma findMany", "src/routes/users.ts", `router.get('/users', async (req, res) => {
  const users = await prisma.user.findMany();
  res.json(users);
});`, []int{2}},
		{"nest typeorm find", "src/audit/audit.controller.ts", `@Controller('audit')
export class AuditController {
  @Get()
  list() { return this.auditRepository.find(); }
}`, []int{4}},
		{"mongoose find empty filter", "routes/items.js", `app.get('/items', async (req, res) => {
  res.json(await Item.find({}));
});`, []int{2}},
		{"flask sqlalchemy all", "app/views.py", `@app.route("/users")
def users():
    return jsonify([u.to_dict() for u in User.query.all()])
`, []int{3}},
		{"sqlalchemy session query all", "app/api.py", `@router.get("/keys")
def keys(db: Session = Depends(get_db)):
    return db.query(ApiKey).all()
`, []int{3}},
		{"django objects all consumed", "portal/views.py", `def departments(request):
    return render(request, "d.html", {"departments": Department.objects.all()})
`, []int{2}},
		{"go gorm find", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	var users []User
	db.Find(&users)
	json.NewEncoder(w).Encode(users)
}`, []int{4}},
		{"aspnet ef tolist", "Controllers/UsersController.cs", `public class UsersController : ControllerBase {
  [HttpGet]
  public async Task<IActionResult> Get() => Ok(await _context.Users.ToListAsync());
}`, []int{3}},
		{"laravel eloquent all", "app/Http/Controllers/UserController.php", `<?php
class UserController extends Controller {
  public function index() { return User::all(); }
}`, []int{3}},
		{"rails ivar all", "app/controllers/users_controller.rb", `class UsersController < ApplicationController
  def index
    @users = User.all
  end
end`, []int{3}},
		{"actix diesel load", "src/handlers.rs", `#[get("/users")]
async fn users(pool: web::Data<Pool>) -> HttpResponse {
    let all = users::table.load::<User>(&mut conn).unwrap();
    HttpResponse::Ok().json(all)
}`, []int{3}},

		{"two reads on one line are one finding", "src/main/java/a/A.java", `class A {
  @GetMapping("/a")
  Object a() { return List.of(users.findAll(), roles.findAll()); }
}`, []int{3}},
		{"a limit in the statements around is not this statement's", "src/main/java/a/A.java", `class A {
  @GetMapping("/a") List<User> a() { int limit = 5; return repo.findAll(); }
  @GetMapping("/b") List<User> b() { return repo.findAll(PageRequest.of(0, 5)).getContent(); }
}`, []int{2}},
		{"django lazy queryset assigned and chained", "portal/views.py", `def visits(request):
    qs = VisitSummary.objects.all().order_by("-id")
    return render(request, "v.html", {"visits": qs.filter(owner=request.user)})
`, nil},
		// ---- not reported ----
		{"paged spring", "src/main/java/a/UserController.java", `class UserController {
  @GetMapping("/users")
  public Page<User> all(Pageable p) { return userRepository.findAll(p); }
}`, nil},
		{"setMaxResults", "src/main/java/a/MessageResource.java", `@Path("/m")
class MessageResource {
  @GET
  public List<Message> list() {
    return em.createQuery("from Message").setMaxResults(50).getResultList();
  }
}`, nil},
		{"stream limit", "src/main/java/a/A.java", `class A {
  @GetMapping("/a")
  List<User> a() { return repo.findAll().stream().limit(20).toList(); }
}`, nil},
		{"sql limit in the query", "src/main/java/a/A.java", `class A {
  @GetMapping("/a")
  List<User> a() { return em.createQuery("select u from User u order by u.id limit 20").getResultList(); }
}`, nil},
		{"no handler in the file", "src/main/java/a/UserService.java", `@Service
class UserService {
  List<User> all() { return userRepository.findAll(); }
}`, nil},
		{"prisma take", "src/routes/users.ts", `router.get('/users', async (req, res) => {
  res.json(await prisma.user.findMany({ take: 50 }));
});`, nil},
		{"prisma no-arg in a non-handler file", "src/jobs/sync.ts", `export async function sync() {
  const users = await prisma.user.findMany();
}`, nil},
		{"mongoose find limit", "routes/items.js", `app.get('/items', async (req, res) => {
  res.json(await Item.find({}).limit(100));
});`, nil},
		{"django lazy queryset assigned then filtered", "portal/views.py", `def visits(request):
    qs = VisitSummary.objects.all()
    qs = qs.filter(owner=request.user)
    return render(request, "v.html", {"visits": qs})
`, nil},
		{"django sliced", "portal/views.py", `def latest(request):
    return render(request, "l.html", {"rows": Post.objects.all()[:20]})
`, nil},
		{"sqlalchemy limit", "app/api.py", `@router.get("/logs")
def logs(db: Session = Depends(get_db)):
    return db.query(AuditLog).limit(300).all()
`, nil},
		{"gorm limit", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	var users []User
	db.Limit(50).Find(&users)
}`, nil},
		{"ef take", "Controllers/UsersController.cs", `public class UsersController : ControllerBase {
  [HttpGet]
  public async Task<IActionResult> Get() => Ok(await _context.Users.Take(50).ToListAsync());
}`, nil},
		{"laravel paginate", "app/Http/Controllers/UserController.php", `<?php
class UserController extends Controller {
  public function index() { return User::paginate(20); }
}`, nil},
		{"rails local relation", "app/controllers/users_controller.rb", `class UsersController < ApplicationController
  def index
    users = User.all
    @users = users.where(org: current_org).page(params[:page])
  end
end`, nil},
		{"rails relation limited on the next line", "app/controllers/users_controller.rb", `class UsersController < ApplicationController
  def index
    @users = User.all
      .limit(50)
  end
end`, nil},
		{"drf get_queryset returns the lazy queryset to the framework", "clinic/views.py", `class PatientViewSet(ModelViewSet):
    def get_queryset(self):
        return PatientProfile.objects.all()
`, nil},
		{"nest controller calls its service", "src/webhooks/webhooks.controller.ts", `@Controller('webhooks')
export class WebhooksController {
  @Get()
  list() { return this.webhooksService.findAll(); }
}`, nil},
		{"sequelize model findAll", "src/routes/tasks.ts", `router.get('/tasks', async (req, res) => {
  res.json(await Task.findAll());
});`, []int{2}},
		{"array find with a callback", "src/routes/users.ts", `router.get('/u/:id', (req, res) => {
  res.json(list.find((u) => u.id === req.params.id));
});`, nil},
		// ---- #1350 review ----
		{"B1 django Paginator", "blog/views.py", `def articles(request):
    paginator = Paginator(Article.objects.all(), 25)
    return render(request, "a.html", {"page": paginator.get_page(request.GET.get("page"))})
`, nil},
		{"B2 jpa paging in earlier statements", "src/main/java/a/ArticleResource.java", `@Path("/a")
class ArticleResource {
  @GET
  public List<Article> list(@QueryParam("p") int p) {
    TypedQuery<Article> q = em.createQuery("from Article", Article.class);
    q.setFirstResult(p * 20);
    q.setMaxResults(20);
    return q.getResultList();
  }
}`, nil},
		{"B2 paging another query does not clear this one", "src/main/java/a/ArticleResource.java", `@Path("/a")
class ArticleResource {
  @GET
  public List<Article> list() {
    other.setMaxResults(20);
    TypedQuery<Article> q = em.createQuery("from Article", Article.class);
    return q.getResultList();
  }
}`, []int{7}},
		{"B2 paging in another method does not clear this one", "src/main/java/a/ArticleResource.java", `@Path("/a")
class ArticleResource {
  @GET
  public List<Article> one() { q.setMaxResults(1); return q.getSingleResult(); }
  @GET
  public List<Article> all() {
    return q.getResultList();
  }
}`, []int{7}},
		{"B3 laravel facades are not reads", "app/Http/Controllers/FormController.php", `<?php
class FormController extends Controller {
  public function store() {
    $data = Request::all();
    $name = Input::get();
    $s = Session::all();
    $c = Cookie::get();
    $cfg = Config::all();
    return Http::get();
  }
}`, nil},
		{"B3 a model next to a facade is still a read", "app/Http/Controllers/UserController.php", `<?php
class UserController extends Controller {
  public function index() { $q = Request::all(); return User::all(); }
}`, []int{3}},
		{"go: a page read earlier in the handler is not this read's limit", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	page := r.URL.Query().Get("page")
	var users []User
	db.Find(&users)
	render(w, page, users)
}`, []int{5}},
		{"go: a limit after the read is not its limit", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	var users []User
	db.Find(&users)
	if len(users) > limit {
		return
	}
}`, []int{4}},
		{"go: a limit in the chain across lines still counts", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	var users []User
	db.
		Limit(50).
		Find(&users)
}`, nil},
		{"go: a limit two lines up the chain still counts", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	var users []User
	db.Limit(50).
		Where("active").
		Find(&users)
}`, nil},
		{"jpa: paging a field's query does not clear a local's", "src/main/java/a/ArticleResource.java", `@Path("/a")
class ArticleResource {
  @GET
  public List<Article> list() {
    this.q.setMaxResults(20);
    return this.q.getResultList();
  }
}`, []int{6}},
		{"js without semicolons: an earlier take is not this read's", "src/routes/users.ts", `router.get('/users', async (req, res) => {
  const take = Number(req.query.take)
  const users = await prisma.user.findMany()
  res.json(users)
})`, []int{3}},
		{"java: a limit on the next line of the chain counts", "src/main/java/a/A.java", `class A {
  @GetMapping("/a")
  List<User> a() {
    List<User> all = repo.findAll()
        .stream()
        .limit(20)
        .toList();
    return all;
  }
}`, nil},
		{"java: a statement continued by a leading operator is one statement", "src/main/java/a/A.java", `class A {
  @GetMapping("/a")
  List<User> a() {
    return repo.findAll().stream()
        .filter(u -> u.isActive()
            || u.isAdmin())
        .limit(20).toList();
  }
}`, nil},
		{"java: a limit on the line before, in another statement, does not", "src/main/java/a/A.java", `class A {
  @GetMapping("/a")
  List<User> a() {
    int limit = 20
    return repo.findAll()
  }
}`, []int{5}},
		{"jpa: setMaxResults on the line before getResultList", "src/main/java/a/UserResource.java", `@Path("/u")
class UserResource {
  @GET
  public List<User> list() {
    return em.createQuery("select u from User u", User.class)
        .setMaxResults(20)
        .getResultList();
  }
}`, nil},
		{"jpa: a comment line between setMaxResults and getResultList", "src/main/java/a/UserResource.java", `@Path("/u")
class UserResource {
  @GET
  public List<User> list() {
    return em.createQuery("select u from User u", User.class)
        .setMaxResults(20)
        // one page

        .getResultList();
  }
}`, nil},
		{"js: a blank line inside the chain", "src/routes/users.js", `router.get('/users', async (req, res) => {
  const users = await User.find()

    .limit(20)
  res.json(users)
})`, nil},
		{"java: a comment line inside the chain", "src/main/java/a/A.java", `class A {
  @GetMapping("/a")
  List<User> a() {
    return repo.findAll()
        // only the first page
        .stream().limit(20).toList();
  }
}`, nil},
		{"java: a comment line before the read leaves the statement alone", "src/main/java/a/A.java", `class A {
  @GetMapping("/a")
  List<User> a() {
    int limit = 20;
    // everything
    return repo.findAll();
  }
}`, []int{6}},
		{"laravel: a model named like a facade", "app/Http/Controllers/EventController.php", `<?php
use App\Models\Event;
class EventController extends Controller {
  public function index() { return Event::all(); }
}`, []int{4}},
		{"laravel: the Event facade without a model import", "app/Http/Controllers/HookController.php", `<?php
use Illuminate\Support\Facades\Event;
class HookController extends Controller {
  public function index() { $l = Event::get(); return $l; }
}`, nil},
		{"laravel: an aliased model import", "app/Http/Controllers/LogController.php", `<?php
use App\Models\AuditLog as Log;
class LogController extends Controller {
  public function index() { return Log::all(); }
}`, []int{4}},
		{"rails ivar reassigned through a chain", "app/controllers/users_controller.rb", `class UsersController < ApplicationController
  def index
    @users = User.all
    @users = @users.where(org: current_org) if params[:org]
    @users = @users.page(params[:page])
  end
end`, nil},
		{"rails ivar reassigned in another action does not count", "app/controllers/users_controller.rb", `class UsersController < ApplicationController
  def index
    @users = User.all
  end
  def search
    @users = @users.page(params[:page])
  end
end`, []int{3}},
		{"rails relation chained with where", "app/controllers/users_controller.rb", `class UsersController < ApplicationController
  def index
    @users = User.all.where(org: current_org)
  end
end`, nil},
		{"rails relation chained with order", "app/controllers/users_controller.rb", `class UsersController < ApplicationController
  def index
    @users = User.all.order(:name)
  end
end`, nil},
		// ---- #1351 ----
		{"axios client calls are not routes", "src/services/catalog.js", `const api = axios.create({ baseURL: '/x' })
export async function load() {
  const remote = await api.get('/remote')
  return Item.find()
}`, nil},
		{"api router with a callback is a route", "src/routes/items.js", `api.get('/items', async (ctx) => {
  ctx.body = await Item.find()
})`, []int{2}},
		{"go struct destination is one row", "internal/http/users.go", `package http
func show(w http.ResponseWriter, r *http.Request) {
	var user User
	db.Where("id = ?", r.URL.Query().Get("id")).Find(&user)
	u := User{}
	db.Find(&u)
	p := &Profile{}
	db.Find(&p)
}`, nil},
		{"go slice destination is every row", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	var users []User
	db.Find(&users)
	all := make([]Order, 0)
	db.Find(&all)
	rows := []Item{}
	db.Find(&rows)
}`, []int{4, 6, 8}},
		{"go: the last declaration decides", "internal/http/items.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	var item Item
	db.First(&item)
	{
		item := []Item{}
		db.Find(&item)
	}
}`, []int{7}},
		{"go undeclared destination is still reported", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	db.Find(&users)
}`, []int{3}},
		{"go struct in another function does not clear", "internal/http/users.go", `package http
func one(w http.ResponseWriter, r *http.Request) {
	var users User
	db.First(&users)
}
func list(w http.ResponseWriter, r *http.Request) {
	db.Find(&users)
}`, []int{7}},
		{"mongoose cursor streams", "routes/items.js", `app.get('/items', async (req, res) => {
  const c = Item.find().cursor()
  await Item.find({}).eachAsync(async (d) => res.write(d))
  Item.find().stream().pipe(res)
})`, nil},
		{"a LIMIT in a comment is not a limit", "app/api.py", `@router.get("/logs")
def logs(db: Session = Depends(get_db)):
    return db.query(AuditLog).all()  # TODO: LIMIT 50
`, []int{3}},
		{"a LIMIT in a Go comment is not a limit", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	var users []User
	db.Find(&users) // TODO: LIMIT 50
}`, []int{4}},
		{"a LIMIT in a query string still is", "src/main/java/a/A.java", `class A {
  @GetMapping("/a")
  List<User> a() { return em.createQuery("select u from User u limit 50").getResultList(); // later: none
  }
}`, nil},
		// ---- #1361 ----
		{"go named slice type is every row", "internal/http/users.go", `package http
type Users []User
type Alias = []Order
func list(w http.ResponseWriter, r *http.Request) {
	var users Users
	db.Find(&users)
	var orders Alias
	db.Find(&orders)
	us := Users{}
	db.Find(&us)
}`, []int{6, 8, 10}},
		{"go named struct type is one row", "internal/http/users.go", `package http
type Account struct{ ID int }
func show(w http.ResponseWriter, r *http.Request) {
	var a Account
	db.Find(&a)
}`, nil},
		{"go new of a slice is every row", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	all := new([]User)
	db.Find(&all)
	one := new(User)
	db.Find(&one)
}`, []int{4}},
		{"go new of a slice shadows a struct", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	var all User
	db.First(&all)
	if true {
		all := new([]User)
		db.Find(&all)
	}
}`, []int{7}},
		{"go: a closure's declaration does not hide the outer one", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	var users []User
	check := func() {
		var users User
		db.First(&users)
	}
	check()
	db.Find(&users)
}`, []int{9}},
		{"go: an inner block's slice is still read in the block", "internal/http/users.go", `package http
func list(w http.ResponseWriter, r *http.Request) {
	var users User
	if true {
		var users []User
		db.Find(&users)
	}
	db.Find(&users)
}`, []int{6}},
		{"api route with middleware before the callback", "src/routes/users.js", `api.get('/users', auth, async (rq, rs) => {
  rs.json(await User.find())
})
api.post('/orders', requireAuth, limiter.check, function (rq, rs) {
  return Order.find()
})`, []int{2, 5}},
		{"axios with a config object or name is no route", "src/services/catalog.js", `export async function load(config) {
  await api.get('/remote', config)
  await api.post('/remote', { a: 1 }, config)
  return Item.find()
}`, nil},
		{"stream on another value does not bound the read", "routes/orders.js", `app.get('/orders', async (req, res) => {
  toStream(await Order.find()).stream(res)
})`, []int{2}},
		{"a cursor further down the chain still bounds it", "routes/items.js", `app.get('/items', async (req, res) => {
  const c = Item.find().lean().cursor()
  Item.find({}).sort({ a: 1 }).stream().pipe(res)
})`, nil},
		{"comment mentions findAll", "src/main/java/a/A.java", `class A {
  @GetMapping("/a")
  // repo.findAll() would load everything
  User a() { return repo.findById(1L).orElseThrow(); }
}`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := lines(ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src)))
			if !equal(got, tc.want) {
				t.Fatalf("lines = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFindingClaimsCWE400(t *testing.T) {
	fs := ScanFile("a/UserController.java", lexctx.LangJava, []byte("class A {\n @GetMapping(\"/u\")\n List<User> u() { return repo.findAll(); }\n}"))
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1", len(fs))
	}
	f := fs[0]
	if f.RuleID != RuleID || f.Metadata["cwe"] != "CWE-400" {
		t.Fatalf("rule %s cwe %q", f.RuleID, f.Metadata["cwe"])
	}
	if !strings.Contains(f.Message, "findAll") {
		t.Fatalf("message does not name the call: %s", f.Message)
	}
}

func TestScanArtifactsSkipsTestPaths(t *testing.T) {
	dir := t.TempDir()
	src := "class A {\n @GetMapping(\"/u\")\n List<User> u() { return repo.findAll(); }\n}"
	for _, rel := range []string{"src/main/java/A.java", "src/test/java/ATest.java"} {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	arts := []discovery.Artifact{
		{Path: "src/main/java/A.java", AbsPath: filepath.Join(dir, "src", "main", "java", "A.java")},
		{Path: "src/test/java/ATest.java", AbsPath: filepath.Join(dir, "src", "test", "java", "ATest.java")},
	}
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	got := fs.Findings()
	if len(got) != 1 || got[0].Location.FilePath != "src/main/java/A.java" {
		t.Fatalf("findings = %+v, want one in src/main", got)
	}
}

func TestScanArtifactsSkipsGeneratedFiles(t *testing.T) {
	dir := t.TempDir()
	body := "class A {\n @GetMapping(\"/u\")\n List<User> u() { return repo.findAll(); }\n}"
	files := map[string]string{
		"src/main/java/A.java":   body,
		"src/main/java/Gen.java": "// Code generated by a tool. DO NOT EDIT.\n" + body,
	}
	var arts []discovery.Artifact
	for _, rel := range []string{"src/main/java/A.java", "src/main/java/Gen.java"} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(files[rel]), 0o600); err != nil {
			t.Fatal(err)
		}
		arts = append(arts, discovery.Artifact{Path: rel, AbsPath: p})
	}
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	got := fs.Findings()
	if len(got) != 1 || got[0].Location.FilePath != "src/main/java/A.java" {
		t.Fatalf("findings = %+v, want one, in A.java", got)
	}
}

func TestScanArtifactsSkipsDjangoAndCypressTests(t *testing.T) {
	dir := t.TempDir()
	py := "def departments(request):\n    return render(request, \"d.html\", {\"d\": Department.objects.all()})\n"
	js := "app.get('/items', async (req, res) => { res.json(await Item.find()) })\n"
	files := map[string]string{
		"portal/views.py":            py,
		"portal/tests.py":            py,
		"conftest.py":                py,
		"cypress/support/server.js":  js,
		"e2e/cypress/plugins/api.js": js,
	}
	var arts []discovery.Artifact
	for rel, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		arts = append(arts, discovery.Artifact{Path: rel, AbsPath: p})
	}
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	got := fs.Findings()
	if len(got) != 1 || got[0].Location.FilePath != "portal/views.py" {
		t.Fatalf("findings = %+v, want one, in portal/views.py", got)
	}
}

func TestRules(t *testing.T) {
	r, ok := NewAnalyzer().Rules().ByID(RuleID)
	if !ok || r.Metadata["cwe"] != "CWE-400" {
		t.Fatalf("rule %v %v", ok, r)
	}
}

func lines(fs []findings.Finding) []int {
	var out []int
	for _, f := range fs {
		out = append(out, f.Location.StartLine)
	}
	return out
}

func equal(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
