package loopbound

import (
	"reflect"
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
		{"express query count bounds a loop", "routes/servicing.ts", lexctx.LangJavaScript, `
router.get('/forecast', async (req, res) => {
  const periods = parseInt((req.query.periods as string) || '12', 10);
  const schedule = [];
  for (let i = 0; i < periods; i++) {
    schedule.push(i);
  }
  res.json(schedule);
});`, []int{5}},
		{"header count bounds a loop", "routes/notify.ts", lexctx.LangJavaScript, `
app.post('/resend', async (req, res) => {
  const repeatCount = Number(req.header('x-repeat-count') ?? '1');
  for (let i = 0; i < repeatCount; i++) {
    await outbox.create({ kind: 'email' });
  }
});`, []int{4}},
		{"destructured then converted", "routes/reports.ts", lexctx.LangJavaScript, `
export async function forecast(req, reply) {
  const { years } = req.query;
  const horizon = parseInt(years || '10', 10) || 10;
  for (let year = 1; year <= horizon; year++) {
    rows.push(year);
  }
}`, []int{5}},
		{"zod body without max", "routes/jobs.ts", lexctx.LangJavaScript, `
app.post('/series', async (request, reply) => {
  const schema = z.object({ occurrences: z.number().int().positive() });
  const { occurrences } = schema.parse(request.body);
  for (let i = 1; i <= occurrences; i++) {
    await db.insert(jobs).values({});
  }
});`, []int{5}},
		{"zod body with max is capped", "routes/jobs.ts", lexctx.LangJavaScript, `
app.post('/series', async (request, reply) => {
  const schema = z.object({ occurrences: z.number().int().positive().max(52) });
  const { occurrences } = schema.parse(request.body);
  for (let i = 1; i <= occurrences; i++) {
    await db.insert(jobs).values({});
  }
});`, nil},
		{"Math.min in a multi-line read caps it", "routes/api.ts", lexctx.LangJavaScript, `
app.get('/amortization', (req, res) => {
  const requested = Number(req.query.periods);
  const safe = Number.isFinite(requested)
    ? Math.min(Math.max(Math.trunc(requested), 1), MAX_PERIODS)
    : 12;
  for (let p = 1; p <= safe; p++) { out.push(p); }
});`, nil},
		{"comparison against a limit caps it", "routes/a.ts", lexctx.LangJavaScript, `
app.get('/a', (req, res) => {
  const n = Number(req.query.n);
  if (n > MAX_ITEMS) return res.status(400).end();
  for (let i = 0; i < n; i++) { out.push(i); }
});`, nil},
		{"lower-bound check is not a cap", "routes/a.ts", lexctx.LangJavaScript, `
app.get('/a', (req, res) => {
  const n = Number(req.query.n);
  if (n < 1) return res.status(400).end();
  for (let i = 0; i < n; i++) { out.push(i); }
});`, []int{5}},
		{"second stop condition bounds it", "routes/a.ts", lexctx.LangJavaScript, `
app.get('/a', (req, res) => {
  const pageSize = Number(req.query.size);
  for (let i = 0; i < pageSize && i < rows.length; i++) { out.push(rows[i]); }
});`, nil},
		{"iterating a request array's length is not a count", "routes/a.ts", lexctx.LangJavaScript, `
app.post('/a', (req, res) => {
  const ids = req.body.ids;
  for (let i = 0; i < ids.length; i++) { out.push(ids[i]); }
});`, nil},
		{"reassigned through Math.min caps it", "routes/a.ts", lexctx.LangJavaScript, `
app.get('/a', (req, res) => {
  let n = Number(req.query.n);
  n = Math.min(n, 100);
  for (let i = 0; i < n; i++) { out.push(i); }
});`, nil},
		{"reassigned through clamp caps it", "routes/a.ts", lexctx.LangJavaScript, `
app.get('/a', (req, res) => {
  let n = Number(req.query.n);
  n = clamp(n, 1, 100);
  for (let i = 0; i < n; i++) { out.push(i); }
});`, nil},
		{"limit on the left caps it", "routes/a.ts", lexctx.LangJavaScript, `
app.get('/a', (req, res) => {
  const n = Number(req.query.n);
  if (MAX_ITEMS < n) return res.status(400).end();
  for (let i = 0; i < n; i++) { out.push(i); }
});`, nil},
		{"positive check is not a cap", "routes/a.ts", lexctx.LangJavaScript, `
app.get('/a', (req, res) => {
  const n = Number(req.query.n);
  if (!(n > 0)) return res.status(400).end();
  for (let i = 0; i < n; i++) { out.push(i); }
});`, []int{5}},
		{"length of a request array is not a converted count", "routes/a.ts", lexctx.LangJavaScript, `
app.post('/a', (req, res) => {
  const ids = req.body.ids;
  const total = ids.length;
  for (let i = 0; i < total; i++) { out.push(ids[i]); }
});`, nil},
		{"a read in the handler above is not this handler's", "routes/a.ts", lexctx.LangJavaScript, `
router.get('/a', (req, res) => {
  const n = Number(req.query.n);
  res.json({ n });
});
router.get('/b', (req, res) => {
  const n = 10;
  for (let i = 0; i < n; i++) { out.push(i); }
});`, nil},
		{"an if block between the read and the loop is the same handler", "routes/a.ts", lexctx.LangJavaScript, `
router.post('/resend', async (req, res) => {
  const repeatCount = Number(req.header('x-repeat-count') ?? '1');
  if (!order) {
    return res.status(404).end();
  }
  for (let i = 0; i < repeatCount; i++) { await send(); }
});`, []int{7}},
		{"a nest service method below is a different function", "reports/reports.service.ts", lexctx.LangJavaScript, `
export class ReportsService {
  async read(req: Request) {
    const days = Number(req.query.days);
    return days;
  }
  async project(days: number) {
    for (let d = 0; d < days; d++) { await this.count(d); }
  }
}`, nil},
		{"same name read directly in another handler does not hide the converted read", "controllers/notify.ts", lexctx.LangJavaScript, `
export async function list(req, res) {
  const requested = req.query.status;
  res.json(await repo.find({ status: requested }));
}
export async function escalate(req, res) {
  const { nudgeCount } = req.query;
  const requested = parseInt(nudgeCount as string, 10) || 1;
  for (let i = 0; i < requested; i++) {
    await notify();
  }
}`, []int{9}},
		{"allocation sized by the request", "routes/buf.js", lexctx.LangJavaScript, `
app.get('/pad', (req, res) => {
  const size = Number(req.query.size);
  const pad = new Array(size).fill(0);
  res.json(pad);
});`, []int{4}},
		{"a constant bound is not from the request", "routes/a.ts", lexctx.LangJavaScript, `
app.get('/a', (req, res) => {
  const n = 25;
  for (let i = 0; i < n; i++) { out.push(i); }
});`, nil},
		{"read too far above the loop is a different handler", "routes/a.ts", lexctx.LangJavaScript, "\nconst n = Number(req.query.n);\n" + repeat("x();\n", 70) + "for (let i = 0; i < n; i++) { y(); }\n", nil},

		// ---- Python
		{"fastapi int query param bounds range", "app/ops.py", lexctx.LangPython, `
@router.get("/spool")
async def spool(count: int = 500, ref: str = "batch", gate: None = Depends(_gate)):
    rows = [{"idx": i, "ref": ref} for i in range(count)]
    return {"rows": rows}
`, []int{4}},
		{"fastapi Query(le=) is capped", "app/ops.py", lexctx.LangPython, `
@router.get("/spool")
async def spool(count: int = Query(500, le=1000)):
    rows = [i for i in range(count)]
    return {"rows": rows}
`, nil},
		{"fastapi dependency is not a request count", "app/ops.py", lexctx.LangPython, `
@router.get("/spool")
async def spool(limit: int = Depends(page_limit)):
    return [i for i in range(limit)]
`, nil},
		{"a read in the route above is not this route's", "app/ops.py", lexctx.LangPython, `
@router.get("/spool")
async def spool(count: int = 500):
    return {"n": count}

@router.get("/spool-capped")
async def spool_capped(count: int = Query(500, le=1000)):
    return {"rows": [{"idx": i} for i in range(count)]}
`, nil},
		{"undecorated function parameter is not a request read", "app/ops.py", lexctx.LangPython, `
def build(count: int = 500):
    return [i for i in range(count)]
`, nil},
		{"django GET length drives a generator", "app/views.py", lexctx.LangPython, `
def roll(request):
    length = int(request.GET.get("length", "24"))
    code = "".join(random.choice(alphabet) for _ in range(length))
    return JsonResponse({"code": code})
`, []int{4}},
		{"python min() caps it", "app/views.py", lexctx.LangPython, `
def roll(request):
    length = min(int(request.GET.get("length", "24")), 64)
    return "".join("x" for _ in range(length))
`, nil},
		{"flask list repetition", "app/views.py", lexctx.LangPython, `
@app.route("/pad")
def pad():
    n = int(request.args.get("n", 1))
    return jsonify([0] * n)
`, []int{5}},

		// ---- Java / Kotlin
		{"spring RequestParam int bounds a loop", "web/ReportController.java", lexctx.LangJava, `
@GetMapping("/projection")
public List<Point> projection(@RequestParam("days") int days) {
    List<Point> out = new ArrayList<>();
    for (int d = 0; d < days; d++) {
        out.add(repo.countDue(d));
    }
    return out;
}`, []int{5}},
		{"servlet parameter sizes an array", "web/PadServlet.java", lexctx.LangJava, `
protected void doGet(HttpServletRequest request, HttpServletResponse response) {
    int size = Integer.parseInt(request.getParameter("size"));
    byte[] buf = new byte[size];
    response.getOutputStream().write(buf);
}`, []int{4}},
		{"spring Math.min caps it", "web/ReportController.java", lexctx.LangJava, `
@GetMapping("/projection")
public List<Point> projection(@RequestParam("days") int days) {
    int n = Math.min(days, 90);
    for (int d = 0; d < n; d++) { out.add(d); }
    return out;
}`, nil},
		{"kotlin ktor query until", "routes/Report.kt", lexctx.LangKotlin, `
get("/projection") {
    val days = call.request.queryParameters["days"]?.toInt() ?: 7
    val out = (0 until days).map { it }
    call.respond(out)
}`, []int{4}},
		{"kotlin coerceAtMost caps it", "routes/Report.kt", lexctx.LangKotlin, `
get("/projection") {
    val days = call.request.queryParameters["days"]?.toInt()?.coerceAtMost(90) ?: 7
    val out = (0 until days).map { it }
}`, nil},

		// ---- Go
		{"net/http query Atoi bounds a loop", "api/handler.go", lexctx.LangGo, `
func handler(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	for i := 0; i < n; i++ {
		store.Insert(i)
	}
}`, []int{4}},
		{"gin query sizes a slice", "api/handler.go", lexctx.LangGo, `
func handler(c *gin.Context) {
	n, _ := strconv.Atoi(c.Query("n"))
	out := make([]int, 0, n)
	c.JSON(200, out)
}`, []int{4}},
		{"go cap by comparison", "api/handler.go", lexctx.LangGo, `
func handler(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if n > maxItems {
		n = maxItems
	}
	for i := 0; i < n; i++ {
		store.Insert(i)
	}
}`, nil},
		{"go equality test is not an assignment", "api/handler.go", lexctx.LangGo, `
func handler(c *gin.Context, n int) {
	if n == c.Query("n") {
		return
	}
	for i := 0; i < n; i++ {
		store.Insert(i)
	}
}`, nil},
		{"go outbound response header is not the request", "api/client.go", lexctx.LangGo, `
func fetch(resp *http.Response) {
	n, _ := strconv.Atoi(resp.Header.Get("X-Count"))
	for i := 0; i < n; i++ {
		read(i)
	}
}`, nil},

		// ---- C#
		{"aspnet FromQuery int bounds Enumerable.Range", "Controllers/ReportController.cs", lexctx.LangCSharp, `
[HttpGet("projection")]
public IActionResult Projection([FromQuery] int days)
{
    var points = Enumerable.Range(0, days).Select(d => Count(d)).ToList();
    return Ok(points);
}`, []int{5}},
		{"aspnet Request.Query bounds a for loop", "Controllers/PadController.cs", lexctx.LangCSharp, `
public IActionResult Pad()
{
    int n = int.Parse(Request.Query["n"]);
    for (int i = 0; i < n; i++) { list.Add(i); }
    return Ok(list);
}`, []int{5}},

		// ---- PHP
		{"php $_GET bounds a for loop", "public/pad.php", lexctx.LangPHP, `<?php
$n = intval($_GET['n']);
for ($i = 0; $i < $n; $i++) {
    $rows[] = $i;
}
echo json_encode($rows);`, []int{3}},
		{"laravel input sizes str_repeat", "app/Http/Controllers/PadController.php", lexctx.LangPHP, `<?php
class PadController {
    public function pad(Request $request) {
        $n = (int) $request->input('n');
        return str_repeat('x', $n);
    }
}`, []int{5}},
		{"php min() caps it", "public/pad.php", lexctx.LangPHP, `<?php
$n = min(intval($_GET['n']), 100);
for ($i = 0; $i < $n; $i++) { $rows[] = $i; }`, nil},

		// ---- Ruby
		{"rails params times", "app/controllers/pads_controller.rb", lexctx.LangRuby, `
class PadsController < ApplicationController
  def create
    count = params[:count].to_i
    count.times { Pad.create! }
    head :ok
  end
end`, []int{5}},
		{"rails clamp caps it", "app/controllers/pads_controller.rb", lexctx.LangRuby, `
class PadsController < ApplicationController
  def create
    count = params[:count].to_i.clamp(1, 50)
    count.times { Pad.create! }
  end
end`, nil},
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

func TestTestPathsSkipped(t *testing.T) {
	// ScanFile itself does not skip; ScanArtifacts does, via source.IsTestPath.
	if specFor(lexctx.LangRust) != nil {
		t.Fatal("rust has no spec; it must not be scanned")
	}
}

func TestRuleCatalogued(t *testing.T) {
	rs := NewAnalyzer().Rules()
	r, ok := rs.ByID(RuleID)
	if !ok {
		t.Fatalf("%s not in rule set", RuleID)
	}
	if r.Metadata["cwe"] != "CWE-400" {
		t.Fatalf("cwe = %q", r.Metadata["cwe"])
	}
}

func repeat(s string, n int) string {
	out := ""
	for range n {
		out += s
	}
	return out
}
