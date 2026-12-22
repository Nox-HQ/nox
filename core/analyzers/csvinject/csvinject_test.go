package csvinject

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

type src struct{ path, body string }

// scan runs the analyzer over files and returns path -> reported line.
func scan(t *testing.T, files ...src) map[string]int {
	t.Helper()
	dir := t.TempDir()
	var arts []discovery.Artifact
	for _, f := range files {
		abs := filepath.Join(dir, filepath.FromSlash(f.path))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(f.body), 0o600); err != nil {
			t.Fatal(err)
		}
		arts = append(arts, discovery.Artifact{Path: f.path, AbsPath: abs, Type: discovery.Source})
	}
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range fs.Findings() {
		if f.RuleID != RuleID || f.Metadata["cwe"] != "CWE-1236" {
			t.Errorf("unexpected finding %s %v", f.RuleID, f.Metadata)
		}
		if _, dup := got[f.Location.FilePath]; dup {
			t.Errorf("%s reported more than once", f.Location.FilePath)
		}
		got[f.Location.FilePath] = f.Location.StartLine
	}
	return got
}

const djangoExport = `import csv
from django.http import HttpResponse

def export_orgs(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    writer.writerow(["id", "plan"])
    for org in Org.objects.all():
        writer.writerow([org.id, org.name])
    return response
`

func TestCSVInjectionSingleFile(t *testing.T) {
	tests := []struct {
		name, path, body string
		line             int // 0: not reported
	}{
		{"django writerow", "crm/views.py", djangoExport, 9},
		{"python rows built then written", "app/main.py", `import csv, io
def export(kind):
    rows = [["id", "holder"]]
    for e in q:
        rows.append([e.id, e.user.get_full_name()])
    out = io.StringIO()
    csv.writer(out).writerows(rows)
    return Response(out.getvalue(), media_type="text/csv")
`, 7},
		{"python helper reported at its caller", "app/reports.py", `import csv, io
def csv_response(rows, filename):
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return StreamingResponse(iter([out.getvalue()]), media_type="text/csv")

@app.get("/export")
def export(db):
    rows = [{"id": j.id, "notes": j.notes} for j in db.all()]
    return csv_response(rows, "jobs.csv")
`, 12},
		{"python only numbers and dates", "app/views.py", `import csv
def export(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    writer.writerow(["id", "total", "created"])
    for o in orders:
        writer.writerow([o.id, o.total, o.created_at])
    return response
`, 0},
		{"python header row only", "app/views.py", `import csv
def template(request):
    response = HttpResponse(content_type="text/csv")
    csv.writer(response).writerow(["name", "email"])
    return response
`, 0},
		{"python neutralised inline", "app/views.py", `import csv
def export(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    for o in orgs:
        name = "'" + o.name if o.name[:1] in ("=", "+", "-", "@") else o.name
        writer.writerow([o.id, name, o.title])
    return response
`, 0},
		{"python neutralised by helper", "app/views.py", `import csv
def _cell(v):
    s = str(v)
    return "'" + s if s.startswith(("=", "+", "-", "@", "\t", "\r")) else s

def export(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    for o in orgs:
        writer.writerow([o.id, _cell(o.name)])
    return response
`, 0},
		{"python helper reads a constant", "app/views.py", `import csv
FORMULA_START = ("=", "+", "-", "@")

def _cell(v):
    return "'" + v if v.startswith(FORMULA_START) else v

def export(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    for o in orgs:
        writer.writerow([o.id, _cell(o.name)])
    return response
`, 0},
		{"python export beside a helper it does not use", "app/views.py", `import csv
def _cell(v):
    return "'" + v if v[0] in "=+-@" else v

def export(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    for o in orgs:
        writer.writerow([o.id, o.name])
    return response
`, 9},
		{"python script writing a local file", "tools/dump.py", `import csv
def dump(users):
    with open("users.csv", "w") as f:
        w = csv.writer(f)
        for u in users:
            w.writerow([u.id, u.name])
`, 0},
		{"python commented out", "app/views.py", `import csv
def export(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    # writer.writerow([o.id, o.name])
    return response
`, 0},
		{"file name is not a cell", "app/views.py", `import csv
def export(request, form):
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = "attachment; filename=" + form.filename
    writer = csv.writer(response)
    for o in orders:
        writer.writerow([o.id, o.total])
    return response
`, 0},

		{"express hand built", "src/routes/export.ts", `router.get('/export.csv', async (req, res) => {
  const users = await db.user.findMany();
  const csv = users.map((u) => [u.id, u.email, u.name].join(',')).join('\n');
  res.setHeader('Content-Type', 'text/csv');
  res.send(csv);
});
`, 3},
		{"csv-stringify", "src/reports.service.ts", `import { stringify } from 'csv-stringify/sync';
export class Reports {
  async export(user: User): Promise<string> {
    const rows = (await this.repo.find()).map((o) => ({ id: o.id, name: o.name }));
    return stringify(rows, { header: true });
  }
}
const type = 'text/csv';
`, 5},
		{"csv-stringify aliased", "src/reports.ts", `import { stringify as toCsvText } from 'csv-stringify/sync';
export async function run(res) {
  const rows = orgs.map((o) => ({ name: o.name }));
  res.type('text/csv').send(toCsvText(rows));
}
`, 4},
		{"csv-stringify escape_formulas", "src/reports.ts", `import { stringify } from 'csv-stringify/sync';
export async function run(res) {
  const rows = orgs.map((o) => ({ name: o.name }));
  res.type('text/csv').send(stringify(rows, { escape_formulas: true }));
}
`, 0},
		{"JSON stringify is not CSV", "src/reports.ts", `export async function run(res) {
  const rows = orgs.map((o) => ({ name: o.name }));
  fs.writeFileSync(p, JSON.stringify(rows));
  res.type('text/csv').send(empty);
}
`, 0},
		{"papaparse", "src/ui/Export.tsx", `import Papa from 'papaparse';
export function download(rows) {
  const data = rows.map((r) => ({ title: r.title }));
  const text = Papa.unparse(data);
  save(new Blob([text], { type: 'text/csv' }));
}
`, 4},
		{"js neutralised with a regex", "src/export.ts", `function csvCell(value) {
  const s = String(value);
  return /^[=+\-@\t\r]/.test(s) ? "'" + s : s;
}
export function send(res, users) {
  const csv = users.map((u) => [u.id, u.name].map(csvCell).join(',')).join('\n');
  res.type('text/csv').send(csv);
}
`, 0},
		{"join that is not CSV", "src/list.ts", `export function send(res, users) {
  const ids = users.map((u) => u.name).join(',');
  res.json({ ids });
}
`, 0},

		{"java commons-csv", "src/main/java/a/ExportService.java", `class ExportService {
  static final String TYPE = "text/csv";
  public String exportRenewals(User actor) throws IOException {
    StringWriter out = new StringWriter();
    try (CSVPrinter printer = new CSVPrinter(out, CSVFormat.DEFAULT)) {
      printer.printRecord("organization", "stage");
      for (Deal d : deals) {
        printer.printRecord(d.getOrganization().getName(), d.getStage());
      }
    }
    return out.toString();
  }
}
`, 8},
		{"java hand built", "src/main/java/a/ReportController.java", `class ReportController {
  @GetMapping(value = "/r.csv", produces = "text/csv")
  public String csv() {
    StringBuilder csv = new StringBuilder("id,reason\n");
    for (Visit v : visits) csv.append(v.getId()).append(',').append(v.getReason()).append('\n');
    return csv.toString();
  }
}
`, 5},
		{"java enum name is not text", "src/main/java/a/ReportController.java", `class ReportController {
  @GetMapping(value = "/r.csv", produces = "text/csv")
  public String csv() {
    StringBuilder csv = new StringBuilder("id,status\n");
    for (Visit v : visits) csv.append(v.getId()).append(',').append(v.getStatus().name()).append('\n');
    return csv.toString();
  }
}
`, 0},
		{"java neutralised", "src/main/java/a/ReportController.java", `class ReportController {
  static String cell(Object value) {
    String text = String.valueOf(value);
    return !text.isEmpty() && "=+-@\t".indexOf(text.charAt(0)) >= 0 ? "'" + text : text;
  }
  @GetMapping(value = "/r.csv", produces = "text/csv")
  public String csv() {
    StringBuilder csv = new StringBuilder();
    for (Visit v : visits) csv.append(v.getId()).append(',').append(cell(v.getReason())).append('\n');
    return csv.toString();
  }
}
`, 0},
		{"java neutralised with char comparisons", "src/main/java/a/ReportController.java", `class ReportController {
  static String neutral(String value) {
    char first = value.charAt(0);
    if (first == '=' || first == '+' || first == '-' || first == '@') {
      return "'" + value;
    }
    return value;
  }
  @GetMapping(value = "/r.csv", produces = "text/csv")
  public String csv() {
    StringBuilder csv = new StringBuilder();
    for (Visit v : visits) csv.append(v.getId()).append(',').append(neutral(v.getReason())).append('\n');
    return csv.toString();
  }
}
`, 0},
		{"kotlin", "src/main/kotlin/a/Export.kt", `class Export {
  @GetMapping("/r.csv", produces = ["text/csv"])
  fun export(): String {
    val out = StringWriter()
    val printer = CSVPrinter(out, CSVFormat.DEFAULT)
    users.forEach { printer.printRecord(it.id, it.name) }
    return out.toString()
  }
}
`, 6},
		{"go encoding/csv", "internal/export.go", `package internal

import "encoding/csv"

func (h *H) Export(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/csv")
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "name"})
	for _, u := range users {
		_ = cw.Write([]string{u.ID, u.Name})
	}
	cw.Flush()
}
`, 10},
		{"go plain Write is not CSV", "internal/export.go", `package internal

func (h *H) Export(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/csv")
	_, _ = w.Write(u.Name)
}
`, 0},
		{"csharp CsvHelper", "Controllers/ExportController.cs", `public class ExportController {
  public IActionResult Export() {
    using var csv = new CsvWriter(writer, CultureInfo.InvariantCulture);
    csv.WriteRecords(users.Select(u => new { u.Id, u.Name }));
    return File(ms.ToArray(), "text/csv", "users.csv");
  }
}
`, 4},
		{"csharp injection options", "Controllers/ExportController.cs", `public class ExportController {
  public IActionResult Export() {
    var cfg = new CsvConfiguration(inv) { InjectionOptions = InjectionOptions.Escape };
    using var csv = new CsvWriter(writer, cfg);
    csv.WriteRecords(users.Select(u => new { u.Id, u.Name }));
    return File(ms.ToArray(), "text/csv", "users.csv");
  }
}
`, 0},
		{"php fputcsv", "export.php", `<?php
header('Content-Type: text/csv');
$out = fopen('php://output', 'w');
fputcsv($out, ['id', 'name']);
foreach ($users as $u) {
    fputcsv($out, [$u->id, $u->name]);
}
`, 6},
		{"php array rows", "export.php", `<?php
function export($users) {
    header('Content-Type: text/csv');
    $out = fopen('php://output', 'w');
    foreach ($users as $u) {
        fputcsv($out, [$u['id'], $u['email']]);
    }
}
`, 6},
		{"ruby CSV.generate", "app/controllers/users_controller.rb", `class UsersController < ApplicationController
  def export
    data = CSV.generate do |csv|
      csv << ["id", "name"]
      User.find_each { |u| csv << [u.id, u.name] }
    end
    send_data data, type: "text/csv"
  end
end
`, 5},
		{"rust csv crate", "src/export.rs", `async fn export(state: State) -> Response {
    let mut wtr = csv::Writer::from_writer(vec![]);
    for u in users {
        wtr.write_record(&[u.id.to_string(), u.name.clone()])?;
    }
    ([(header::CONTENT_TYPE, "text/csv")], wtr.into_inner()?).into_response()
}
`, 4},
		{"library method that joins, beside the word csv", "public/raphael.js", `(function (R) {
  var csv = "hsv", t = 'text/csv', title = el.title;
  R._path2string = function () {
    return this.join(",").replace(p2s, "$1");
  };
})(window);
`, 0},
		{"import that joins cells in its messages", "src/main/java/a/CsvImportService.java", `class CsvImportService {
  static final String TYPE = "text/csv";
  public Result importUsers(Reader reader) {
    for (String[] row : csv.readAll()) {
      if (row.length < 6) errors.add(actor.getName() + String.join(",", row));
    }
    return done();
  }
}
`, 0},
		{"row of ids in a function that reads a name", "src/vendors.ts", `export async function statement(req, res) {
  const csv = payouts.map((p) => ` + "`${p.id},${p.amount},${p.status}`" + `).join('\n');
  res.setHeader('Content-Disposition', 'attachment; filename=' + vendor.displayName);
  res.type('text/csv').send(csv);
}
`, 0},
		{"library row of ids in a function that logs an email", "app/views.py", `import csv
def export(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    for o in orders:
        writer.writerow([o.id, o.total, o.created_at])
    log.info("export by %s", request.user.email)
    return response
`, 0},
		{"template row", "src/vendors.ts", `export async function statement(req, res) {
  const csv = products.map((p) => ` + "`${p.id},${p.title}`" + `).join('\n');
  res.type('text/csv').send(csv);
}
`, 2},
		{"address line in a sentence is not a row", "src/orders.ts", `export async function csvRows(res) {
  const rows = orders.map((o) => ({ shipTo: ` + "`${o.fullName}, ${o.city}`" + ` }));
  res.type('text/csv').send(toCsv(rows));
}
`, 0},
		{"python rows from a builder in the file", "lms/views.py", `import csv
def _export_rows(qs):
    for s in qs:
        yield {"id": s.id, "student": s.student.email}

def export(request):
    rows = list(_export_rows(qs))
    out = io.StringIO()
    csv.DictWriter(out, fieldnames=list(rows[0].keys())).writerows(rows)
    return HttpResponse(out.getvalue(), content_type="text/csv")
`, 9},
		{"ts rows from a builder in the file", "src/export.ts", `import { stringify } from 'csv-stringify/sync';
function exportRows(list: Org[]) {
  return list.map((o) => ({ id: o.id, name: o.name }));
}
export function send(res) {
  const rows = exportRows(orgs);
  res.type('text/csv').send(stringify(rows));
}
`, 7},
		{"import message in a short method", "src/main/java/a/ImportService.java", `class ImportService {
  static final String TYPE = "text/csv";
  private Result run(User admin, List<String> header) {
    List<String> expected = CUSTOMERS_HEADER;
    if (!header.equals(expected)) {
      return fail(admin.getName(), List.of("unexpected header, expected " + String.join(",", expected)));
    }
    return done();
  }
}
`, 0},
		{"password rule is not a neutraliser", "src/export.ts", `const SPECIAL = "!@#$%^&*+-=";
function clean(value) { return SPECIAL.includes(value[0]) ? value : value.trim(); }
export function send(res, users) {
  const csv = users.map((u) => [u.id, clean(u.name)].join(',')).join('\\n');
  res.type('text/csv').send(csv);
}
`, 4},
		{"java buffered file served later", "src/main/java/a/ExportService.java", `class ExportService {
  static final String TYPE = "text/csv";
  public Path exportAudit() throws IOException {
    try (Writer w = Files.newBufferedWriter(tmp); CSVPrinter printer = new CSVPrinter(w, CSVFormat.DEFAULT)) {
      for (Audit a : audits) printer.printRecord(a.getId(), a.getActor().getUsername());
    }
    return tmp;
  }
}
`, 5},
		{"java vaadin download", "src/main/java/a/ReportView.java", `class ReportView {
  Anchor link() { return new Anchor(new StreamResource("renewals.csv", () -> in(exportRenewals()))); }
  String exportRenewals() throws IOException {
    try (CSVPrinter printer = new CSVPrinter(out, CSVFormat.DEFAULT)) {
      for (Deal d : deals) printer.printRecord(d.getId(), d.getOrganization().getName());
    }
    return out.toString();
  }
}
`, 5},
		{"java caller whose rows a builder makes", "src/main/java/a/ExportService.java", `class ExportService {
  static final String TYPE = "text/csv";
  String payroll(User actor) { return toCsv(HEADER, payrollRows(actor)); }
  List<String[]> payrollRows(User actor) {
    List<String[]> rows = new ArrayList<>();
    for (Employee e : staff) { rows.add(new String[] {e.getId(), e.getFullName()}); }
    return rows;
  }
  String toCsv(String[] header, List<String[]> rows) {
    try (CSVPrinter printer = new CSVPrinter(out, CSVFormat.DEFAULT)) {
      for (String[] row : rows) printer.printRecord((Object[]) row);
    }
    return out.toString();
  }
}
`, 3},
		{"test file", "tests/test_export.py", djangoExport, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := scan(t, src{tc.path, tc.body})
			if got[tc.path] != tc.line {
				t.Errorf("reported line = %d, want %d", got[tc.path], tc.line)
			}
		})
	}
}

const toCsvHelper = `export function toCsv(rows: unknown[][]): string {
  return rows.map((r) => r.map((v) => quote(v)).join(',')).join('\n');
}
function quote(v: unknown) { return '"' + String(v).replace(/"/g, '""') + '"'; }
`

func TestCSVInjectionAcrossFiles(t *testing.T) {
	route := src{"src/route.ts", `import { toCsv } from './csv';
export async function GET() {
  const csv = toCsv(users.map((u) => [u.id, u.name]));
  return new Response(csv, { headers: { 'Content-Type': 'text/csv' } });
}
`}
	t.Run("shared helper is reported once, where the fix belongs", func(t *testing.T) {
		got := scan(t, src{"src/csv.ts", toCsvHelper}, route)
		if len(got) != 1 || got["src/csv.ts"] != 2 {
			t.Errorf("got %v, want src/csv.ts:2 only", got)
		}
	})
	t.Run("helper nobody calls", func(t *testing.T) {
		if got := scan(t, src{"src/csv.ts", toCsvHelper}, src{"src/x.ts", "const t = 'text/csv';\n"}); len(got) != 0 {
			t.Errorf("got %v, want none", got)
		}
	})
	t.Run("helper in a project that serves no CSV", func(t *testing.T) {
		caller := src{"src/x.ts", "import { toCsv } from './csv';\nlog(toCsv(rows));\n"}
		if got := scan(t, src{"src/csv.ts", toCsvHelper}, caller); len(got) != 0 {
			t.Errorf("got %v, want none", got)
		}
	})
	t.Run("neutraliser imported from another file", func(t *testing.T) {
		safe := src{"crm/safe.py", "def defuse(v):\n    return \"'\" + v if v[:1] in ('=', '+', '-', '@') else v\n"}
		view := src{"crm/views.py", `import csv
from crm.safe import defuse
def export(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    for o in orgs:
        writer.writerow([o.id, defuse(o.name)])
    return response
`}
		if got := scan(t, safe, view); len(got) != 0 {
			t.Errorf("got %v, want none", got)
		}
	})
	t.Run("neutraliser reached through a cell helper", func(t *testing.T) {
		cell := src{"src/cell.ts", "export function neutralise(s: string) { return /^[=+\\-@]/.test(s) ? \"'\" + s : s; }\nexport function csvCell(v: unknown) { return neutralise(String(v)); }\n"}
		exp := src{"src/export.ts", `import { csvCell } from './cell';
export function send(res, users) {
  const csv = users.map((u) => [u.id, u.name].map(csvCell).join(',')).join('\n');
  res.type('text/csv').send(csv);
}
`}
		if got := scan(t, cell, exp); len(got) != 0 {
			t.Errorf("got %v, want none", got)
		}
	})
	t.Run("export written to a file another class serves", func(t *testing.T) {
		svc := src{"src/main/java/a/ExportService.java", `class ExportService {
  public Path exportAudit() throws IOException {
    try (Writer w = Files.newBufferedWriter(tmp); CSVPrinter printer = new CSVPrinter(w, CSVFormat.DEFAULT)) {
      for (Audit a : audits) printer.printRecord(a.getId(), a.getActor().getUsername());
    }
    return tmp;
  }
}
`}
		ctl := src{"src/main/java/a/ExportServlet.java", "class ExportServlet {\n  void get(HttpServletResponse r) { r.setContentType(\"text/csv\"); }\n}\n"}
		if got := scan(t, svc, ctl); len(got) != 1 || got[svc.path] != 4 {
			t.Errorf("got %v, want the service at line 4", got)
		}
	})
	t.Run("local dump in a project that serves CSV", func(t *testing.T) {
		dump := src{"tools/dump.py", "import csv\ndef dump(users):\n    with open('u.csv', 'w') as f:\n        w = csv.writer(f)\n        for u in users:\n            w.writerow([u.id, u.name])\n"}
		view := src{"app/views.py", "import csv\ndef page(request):\n    return HttpResponse(body, content_type='text/csv')\n"}
		if got := scan(t, dump, view); len(got) != 0 {
			t.Errorf("got %v, want none", got)
		}
	})
	t.Run("service writes, controller serves", func(t *testing.T) {
		svc := src{"src/main/java/a/ExportService.java", `class ExportService {
  public String export() throws IOException {
    try (CSVPrinter printer = new CSVPrinter(out, CSVFormat.DEFAULT)) {
      for (User u : users) printer.printRecord(u.getId(), u.getFullName());
    }
    return out.toString();
  }
}
`}
		ctl := src{"src/main/java/a/ExportController.java", `class ExportController {
  @GetMapping(value = "/e.csv", produces = "text/csv")
  public String e() { return svc.export(); }
}
`}
		if got := scan(t, svc, ctl); len(got) != 1 || got[svc.path] != 4 {
			t.Errorf("got %v, want the service at line 4", got)
		}
		if got := scan(t, svc); len(got) != 0 {
			t.Errorf("got %v without anything serving CSV, want none", got)
		}
	})
}
