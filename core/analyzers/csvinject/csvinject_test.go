package csvinject

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
		{"go field of the writer's name", "internal/export.go", `package internal

func Export(w http.ResponseWriter, h *H) {
	w.Header().Set("Content-Type", "text/csv")
	cw := csv.NewWriter(io.Discard)
	h.cw.Write(u.Name)
	cw.Flush()
}
`, 0},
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
		{"download preferred to a file on disk", "src/reports.ts", `import { stringify } from 'csv-stringify/sync';
export async function print(job) {
  await writeFile(tmp, stringify(orgs.map((o) => ({ name: o.name }))));
}
export async function send(res) {
  res.type('text/csv').send(stringify(orgs.map((o) => ({ name: o.name }))));
}
`, 6},
		{"only a file on disk, beside a CSV response", "src/reports.ts", `import { stringify } from 'csv-stringify/sync';
export async function print(job) {
  await writeFile(tmp, stringify(orgs.map((o) => ({ name: o.name }))));
}
export const type = 'text/csv';
`, 3},
		{"record that prints as its name", "app/views.py", "import csv\ndef export(request):\n    response = HttpResponse(content_type=\"text/csv\")\n    writer = csv.writer(response)\n    for a in rows:\n        writer.writerow([a.id, a.patient])\n    return response\n", 6},
		{"key of a record", "app/views.py", "import csv\ndef export(request):\n    response = HttpResponse(content_type=\"text/csv\")\n    writer = csv.writer(response)\n    for a in rows:\n        writer.writerow([a.id, a.patient.id])\n    return response\n", 0},
		{"subscript", "app/views.py", "import csv\ndef export(request):\n    response = HttpResponse(content_type=\"text/csv\")\n    writer = csv.writer(response)\n    for a in rows:\n        writer.writerow([a[\"id\"], a[\"email\"]])\n    return response\n", 6},
		{"title of a thing", "app/views.py", "import csv\ndef export(request):\n    response = HttpResponse(content_type=\"text/csv\")\n    writer = csv.writer(response)\n    for a in rows:\n        writer.writerow([job.id, job.title])\n    return response\n", 6},
		{"a file name", "app/views.py", "import csv\ndef export(request):\n    response = HttpResponse(content_type=\"text/csv\")\n    writer = csv.writer(response)\n    for a in rows:\n        writer.writerow([a.id, a.file_name])\n    return response\n", 0},
		{"tenant of the caller, outside the row", "app/views.py", `import csv
def export(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    for total in totals(request.user.tenant):
        writer.writerow([total])
    return response
`, 0},
		{"spreadsheet writer that is not csv", "app/views.py", `import xlsx
def export(request):
    sheet.writerow([a.id, a.name])
    return HttpResponse(body, content_type="text/csv")
`, 0},
		{"generated file", "app/views.py", "# Code generated by a tool. DO NOT EDIT.\n" + djangoExport, 0},
		{"handler that neutralises inline", "src/route.ts", `app.get('/users.csv', async (req, res) => {
  const csv = users.map((u) => [u.id, u.name].map((v) => (/^[=+\-@]/.test(v) ? "'" + v : v)).join(',')).join('\n');
  res.type('text/csv').send(csv);
});
`, 0},
		{"caller neutralises before the helper", "app/views.py", `import csv
def defuse(v):
    return "'" + v if v[0] in "=+-@" else v

def send(rows):
    response = HttpResponse(content_type="text/csv")
    csv.writer(response).writerows(rows)
    return response

def export(request):
    return send([[o.id, defuse(o.name)] for o in orgs])
`, 0},
		{"two files on disk", "src/reports.ts", `import { stringify } from 'csv-stringify/sync';
export async function a(job) {
  await writeFile(tmp, stringify(orgs.map((o) => ({ name: o.name }))));
}
export async function b(job) {
  await writeFile(tmp, stringify(orgs.map((o) => ({ name: o.name }))));
}
export const type = 'text/csv';
`, 3},
		{"list beside a CSV route", "src/routes.ts", `export function tags(req, res) {
  res.json({ tags: tags.map((t) => t.name).join(',') });
}
const padding = 'a line long enough to keep the two functions of this file apart, so that one says nothing about the other: the reader looks back a little way for a route or an annotation that names the format it serves';
export function template(req, res) {
  res.type('text/csv').send('id');
}
`, 0},
		{"joined ids in a function that reads a name", "src/route.ts", `export function sendCsv(req, res) {
  log(req.user.email);
  res.type('text/csv').send(orders.map((o) => [o.id, o.total].join(',')).join('\n'));
}
`, 0},
		{"appended ids in a method that reads a name", "src/main/java/a/R.java", `class R {
  @GetMapping(value = "/r.csv", produces = "text/csv")
  String csv() {
    log.info(user.getEmail());
    for (Visit v : visits) sb.append(v.getId()).append(',').append(v.getTotal()).append('\n');
    return sb.toString();
  }
}
`, 0},
		{"function expression in a named export", "src/route.js", `export function exportCsv(req, res) {
  const padding = 'a line long enough that the name of this function is far from the callback, which on its own does not say what it joins; only the function around it does, by its name and by what it sends';
  const lines = users.map(function (u) { return [u.id, u.name].join(','); });
  res.type('text/csv').send(lines);
}
`, 3},
		{"php rows built above", "export.php", `<?php
foreach ($users as $u) {
    $rows[] = [$u->id, $u->name];
}
header('Content-Type: text/csv');
foreach ($rows as $row) {
    fputcsv($out, $row);
}
`, 7},
		{"template row with its first cell quoted", "src/a.ts", `export async function sheet(req, res) {
  const csv = products.map((p) => ` + "`\"${p.title}\",${p.id},${p.price}`" + `).join('\n');
  res.type('text/csv').send(csv);
}
`, 2},
		{"option turned off", "src/reports.ts", `import { stringify } from 'csv-stringify/sync';
export async function run(res) {
  res.type('text/csv').send(stringify(orgs.map((o) => ({ name: o.name })), { escape_formulas: false }));
}
`, 3},
		{"papaparse option turned off", "src/reports.ts", `import Papa from 'papaparse';
export async function run(res) {
  res.type('text/csv').send(Papa.unparse(orgs.map((o) => ({ name: o.name })), { escapeFormulae: false }));
}
`, 3},
		{"comparisons in another order", "src/export.ts", `function csvCell(v) {
  const c = v[0];
  return c === '@' || c === '+' || c === '-' || c === '=' ? "'" + v : v;
}
export function send(res, users) {
  res.type('text/csv').send(users.map((u) => [u.id, csvCell(u.name)].join(',')).join('\n'));
}
`, 0},
		{"alternation", "src/export.ts", `function csvCell(v) {
  return /^(=|\+|-|@)/.test(v) ? "'" + v : v;
}
export function send(res, users) {
  res.type('text/csv').send(users.map((u) => [u.id, csvCell(u.name)].join(',')).join('\n'));
}
`, 0},
		{"alternation without a group", "src/export.ts", `function csvCell(v) {
  return /^=|^\+|^-|^@/.test(v) ? "'" + v : v;
}
export function send(res, users) {
  res.type('text/csv').send(users.map((u) => [u.id, csvCell(u.name)].join(',')).join('\n'));
}
`, 0},
		{"defusedcsv", "app/views.py", "from defused" + strings.Replace(djangoExport, "import csv", "csv import csv", 1), 0},
		{"php league formatter", "export.php", `<?php
function export($users) {
    header('Content-Type: text/csv');
    $csv->addFormatter(new EscapeFormula());
    foreach ($users as $u) {
        $csv->insertOne([$u->id, $u->name]);
    }
}
`, 0},
		{"helper of this file through self", "app/views.py", `import csv
class Export:
    def _cell(self, v):
        return "'" + v if v[0] in "=+-@" else v

    def get(self, request):
        response = HttpResponse(content_type="text/csv")
        csv.writer(response).writerow([o.id, self._cell(o.name)])
        return response
`, 0},
		{"built-in method beside a function of its name", "app/views.py", "def format(t):\n    return t in ('=', '+', '-', '@')\n\n" + strings.Replace(djangoExport, "org.name]", "'{}'.format(org.name)]", 1), 12},
		{"own method with a built-in name", "app/views.py", `import csv
class Export:
    def format(self, v):
        return "'" + v if v[0] in "=+-@" else v

    def get(self, request):
        response = HttpResponse(content_type="text/csv")
        csv.writer(response).writerow([o.id, self.format(o.name)])
        return response
`, 0},
		{"own method passed on", "src/a.ts", `export class Export {
  prefixed(v) { return /^[=+\-@]/.test(v) ? "'" + v : v; }
  send(res) { res.type('text/csv').send(users.map((u) => [u.id, u.name].map(this.prefixed).join(',')).join('\n')); }
}
`, 0},
		{"the characters far apart", "app/views.py", `import csv
OPS = {'=': 1}
def export(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    sign = '+' if request.GET.get('ascending', default='yes please') else '='
    order = [field for field in fields if field.startswith(prefix or '-')]
    owner = request.user.username.split('@')[0]
    writer.writerow([o.id, o.name])
    return response
`, 9},
		{"top-level export after a neutralising function", "src/a.js", `function defuse(v) {
  return /^[=+\-@]/.test(v) ? "'" + v : v;
}
export const csv = users.map((u) => [u.id, u.name].join(','));
res.type('text/csv').send(csv);
`, 4},
		{"top-level row after a neutralising def", "app/export.py", `import csv
def defuse(v):
    return "'" + v if v[0] in "=+-@" else v

writer = csv.writer(response)
writer.writerow([o.id, o.name])
send(response, content_type="text/csv")
`, 6},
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
		if got := scan(t, src{"src/csv.ts", toCsvHelper}, src{"src/x.ts", "res.type('text/csv').send(body);\n"}); len(got) != 0 {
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
	t.Run("a variable in a handler that neutralises inline", func(t *testing.T) {
		safe := src{"src/safe.ts", "app.get('/a.csv', async (req, res) => {\n  const csv = users.map((v) => (/^[=+\\-@]/.test(v) ? \"'\" + v : v)).join(',');\n  res.type('text/csv').send(csv);\n});\n"}
		raw := src{"src/raw.ts", "app.get('/b.csv', async (req, res) => {\n  const csv = users.map((u) => [u.id, u.name].join(',')).join('\\n');\n  res.type('text/csv').send(csv);\n});\n"}
		if got := scan(t, safe, raw); len(got) != 1 || got["src/raw.ts"] != 2 {
			t.Errorf("got %v, want src/raw.ts:2 only", got)
		}
	})
	goHelper := func(rowType string) src {
		return src{"internal/csvout/csvout.go", `package csvout

import "encoding/csv"

func WriteCSV(w io.Writer, rows ` + rowType + `) error {
	cw := csv.NewWriter(w)
	for _, r := range rows {
		if err := cw.Write(r); err != nil {
			return err
		}
	}
	return cw.Error()
}
`}
	}
	goRoute := src{"internal/web/web.go", `package web

func Export(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/csv")
	_ = csvout.WriteCSV(w, all())
}
`}
	t.Run("go helper for any rows", func(t *testing.T) {
		if got := scan(t, goHelper("[][]string"), goRoute); len(got) != 1 || got["internal/csvout/csvout.go"] != 8 {
			t.Errorf("got %v, want csvout.go:8", got)
		}
	})
	t.Run("typescript helper for any records", func(t *testing.T) {
		h := src{"src/csv.ts", "export function toCsv(rows: Record<string, unknown>[], cols: string[]) {\n  return rows.map((r) => cols.map((c) => String(r[c])).join(',')).join('\\n');\n}\n"}
		if got := scan(t, h, route); len(got) != 1 || got["src/csv.ts"] != 2 {
			t.Errorf("got %v, want src/csv.ts:2 only", got)
		}
	})
	t.Run("go writer of one record type", func(t *testing.T) {
		if got := scan(t, goHelper("[]BillingRow"), goRoute); len(got) != 0 {
			t.Errorf("got %v, want none", got)
		}
	})
	// What one file neutralises says nothing about another that only shares a
	// name with it.
	safeExport := strings.Replace(djangoExport, "org.name]", "\"'\" + org.name if org.name[0] in '=+-@' else org.name]", 1)
	silencers := []struct {
		name       string
		safe       src
		path, body string
		line       int
	}{
		{"export of the same name", src{"a/views.py", safeExport}, "b/views.py", djangoExport, 9},
		{"tokenizer called like a built-in method", src{"a/lex.py", "def format(t):\n    return t in ('=', '+', '-', '@')\n"}, "b/views.py",
			strings.Replace(djangoExport, "org.name]", "'{}'.format(org.name)]", 1), 9},
		{"tokenizer called like a built-in function", src{"a/lex.py", "def format(t):\n    return t in ('=', '+', '-', '@')\n"}, "b/views.py",
			strings.Replace(djangoExport, "org.name]", "format(org.name)]", 1), 9},
		{"function of another language", src{"web/lex.js", "function clean(t) { return ['=', '+', '-', '@'].includes(t); }\n"}, "b/views.py",
			strings.Replace(djangoExport, "org.name]", "clean(org.name)]", 1), 9},
		{"name in a string", src{"a/lex.py", "def status(t):\n    return t in ('=', '+', '-', '@')\n"}, "b/views.py",
			strings.Replace(djangoExport, "[org.id, org.name]", "['status', org.name]", 1), 9},
		{"field of the same name", src{"a/lex.py", "def status(t):\n    return t in ('=', '+', '-', '@')\n"}, "b/views.py",
			strings.Replace(djangoExport, "[org.id, org.name]", "[org.status, org.name]", 1), 9},
		{"helper of this file with the same name", src{"a/cells.py", "def cell(v):\n    return \"'\" + v if v[0] in '=+-@' else v\n"}, "b/views.py",
			"def cell(v):\n    return str(v)\n\n" + strings.Replace(djangoExport, "org.name]", "cell(org.name)]", 1), 12},
		{"variable of the same name", src{"a/cells.py", "def cell(v):\n    return \"'\" + v if v[0] in '=+-@' else v\n"}, "b/views.py",
			strings.Replace(djangoExport, "[org.id, org.name]", "[cell, org.name]", 1), 9},
		{"compared variable of the same name", src{"a/cells.py", "def cell(v):\n    return \"'\" + v if v[0] in '=+-@' else v\n"}, "b/views.py",
			strings.Replace(djangoExport, "[org.id, org.name]", "[pick(cell == 1), org.name]", 1), 9},
		{"variable passed on", src{"a/lex.py", "def status(t):\n    return t in ('=', '+', '-', '@')\n"}, "b/views.py",
			strings.Replace(djangoExport, "[org.id, org.name]", "row(status, org.name)", 1), 9},
		{"parameter of a row helper", src{"a/cells.py", "def cell(v):\n    return \"'\" + v if v[0] in '=+-@' else v\n"}, "b/views.py",
			"def csv_row(cell, name):\n    return [cell, name]\n\n" + strings.Replace(djangoExport, "[org.id, org.name]", "csv_row(org.id, org.name)", 1), 12},
		{"field in a row helper", src{"a/cells.py", "def cell(v):\n    return \"'\" + v if v[0] in '=+-@' else v\n"}, "b/views.py",
			"def csv_row(o):\n    return [o.cell, o.id]\n\n" + strings.Replace(djangoExport, "[org.id, org.name]", "csv_row(org) + [org.name]", 1), 12},
		{"method of an imported module", src{"a/cells.py", "def cell(v):\n    return \"'\" + v if v[0] in '=+-@' else v\n"}, "b/views.py",
			strings.Replace(djangoExport, "org.name]", "cells.cell(org.name)]", 1), 0},
		{"constant of another file", src{"a/cells.py", "FORMULA = ('=', '+', '-', '@')\n"}, "b/views.py",
			strings.Replace(djangoExport, "org.name]", "\"'\" + org.name if org.name.startswith(FORMULA) else org.name]", 1), 0},
	}
	for _, tc := range silencers {
		t.Run(tc.name, func(t *testing.T) {
			if got := scan(t, tc.safe, src{tc.path, tc.body}); got[tc.path] != tc.line || len(got) > 1 {
				t.Errorf("got %v, want line %d of %s", got, tc.line, tc.path)
			}
		})
	}
	t.Run("arrow function of this file with the same name", func(t *testing.T) {
		safe := src{"src/safe.ts", "export const csvCell = (v) => (/^[=+\\-@]/.test(v) ? \"'\" + v : v);\n"}
		raw := src{"src/raw.ts", "const csvCell = (v) => String(v);\nexport function send(res) {\n  res.type('text/csv').send(users.map((u) => [u.id, csvCell(u.name)].join(',')));\n}\n"}
		if got := scan(t, safe, raw); len(got) != 1 || got["src/raw.ts"] != 3 {
			t.Errorf("got %v, want src/raw.ts:3", got)
		}
	})
	t.Run("neutraliser two files away", func(t *testing.T) {
		a := src{"src/a.ts", "export function neutralise(s) { return /^[=+\\-@]/.test(s) ? \"'\" + s : s; }\n"}
		b := src{"src/b.ts", "export function csvCell(v) { return neutralise(String(v)); }\n"}
		c := src{"src/c.ts", "export function send(res) {\n  res.type('text/csv').send(users.map((u) => [u.id, u.name].map(csvCell).join(',')));\n}\n"}
		if got := scan(t, a, b, c); len(got) != 0 {
			t.Errorf("got %v, want none", got)
		}
	})
	t.Run("java helper used from kotlin", func(t *testing.T) {
		h := src{"src/main/java/a/Cells.java", "class Cells {\n  static String cell(String v) { return \"=+-@\".indexOf(v.charAt(0)) >= 0 ? \"'\" + v : v; }\n}\n"}
		e := src{"src/main/kotlin/a/Export.kt", "class Export {\n  @GetMapping(\"/r.csv\", produces = [\"text/csv\"])\n  fun export() {\n    val p = CSVPrinter(out, CSVFormat.DEFAULT)\n    users.forEach { p.printRecord(it.id, Cells.cell(it.name)) }\n  }\n}\n"}
		if got := scan(t, h, e); len(got) != 0 {
			t.Errorf("got %v, want none", got)
		}
	})
	t.Run("arrow helper", func(t *testing.T) {
		h := src{"src/csv.ts", "export const toCsv = (rows: string[][]): string => {\n  return rows.map((r) => r.join(',')).join('\\n');\n};\n"}
		if got := scan(t, h, route); len(got) != 1 || got["src/csv.ts"] != 2 {
			t.Errorf("got %v, want src/csv.ts:2 only", got)
		}
	})
	t.Run("method without rows called from elsewhere", func(t *testing.T) {
		m := src{"src/totals.ts", "export function totalsCsv() {\n  return totals().join(',');\n}\n"}
		c := src{"src/r.ts", "export function r(res) { res.type('text/csv').send(totalsCsv()); }\n"}
		if got := scan(t, m, c); len(got) != 0 {
			t.Errorf("got %v, want none", got)
		}
	})
	t.Run("helper whose caller in the file writes no text", func(t *testing.T) {
		h := src{"src/csv.ts", toCsvHelper + "export function ids(res) { res.type('text/csv').send(toCsv(list())); }\n"}
		if got := scan(t, h, src{"src/x.ts", "send(toCsv(other));\n// csv\n"}); len(got) != 0 {
			t.Errorf("got %v, want none", got)
		}
	})
	t.Run("a handler that neutralises one cell is not a neutraliser", func(t *testing.T) {
		safe := src{"app/a.py", "import csv\ndef defuse(v):\n    return \"'\" + v if v[0] in '=+-@' else v\n\ndef process(o):\n    return defuse(o.name)\n"}
		view := src{"app/views.py", `import csv
def export(request):
    process(request)
    response = HttpResponse(content_type="text/csv")
    csv.writer(response).writerow([o.id, o.name])
    return response
`}
		if got := scan(t, safe, view); got["app/views.py"] != 5 {
			t.Errorf("got %v, want app/views.py:5", got)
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

func TestListsFormulaChars(t *testing.T) {
	tests := map[string]bool{
		`("=", "+", "-", "@")`: true,
		`"=+-@"`:               true,
		`/^[=+\-@\t\r]/`:       true,
		`c == '=' || c == '+' || c == '-' || c == '@'`:              true,
		`c == "=" or c == "+" or c == "-" or c == "@"`:              true,
		`x = ("=", "+", "-"); mail("a@b")`:                          false,
		`("+", "-", "@")`:                                           false,
		`if (!s.isEmpty() && "=+-@".indexOf(c) >= 0 && ok)`:         true,
		`f(c in ("=", "+", "-", "@")) && (ok)`:                      true,
		`if (strchr("=+-@", c)) && (ok)`:                            true,
		`if ("=+-@") && (ok)`:                                       true,
		`/^(=|\+|-|@)/`:                                             true,
		`c === "@" || c === "=" || c === "+" || c === "-"`:          true,
		`case '=': case '+': case '-': case '@':`:                   true,
		`if (c == '=') { x } if (c == '+' || c == '-' || c == '@')`: false,
		`['!', '#', '=', '+', '-', '@', '#']`:                       true,
		`['=', '!', '+', '#', '-', '%', '@']`:                       false,
		`("=", "-", "@")`:                                           false,
		`("=", "+", "@")`:                                           false,
		`("=", "+", "-")`:                                           false,
		`x = ("+", "-", "@")`:                                       false,
		`"!@#$%^&*+-="`:                                             false,
		`c == '=' || c == '+' || c == '-'; mail("a@b")`:             false,
	}
	for s, want := range tests {
		if got := listsFormulaChars(s); got != want {
			t.Errorf("listsFormulaChars(%s) = %v, want %v", s, got, want)
		}
	}
}

// A scanned repository chooses what its files look like, so the work grows with
// their size and not with its square. Each of these took minutes when the
// function around a match was searched for again at every match.
func TestLargeFiles(t *testing.T) {
	for name, line := range map[string]string{
		"helpers of one name": "function toCsv(rows) { return rows.map((x) => x.join(',')).join('\\n'); } toCsv(z); type('text/csv');\n",
		"neutralisers":        "function cell(v) { return /^[=+\\-@]/.test(v) ? v : v; } cell(a); cell(b); // csv\n",
	} {
		t.Run(name, func(t *testing.T) {
			if got := scan(t, src{"src/a.js", strings.Repeat(line, 2500)}); len(got) != 0 {
				t.Errorf("got %v, want none", got)
			}
		})
	}
	t.Run("writers", func(t *testing.T) {
		var same, other strings.Builder
		same.WriteString("package a\n\nvar format = \"text/csv\"\n")
		other.WriteString("package a\n\nvar format = \"text/csv\"\n")
		for i := range 20000 {
			fmt.Fprintf(&same, "func f%d() { w := csv.NewWriter(o); w.Write(x) }\n", i)
			fmt.Fprintf(&other, "func f%d() { w%d := csv.NewWriter(o); w%d.Write(x) }\n", i, i, i)
		}
		if got := scan(t, src{"a/same.go", same.String()}, src{"a/other.go", other.String()}); len(got) != 0 {
			t.Errorf("got %v, want none", got)
		}
	})
}

func TestFunctionLimit(t *testing.T) {
	ids := "export function csvIds(res) { res.type('text/csv').send([o.id, o.total].join(',')); }\n"
	names := "export function csvNames(res) { res.type('text/csv').send([o.id, o.name].join(',')); }\n"
	if got := scan(t, src{"src/a.js", strings.Repeat(ids, maxFunctions-1) + names}); got["src/a.js"] != maxFunctions {
		t.Errorf("got %v, want the last function within the limit", got)
	}
	if got := scan(t, src{"src/a.js", strings.Repeat(ids, maxFunctions) + names}); len(got) != 0 {
		t.Errorf("got %v, want none past the limit", got)
	}
}

// A name every language has, such as escape, counts when the use says whose it
// is: the class or module it is called on, or the import it came through.
func TestCSVInjectionNamedSource(t *testing.T) {
	const pyBody = " return \"'\" + v if v[0] in '=+-@' else v\n"
	py := func(imports, cell string) string {
		return imports + strings.Replace(djangoExport, "org.name]", cell+"]", 1)
	}
	const tsBody = "(v) { return /^[=+\\-@]/.test(v) ? \"'\" + v : v; }\n"
	ts := func(imports, cell string) string {
		return imports + "export function send(res) {\n  res.type('text/csv').send(users.map((u) => [u.id, " + cell + "].join(',')));\n}\n"
	}
	java := func(imports, cell string) string {
		return imports + "class E {\n  static final String T = \"text/csv\";\n  void e() { for (User u : users) printer.printRecord(u.getId(), " + cell + "); } // CSVPrinter\n  CSVPrinter printer;\n}\n"
	}
	const javaBody = "{ static String escape(String v) { return \"=+-@\".indexOf(v.charAt(0)) >= 0 ? \"'\" + v : v; } }\n"
	tests := []struct {
		name  string
		safe  src
		path  string
		body  string
		clear bool
	}{
		{"java class", src{"a/CsvUtils.java", "class CsvUtils " + javaBody}, "b/E.java", java("", "CsvUtils.escape(u.getName())"), true},
		{"java class in a file of another name", src{"a/Helpers.java", "class C " + javaBody}, "b/E.java", java("", "C.escape(u.getName())"), true},
		{"java other class", src{"a/CsvUtils.java", "class CsvUtils " + javaBody}, "b/E.java", java("", "HtmlUtils.escape(u.getName())"), false},
		{"java static import", src{"a/CsvUtils.java", "class CsvUtils " + javaBody}, "b/E.java", java("import static a.CsvUtils.escape;\n", "escape(u.getName())"), true},
		{"java static import of another class", src{"a/CsvUtils.java", "class CsvUtils " + javaBody}, "b/E.java", java("import static org.x.HtmlUtils.escape;\n", "escape(u.getName())"), false},
		{"java wildcard import", src{"a/CsvUtils.java", "class CsvUtils " + javaBody}, "b/E.java", java("import static a.CsvUtils.*;\n", "escape(u.getName())"), true},
		{"java wildcard import of another class", src{"a/CsvUtils.java", "class CsvUtils " + javaBody}, "b/E.java", java("import static a.HtmlUtils.*;\n", "escape(u.getName())"), false},
		{"java second class of the file", src{"a/All.java", "class A " + javaBody + "class B " + javaBody}, "b/E.java", java("", "B.escape(u.getName())"), true},
		{"java method reference", src{"a/CsvUtils.java", "class CsvUtils " + javaBody}, "b/E.java", java("", "opt(u.getName()).map(CsvUtils::escape)"), true},
		{"java method reference with a name of its own", src{"a/CsvUtils.java", "class CsvUtils " + strings.Replace(javaBody, "escape", "prefix", 1)}, "b/E.java", java("", "opt(u.getName()).map(CsvUtils::prefix)"), true},
		{"java method reference to another class", src{"a/CsvUtils.java", "class CsvUtils " + javaBody}, "b/E.java", java("", "opt(u.getName()).map(HtmlUtils::escape)"), false},
		{"java folder of the project", src{"app/x/CsvUtils.java", "class CsvUtils " + javaBody}, "b/E.java", java("", "app.escape(u.getName())"), false},
		{"kotlin import with an alias", src{"a/CsvUtils.kt", "object CsvUtils { fun escape(v: String): String { return if (v[0] in \"=+-@\") \"'\" + v else v } }\n"}, "b/E.kt",
			"import a.CsvUtils.escape as esc\nclass E {\n  val t = \"text/csv\"\n  fun e() { users.forEach { printer.printRecord(it.id, esc(it.name)) } }\n  lateinit var printer: CSVPrinter\n}\n", true},
		{"python from import", src{"app/csvutil.py", "def escape(v):\n   " + pyBody}, "app/views.py", py("from app.csvutil import escape\n", "escape(org.name)"), true},
		{"python relative import", src{"app/csvutil.py", "def escape(v):\n   " + pyBody}, "app/views.py", py("from .csvutil import other, escape\n", "escape(org.name)"), true},
		{"python import from a package", src{"app/util/cells.py", "def escape(v):\n   " + pyBody}, "app/views.py", py("from app.util import (\n    other,\n    escape,\n)\n", "escape(org.name)"), true},
		{"python wildcard import", src{"app/csvutil.py", "def escape(v):\n   " + pyBody}, "app/views.py", py("from app.csvutil import *\n", "escape(org.name)"), true},
		{"python import of another escape", src{"app/csvutil.py", "def escape(v):\n   " + pyBody}, "app/views.py", py("from django.utils.html import escape\n", "escape(org.name)"), false},
		{"python alias", src{"app/csvutil.py", "def clean(v):\n   " + pyBody}, "app/views.py", py("from app.csvutil import clean as c2\n", "c2(org.name)"), true},
		{"python alias of another clean", src{"app/csvutil.py", "def clean(v):\n   " + pyBody}, "app/views.py", py("from bleach import clean as c2\n", "c2(org.name)"), false},
		{"python module", src{"app/csvutil.py", "def escape(v):\n   " + pyBody}, "app/views.py", py("from app import csvutil\n", "csvutil.escape(org.name)"), true},
		{"python module alias", src{"app/csvutil.py", "def escape(v):\n   " + pyBody}, "app/views.py", py("import app.csvutil as cu\n", "cu.escape(org.name)"), true},
		{"python other module", src{"app/csvutil.py", "def escape(v):\n   " + pyBody}, "app/views.py", py("import html\n", "html.escape(org.name)"), false},
		{"python bare", src{"app/csvutil.py", "def escape(v):\n   " + pyBody}, "app/views.py", py("", "escape(org.name)"), false},
		{"ts import", src{"src/csv.ts", "export function escape" + tsBody}, "src/e.ts", ts("import { x, escape } from './csv';\n", "escape(u.name)"), true},
		{"ts import through an index", src{"src/util/cells.ts", "export function escape" + tsBody}, "src/e.ts", ts("import { escape } from './util';\n", "escape(u.name)"), true},
		{"ts import of another escape", src{"src/csv.ts", "export function escape" + tsBody}, "src/e.ts", ts("import { escape } from 'lodash';\n", "escape(u.name)"), false},
		{"ts alias", src{"src/csv.ts", "export function safeCell" + tsBody}, "src/e.ts", ts("import { safeCell as sc } from './csv';\n", "sc(u.name)"), true},
		{"ts alias passed on", src{"src/csv.ts", "export function safeCell" + tsBody}, "src/e.ts",
			"import { safeCell as sc } from './csv';\nexport function send(res) {\n  res.type('text/csv').send(users.map((u) => [u.id, u.name].map(sc).join(',')));\n}\n", true},
		{"ts import of an index file", src{"src/util/cells.ts", "export function escape" + tsBody}, "src/e.ts", ts("import { escape } from './util/index';\n", "escape(u.name)"), true},
		{"ruby module named after its file", src{"lib/csv_cells.rb", "module CsvCells\n  def self.escape(v)\n    ['=', '+', '-', '@'].include?(v[0]) ? \"'\" + v : v\n  end\nend\n"}, "app/e.rb",
			"def export\n  data = CSV.generate do |csv|\n    csv << [u.id, CsvCells.escape(u.name)]\n  end\n  send_data data, type: \"text/csv\"\nend\n", true},
		{"ts default import", src{"src/csv.ts", "export function escape" + tsBody}, "src/e.ts", ts("import out from './csv';\n", "out.escape(u.name)"), true},
		{"ts type import beside it", src{"src/csv.ts", "export function escape" + tsBody}, "src/e.ts", ts("import def, { type Row, escape } from './csv';\n", "escape(u.name)"), true},
		{"ts namespace", src{"src/csv.ts", "export function escape" + tsBody}, "src/e.ts", ts("import * as out from './csv.js';\n", "out.escape(u.name)"), true},
		{"js require", src{"src/csv.js", "exports.escape = function escape" + tsBody}, "src/e.js", ts("const { escape: esc } = require('./csv');\n", "esc(u.name)"), true},
		{"js require of a module", src{"src/csv.js", "exports.escape = function escape" + tsBody}, "src/e.js", ts("const out = require('./csv');\n", "out.escape(u.name)"), true},
		{"go package", src{"internal/csvsafe/cell.go", "package csvsafe\n\nfunc Escape(v string) string { if strings.ContainsRune(\"=+-@\", rune(v[0])) { return \"'\" + v }; return v }\n"}, "internal/web/e.go",
			"package web\n\nimport \"encoding/csv\"\n\nfunc E(w http.ResponseWriter) {\n\tw.Header().Set(\"Content-Type\", \"text/csv\")\n\tcw := csv.NewWriter(w)\n\t_ = cw.Write([]string{u.ID, csvsafe.Escape(u.Name)})\n}\n", true},
		{"php static method", src{"src/Csv.php", "<?php\nclass Csv { static function escape($v) { return in_array($v[0], ['=', '+', '-', '@']) ? \"'\" . $v : $v; } }\n"}, "src/e.php",
			"<?php\nfunction e($out) {\n  header('Content-Type: text/csv');\n  fputcsv($out, [$u->id, Csv::escape($u->name)]);\n}\n", true},
		{"php static method of another class", src{"src/Csv.php", "<?php\nclass Csv { static function escape($v) { return in_array($v[0], ['=', '+', '-', '@']) ? \"'\" . $v : $v; } }\n"}, "src/e.php",
			"<?php\nfunction e($out) {\n  header('Content-Type: text/csv');\n  fputcsv($out, [$u->id, Html::escape($u->name)]);\n}\n", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := scan(t, tc.safe, src{tc.path, tc.body})
			if _, reported := got[tc.path]; reported == tc.clear {
				t.Errorf("reported = %v (%v), want %v", reported, got, !tc.clear)
			}
		})
	}
	t.Run("alias inside a cell helper", func(t *testing.T) {
		a := src{"src/a.ts", "export function escape" + tsBody}
		b := src{"src/b.ts", "import { escape as e } from './a';\nexport function csvCell(v) { return e(String(v)); }\n"}
		if got := scan(t, a, b, src{"src/e.ts", ts("", "csvCell(u.name)")}); len(got) != 0 {
			t.Errorf("got %v, want none", got)
		}
	})
}
