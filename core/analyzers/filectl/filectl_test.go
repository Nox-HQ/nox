package filectl

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/lexctx"
)

type tc struct {
	name string
	path string
	src  string
	want []int // reported lines
}

func run(t *testing.T, cases []tc) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ScanFile(c.path, lexctx.LangFromPath(c.path), []byte(c.src))
			var lines []int
			for _, f := range got {
				if f.RuleID != RuleID || f.Metadata["cwe"] != "CWE-73" {
					t.Fatalf("finding %s %s", f.RuleID, f.Metadata["cwe"])
				}
				lines = append(lines, f.Location.StartLine)
			}
			if len(lines) != len(c.want) {
				t.Fatalf("lines %v, want %v", lines, c.want)
			}
			for i := range lines {
				if lines[i] != c.want[i] {
					t.Fatalf("lines %v, want %v", lines, c.want)
				}
			}
		})
	}
}

func TestHandedNameWrites(t *testing.T) {
	run(t, []tc{
		// JavaScript / TypeScript
		{"ts service parameter template leaf", "src/reports/reports.service.ts", `
import * as fs from 'fs';
import * as path from 'path';
const SNAPSHOT_DIR = path.join(process.cwd(), 'snapshots');
export class ReportsService {
  async saveSnapshot(label: string, body: string) {
    fs.mkdirSync(SNAPSHOT_DIR, { recursive: true });
    const destination = path.join(SNAPSHOT_DIR, ` + "`${label}.csv`" + `);
    fs.writeFileSync(destination, body);
  }
}
`, []int{9}},
		{"nest upload original name", "src/org/org.service.ts", `
import { writeFile } from 'fs/promises';
import { join } from 'path';
export class OrgService {
  async uploadLogo(orgId: string, file: Express.Multer.File) {
    await writeFile(join(BRANDING_DIR, file.originalname), file.buffer);
  }
}
`, []int{6}},
		{"express request field", "server/routes/api.ts", `
router.post('/assets', async (req, res) => {
  const destination = path.join(assetsDir, req.body.fileName);
  await fs.writeFile(destination, Buffer.from(req.body.data, 'base64'));
  res.json({ ok: true });
});
`, []int{4}},
		{"dto property leaf", "apps/api/src/crm/crm.service.ts", `
export class CrmService {
  async archiveMemo(user: AuthUser, dealId: string, dto: ArchiveMemoDto) {
    const memoPath = join(this.memoRoot, dto.memoName);
    writeFileSync(memoPath, dto.body, 'utf8');
  }
}
`, []int{5}},
		{"basename reduces the name", "src/reports/reports.service.ts", `
export class ReportsService {
  async saveSnapshot(label: string, body: string) {
    const destination = path.join(SNAPSHOT_DIR, path.basename(label) + '.csv');
    fs.writeFileSync(destination, body);
  }
}
`, nil},
		{"containment check", "src/files/files.service.ts", `
export class FilesService {
  async store(name: string, body: Buffer) {
    const target = path.resolve(ROOT, name);
    if (!target.startsWith(ROOT + path.sep)) throw new Error('outside');
    await fs.writeFile(target, body);
  }
}
`, nil},
		{"generated name", "src/files/files.service.ts", `
export class FilesService {
  async store(ext: string, body: Buffer) {
    const target = path.join(ROOT, ` + "`${crypto.randomUUID()}.${ext}`" + `);
    await fs.writeFile(target, body);
  }
}
`, nil},
		{"id-typed parameter", "src/files/files.service.ts", `
export class FilesService {
  async store(invoiceId: number, body: Buffer) {
    await fs.writeFile(path.join(ROOT, ` + "`invoice-${invoiceId}.pdf`" + `), body);
  }
}
`, nil},
		{"base handed in too", "src/util/io.ts", `
export async function writeTo(dir: string, name: string, body: string) {
  await fs.writeFile(path.join(dir, name), body);
}
`, nil},
		{"whole path handed in", "src/util/io.ts", `
export async function save(filePath: string, body: string) {
  await fs.writeFile(filePath, body);
}
`, nil},
		{"parameter re-joined onto the base", "src/util/io.ts", `
export async function save(name: string, body: string) {
  name = path.join(EXPORT_DIR, name);
  await fs.writeFile(name, body);
}
`, []int{4}},
		{"id-named parameter", "src/files/files.service.ts", `
export class FilesService {
  async store(reportKey: string, body: Buffer) {
    await fs.writeFile(path.join(ROOT, reportKey + '.bin'), body);
  }
}
`, nil},
		{"template with a literal base", "src/files/files.service.ts", `
export class FilesService {
  async store(name: string, body: Buffer) {
    await fs.writeFile(` + "`uploads/${name}`" + `, body);
  }
}
`, []int{4}},
		{"generated name beside the handed one", "src/files/files.service.ts", `
export class FilesService {
  async store(originalName: string, body: Buffer) {
    await fs.writeFile(path.join(ROOT, ` + "`${randomUUID()}-${originalName}`" + `), body);
  }
}
`, nil},
		{"name through a derivation", "src/files/files.service.ts", `
export class FilesService {
  async store(title: string, body: Buffer) {
    await fs.writeFile(path.join(ROOT, encodeName(title) + '.bin'), body);
  }
}
`, nil},
		{"segment from the session", "src/files/files.service.ts", `
export class FilesService {
  async store(session: Session, body: Buffer) {
    await fs.writeFile(path.join(ROOT, session.tenantSlug, 'settings.json'), body);
  }
}
`, nil},
		{"base read from the request", "src/files/files.service.ts", `
router.post('/x', async (req, res) => {
  const name = 'report.txt';
  await save(req, name);
});
export async function save(req: Request, name: string) {
  await fs.writeFile(path.join(req.body.folder, name), 'x');
}
`, nil},
		{"callback over a directory listing", "controllers/ai.js", `
exports.ingest = async (req, res) => {
  const files = fs.readdirSync(inputDir);
  await files.reduce(async (promise, file) => {
    await promise;
    fs.renameSync(path.join(inputDir, file), path.join(ingestedDir, file));
  }, Promise.resolve());
};
`, nil},
		{"named arrow keeps its parameters", "src/files/store.ts", `
export const store = async (fileName: string, body: string) => {
  await fs.writeFile(path.join(ROOT, fileName), body);
};
`, []int{3}},
		{"read is not a write", "src/files/files.service.ts", `
export class FilesService {
  async load(name: string) {
    return fs.readFileSync(path.join(ROOT, name));
  }
}
`, nil},
		{"cli tool", "cmd/export/main.ts", `
export async function save(name: string, body: string) {
  await fs.writeFile(path.join(OUT_DIR, name), body);
}
`, nil},
		{"name through a hash", "src/cache.ts", `
export async function cache(key: string, body: string) {
  await fs.writeFile(path.join(CACHE_DIR, sha256(key) + '.json'), body);
}
`, nil},

		// Python
		{"py service parameter", "app/services/archive.py", `
import os
ARCHIVE = "/srv/archive"
def save_packet(packet_label, contents):
    target = os.path.join(ARCHIVE, f"{packet_label}.json")
    with open(target, "w") as fh:
        fh.write(contents)
`, []int{6}},
		{"py pathlib request name", "app/views.py", `
def store(request):
    name = request.GET.get("name", "packet.bin")
    target = BASE_EXPORT_DIR / name
    target.write_bytes(request.body)
`, []int{5}},
		{"py read mode", "app/services/archive.py", `
def load_packet(packet_label):
    with open(os.path.join(ARCHIVE, packet_label), "r") as fh:
        return fh.read()
`, nil},
		{"py save of a message", "app/services/installer.py", `
def enhance(self, enh_label):
    self.installer.save(f"Add enhancement {enh_label}")
`, nil},
		{"py upload save", "app/views.py", `
def upload(request):
    f = request.files["doc"]
    f.save(os.path.join(UPLOADS, f.filename))
`, []int{4}},
		{"py secure_filename", "app/views.py", `
def upload(request):
    f = request.files["doc"]
    f.save(os.path.join(UPLOADS, secure_filename(f.filename)))
`, nil},

		// Java
		{"java service resolve", "src/main/java/com/x/ExportService.java", `
public class ExportService {
    public String writeReport(String fileName, byte[] data) throws IOException {
        Path target = baseDir.resolve(fileName);
        Files.write(target, data);
        return fileName;
    }
}
`, []int{5}},
		{"java new File(dir, name)", "src/main/java/com/x/ExportService.java", `
public class ExportService {
    public void archive(String reference, String text) throws IOException {
        try (FileWriter writer = new FileWriter(new File(root, reference))) { writer.write(text); }
    }
}
`, []int{4}},
		{"java upload original filename", "src/main/java/com/x/FileServer.java", `
public class FileServer {
    @PostMapping("/upload")
    public String upload(@RequestParam("file") MultipartFile multipartFile) throws IOException {
        var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
        Files.copy(multipartFile.getInputStream(), destinationFile);
        return "ok";
    }
}
`, []int{6}},
		{"java normalize startsWith", "src/main/java/com/x/ExportService.java", `
public class ExportService {
    public void writeReport(String fileName, byte[] data) throws IOException {
        Path target = baseDir.resolve(fileName).normalize();
        if (!target.startsWith(baseDir)) throw new SecurityException("outside");
        Files.write(target, data);
    }
}
`, nil},
		{"java long id", "src/main/java/com/x/ExportService.java", `
public class ExportService {
    public void writeInvoice(long invoice, byte[] data) throws IOException {
        Files.write(baseDir.resolve("invoice-" + invoice + ".pdf"), data);
    }
}
`, nil},

		// Kotlin
		{"kotlin File(dir, name).writeText", "src/main/kotlin/x/Export.kt", `
class Export {
    fun save(fileName: String, body: String) {
        File(exportDir, fileName).writeText(body)
    }
}
`, []int{4}},
		{"kotlin read", "src/main/kotlin/x/Export.kt", `
class Export {
    fun load(fileName: String): String = File(exportDir, fileName).readText()
}
`, nil},

		// Go
		{"go filepath.Join", "internal/store/store.go", `
package store

func (s *Store) Save(name string, data []byte) error {
	return os.WriteFile(filepath.Join(s.root, name), data, 0o600)
}
`, []int{5}},
		{"go filepath.Base", "internal/store/store.go", `
package store

func (s *Store) Save(name string, data []byte) error {
	return os.WriteFile(filepath.Join(s.root, filepath.Base(name)), data, 0o600)
}
`, nil},
		{"go upload filename", "internal/http/upload.go", `
package http

func upload(c *gin.Context) {
	file, _ := c.FormFile("file")
	dst := filepath.Join(uploadDir, file.Filename)
	c.SaveUploadedFile(file, dst)
}
`, []int{7}},

		// C#
		{"cs Path.Combine", "Services/ExportService.cs", `
public class ExportService {
    public async Task Save(string reportName, string csv) {
        var path = Path.Combine(_exportRoot, reportName);
        await File.WriteAllTextAsync(path, csv);
    }
}
`, []int{5}},
		{"cs GetFileName", "Services/ExportService.cs", `
public class ExportService {
    public async Task Save(string reportName, string csv) {
        var path = Path.Combine(_exportRoot, Path.GetFileName(reportName));
        await File.WriteAllTextAsync(path, csv);
    }
}
`, nil},

		// PHP
		{"php concat", "app/Services/Export.php", `<?php
class Export {
    public function save($name, $body) {
        file_put_contents($this->dir . '/' . $name, $body);
    }
}
`, []int{4}},
		{"php upload move", "app/Http/Controllers/Upload.php", `<?php
class Upload {
    public function store(Request $request) {
        $file = $request->file('doc');
        $file->move(storage_path('docs'), $file->getClientOriginalName());
    }
}
`, []int{5}},
		{"php basename", "app/Services/Export.php", `<?php
class Export {
    public function save($name, $body) {
        file_put_contents($this->dir . '/' . basename($name), $body);
    }
}
`, nil},

		// Ruby
		{"ruby File.join", "app/services/export.rb", `
class Export
  def save(name, body)
    File.write(File.join(EXPORT_DIR, name), body)
  end
end
`, []int{4}},
		{"ruby params", "app/controllers/files_controller.rb", `
class FilesController < ApplicationController
  def create
    File.open(Rails.root.join("uploads", params[:name]), "wb") { |f| f.write(request.body.read) }
  end
end
`, []int{4}},
		{"ruby basename", "app/services/export.rb", `
class Export
  def save(name, body)
    File.write(File.join(EXPORT_DIR, File.basename(name)), body)
  end
end
`, nil},
	})
}

// Every guard is load-bearing: removing it from a clean case must make the
// write reportable again.
func TestEachGuardIsWhatClearsTheWrite(t *testing.T) {
	guards := []string{
		"path.basename(name)", "Paths.get(name).getFileName()", "secure_filename(name)", "sanitizeFilename(name)",
		"target.startsWith(ROOT)", "path.relative(ROOT, target)", "fs.realpathSync(target)", "filepath.IsLocal(name)",
		"name.includes('..')", "/^[a-z]+$/.test(name)", "name.replace(/[^a-z]/g, '')", "Path.GetFileName(name) == name",
	}
	for _, g := range guards {
		src := `
export class S {
  async save(name: string, body: string) {
    const target = path.join(ROOT, name);
    check(` + g + `);
    await fs.writeFile(target, body);
  }
}
`
		if got := ScanFile("src/s.service.ts", lexctx.LangJavaScript, []byte(src)); len(got) != 0 {
			t.Errorf("guard %q: still reported", g)
		}
	}
	bare := `
export class S {
  async save(name: string, body: string) {
    const target = path.join(ROOT, name);
    await fs.writeFile(target, body);
  }
}
`
	if got := ScanFile("src/s.service.ts", lexctx.LangJavaScript, []byte(bare)); len(got) != 1 {
		t.Fatalf("without a guard: %d findings, want 1", len(got))
	}
}

func TestScanArtifactsSkipsTestsAndReportsOncePerLine(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, src string) discovery.Artifact {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		return discovery.Artifact{Path: rel, AbsPath: p}
	}
	src := `
export class S {
  async save(name: string, body: string) { await fs.writeFile(path.join(ROOT, name), body); await fs.writeFile(path.join(ROOT, name), body); }
}
`
	arts := []discovery.Artifact{write("src/s.service.ts", src), write("src/s.service.test.ts", src)}
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	got := fs.Findings()
	if len(got) != 1 || got[0].Location.FilePath != "src/s.service.ts" {
		t.Fatalf("got %+v", got)
	}
}
