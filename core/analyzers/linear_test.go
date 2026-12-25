package analyzers_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/analyzers/agentflow"
	"github.com/nox-hq/nox/core/analyzers/ai"
	"github.com/nox-hq/nox/core/analyzers/appconfig"
	"github.com/nox-hq/nox/core/analyzers/archiveextract"
	"github.com/nox-hq/nox/core/analyzers/audittrail"
	"github.com/nox-hq/nox/core/analyzers/authz"
	"github.com/nox-hq/nox/core/analyzers/codeeval"
	"github.com/nox-hq/nox/core/analyzers/credstore"
	"github.com/nox-hq/nox/core/analyzers/data"
	"github.com/nox-hq/nox/core/analyzers/deserial"
	"github.com/nox-hq/nox/core/analyzers/errleak"
	"github.com/nox-hq/nox/core/analyzers/filectl"
	"github.com/nox-hq/nox/core/analyzers/fileperms"
	"github.com/nox-hq/nox/core/analyzers/hardening"
	"github.com/nox-hq/nox/core/analyzers/iac"
	"github.com/nox-hq/nox/core/analyzers/logleak"
	"github.com/nox-hq/nox/core/analyzers/loopbound"
	"github.com/nox-hq/nox/core/analyzers/memsafe"
	"github.com/nox-hq/nox/core/analyzers/outbound"
	"github.com/nox-hq/nox/core/analyzers/pathjoin"
	"github.com/nox-hq/nox/core/analyzers/protopollution"
	"github.com/nox-hq/nox/core/analyzers/respleak"
	"github.com/nox-hq/nox/core/analyzers/secrets"
	"github.com/nox-hq/nox/core/analyzers/shellcmd"
	"github.com/nox-hq/nox/core/analyzers/slop"
	"github.com/nox-hq/nox/core/analyzers/sqltext"
	"github.com/nox-hq/nox/core/analyzers/taintflow"
	"github.com/nox-hq/nox/core/analyzers/templates"
	"github.com/nox-hq/nox/core/analyzers/unboundedread"
	"github.com/nox-hq/nox/core/analyzers/upload"
	"github.com/nox-hq/nox/core/analyzers/weakcrypto"
	"github.com/nox-hq/nox/core/analyzers/xmlentity"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/internal/workcount"
)

type scanner interface {
	ScanArtifacts(context.Context, []discovery.Artifact) (*findings.FindingSet, error)
}

type aiScanner struct{ a *ai.Analyzer }

func (s aiScanner) ScanArtifacts(ctx context.Context, arts []discovery.Artifact) (*findings.FindingSet, error) {
	fs, _, err := s.a.ScanArtifacts(ctx, arts)
	return fs, err
}

// crowded is one file per analyzer, full of what that analyzer reports: head
// once, then line as often as asked, with # replaced by the number and % by
// letters that differ each time. csvinject is missing: it reports a file once.
var crowded = []struct {
	name       string
	a          func() scanner
	path       string
	head, line string
}{
	{"agentflow", func() scanner { return agentflow.NewAnalyzer() }, "app/a.py", "", "def f#():\n    q = request.args.get('q')\n    client.chat.completions.create(model='m', messages=[{'role': 'user', 'content': q}])\n"},
	{"ai", func() scanner { return aiScanner{ai.NewAnalyzer()} }, "app/a.py", "import logging\n", "logging.info(f\"prompt: {prompt} response: {response}\")\n"},
	{"appconfig", func() scanner { return appconfig.NewAnalyzer() }, "src/a.js", "", "res.cookie('session', token);\n"},
	{"archiveextract", func() scanner { return archiveextract.NewAnalyzer() }, "a/unzip.go", "package a\n\nimport (\n\t\"archive/zip\"\n\t\"io\"\n\t\"os\"\n\t\"path/filepath\"\n)\n", "func f#(r *zip.ReadCloser, dst string) error {\n\tfor _, f := range r.File {\n\t\tp := filepath.Join(dst, f.Name)\n\t\tout, err := os.Create(p)\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\t\trc, _ := f.Open()\n\t\t_, _ = io.Copy(out, rc)\n\t}\n\treturn nil\n}\n"},
	{"audittrail", func() scanner { return audittrail.NewAnalyzer() }, "routes/users.ts", "async function login(req) {\n  await audit(req, 'login');\n}\n", "router.delete('/users#/:id', requireRole('admin'), async (req, res) => {\n  const user = await userRepo.findOneBy({ id: req.params.id });\n  await userRepo.remove(user);\n  res.status(204).end();\n});\n"},
	{"codeeval", func() scanner { return codeeval.NewAnalyzer() }, "src/a.js", "", "res.send('Welcome ' + eval(req.query.name));\n"},
	{"credstore", func() scanner { return credstore.NewAnalyzer() }, "app/models.py", "from app import db\n", "class User#(db.Model):\n    password = db.Column(db.String(80))\n"},
	{"data", func() scanner { return data.NewAnalyzer() }, "app/a.py", "", "ssn = '536-22-#'; email = 'jane.miller#@corp-mail.com'\n"},
	{"deserial", func() scanner { return deserial.NewAnalyzer() }, "app/a.py", "", "bundle = pickle.loads(raw)\n"},
	{"errleak", func() scanner { return errleak.NewAnalyzer() }, "src/routes.ts", "", "try { run(); } catch (err) {\n  res.status(500).json({ error: err.message, stack: err.stack });\n}\n"},
	{"filectl", func() scanner { return filectl.NewAnalyzer() }, "src/reports.service.ts", "import * as fs from 'fs';\nimport * as path from 'path';\nconst DIR = path.join(process.cwd(), 'snapshots');\n", "export async function save#(label: string, body: string) {\n  const p = path.join(DIR, `${label}.json`);\n  fs.writeFileSync(p, body);\n}\n"},
	{"fileperms", func() scanner { return fileperms.NewAnalyzer() }, "a/a.go", "package a\n\nimport \"os\"\n", "func f#(p string, b []byte) { _ = os.WriteFile(p, b, 0666) }\n"},
	{"authz ruby", func() scanner { return authz.NewAnalyzer() }, "app/controllers/a_controller.rb", "", "def show#\n  role = cookies[:role]\n  if role == 'admin'\n    render json: secrets\n  end\nend\n"},
	{"hardening cookie", func() scanner { return hardening.NewAnalyzer() }, "app/a.py", "", "resp.set_cookie('sid', v, secure=False, httponly=True)\n"},
	{"hardening tls", func() scanner { return hardening.NewAnalyzer() }, "app/b.py", "import requests\n", "requests.get(u, verify=False)\n"},
	{"iac docker", func() scanner { return iac.NewAnalyzer() }, "Dockerfile", "FROM alpine\n", "RUN curl http://x | sh\n"},
	{"logleak", func() scanner { return logleak.NewAnalyzer() }, "app/a.py", "import logging\ndef a(password):\n", "    logging.info('password %s' % password)\n"},
	{"loopbound", func() scanner { return loopbound.NewAnalyzer() }, "routes/a.ts", "", "router.get('/f#', async (req, res) => {\n  const periods = parseInt((req.query.periods as string) || '12', 10);\n  const schedule = [];\n  for (let i = 0; i < periods; i++) {\n    schedule.push(i);\n  }\n  res.json(schedule);\n});\n"},
	{"memsafe", func() scanner { return memsafe.NewAnalyzer() }, "a/a.go", "package a\n\nimport \"encoding/binary\"\n", "func f#(b []byte) []byte { return make([]byte, int32(binary.BigEndian.Uint64(b))) }\n"},
	{"outbound", func() scanner { return outbound.NewAnalyzer() }, "app/hooks.py", "", "requests.post(hook.url, json=body)\n"},
	{"pathjoin", func() scanner { return pathjoin.NewAnalyzer() }, "src/files.service.ts", "http.createServer(app);\n", "export async function f#(ref) {\n  const p = path.resolve(this.uploadDir, ref, fileName);\n  return await readFile(p);\n}\n"},
	{"protopollution", func() scanner { return protopollution.NewAnalyzer() }, "src/merge.js", "", "function merge#(target, source) {\n  for (const key in source) {\n    if (typeof source[key] === 'object') {\n      merge#(target[key], source[key]);\n    } else {\n      target[key] = source[key];\n    }\n  }\n}\n"},
	{"respleak", func() scanner { return respleak.NewAnalyzer() }, "src/a.js", "", "app.get('/u#', async (req, res) => {\n  res.json({ id: user.id, password: user.password });\n});\n"},
	{"secrets", func() scanner { return secrets.NewAnalyzer() }, "app/a.py", "", "aws# = 'AKIA%IOSFODNN7QZXA'\n"},
	{"shellcmd", func() scanner { return shellcmd.NewAnalyzer() }, "app/a.py", "import subprocess\n", "def f#(name):\n    subprocess.run(f'tar {name}', shell=True)\n"},
	{"shellcmd js", func() scanner { return shellcmd.NewAnalyzer() }, "src/a.js", "const { execSync } = require('child_process');\n", "function f#(n) { execSync('kill ' + n); }\n"},
	{"shellcmd java", func() scanner { return shellcmd.NewAnalyzer() }, "src/A.java", "", "void f#(String n) { Runtime.getRuntime().exec(n); }\n"},
	{"shellcmd java names", func() scanner { return shellcmd.NewAnalyzer() }, "src/A.java", "", "void f#(String n) { String c# = \"ls \" + n; Runtime.getRuntime().exec(c#); }\n"},
	{"authz ruby no end", func() scanner { return authz.NewAnalyzer() }, "app/controllers/a_controller.rb", "", "def show#\n  role = cookies[:role]\n  render json: secrets if role == 'admin'\n"},
	{"loopbound one read", func() scanner { return loopbound.NewAnalyzer() }, "routes/a.ts", "const far = parseInt(req.query.far, 10);\n" + strings.Repeat("\n", 70), "const n# = parseInt(req.query.n, 10);\nfor (let i = 0; i < n#; i++) { work(); }\nfor (let i = 0; i < far; i++) { work(); }\n"},
	{"slop", func() scanner { return slop.NewAnalyzer() }, "app/a.py", "", "import notapkg#\n"},
	{"sqltext", func() scanner { return sqltext.NewAnalyzer() }, "app/db.py", "", "cursor.execute(f\"SELECT * FROM users WHERE username = '{username}'\")\n"},
	{"taintflow", func() scanner { return taintflow.NewAnalyzer() }, "app/a.py", "", "def f#():\n    q = request.args.get('id')\n    cursor.execute('SELECT * FROM t WHERE id = ' + q)\n"},
	{"templates", func() scanner { return templates.NewAnalyzer() }, "app/templates/a.html", "", "<p>{{ note.text | safe }}</p>\n"},
	{"unboundedread", func() scanner { return unboundedread.NewAnalyzer() }, "src/a.js", "const express = require('express');\n", "app.get('/u#', async (req, res) => {\n  res.json(await User.find({}));\n});\n"},
	{"upload", func() scanner { return upload.NewAnalyzer() }, "app/views.py", "", "def up#():\n    f = request.files.get('doc')\n    f.save('/srv/doc')\n"},
	{"weakcrypto hash", func() scanner { return weakcrypto.NewAnalyzer() }, "app/a.py", "import hashlib\n", "h# = hashlib.md5(password).hexdigest()\n"},
	{"weakcrypto random", func() scanner { return weakcrypto.NewAnalyzer() }, "src/a.js", "", "const token# = Math.random().toString(36);\n"},
	{"xmlentity", func() scanner { return xmlentity.NewAnalyzer() }, "src/A.java", "", "Document d# = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new InputSource(r));\n"},
	{"authz", func() scanner { return authz.NewAnalyzer() }, "src/auth.js", "", "app.post('/login#', async (req, res) => {\n  const user = await User.findOne({ email: req.body.email });\n  if (!user) return res.status(404).json({ error: 'User not found' });\n  if (!(await bcrypt.compare(req.body.password, user.password))) return res.status(401).json({ error: 'Wrong password' });\n  res.json({ ok: true });\n});\n"},
	{"hardening java", func() scanner { return hardening.NewAnalyzer() }, "src/A.java", "", "void f#(HttpServletResponse r) { Cookie c = new Cookie(\"sid\", v); c.setSecure(false); r.addCookie(c); }\n"},
	{"iac k8s", func() scanner { return iac.NewAnalyzer() }, "deploy/a.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n", "  - name: c#\n    image: nginx:latest\n    securityContext:\n      privileged: true\n"},
}

// TestAnalyzersCountLinesOnce guards #1421: the line of a finding comes from an
// index built once per file, however many findings the file has. Without the
// pin that srcfile.Reader sets, four times the file is sixteen times the work.
//
// It is not parallel: workcount counts for the whole process.
func TestAnalyzersCountLinesOnce(t *testing.T) {
	const n = 50
	for _, c := range crowded {
		t.Run(c.name, func(t *testing.T) {
			small, few := scanCrowded(t, c.a(), c.path, crowd(c.head, c.line, n))
			large, many := scanCrowded(t, c.a(), c.path, crowd(c.head, c.line, 4*n))
			if few < n || many < 4*n {
				t.Fatalf("the file is not full of findings: %d and %d for %d and %d places", few, many, n, 4*n)
			}
			for _, k := range []workcount.Kind{workcount.OffsetWalk, workcount.Lex, workcount.Rescan} {
				if large[k] > 5*small[k] {
					t.Errorf("%s: %d for %d findings, %d for %d: more than linear", k, small[k], few, large[k], many)
				}
			}
		})
	}
}

func crowd(head, line string, n int) string {
	var b strings.Builder
	b.WriteString(head)
	for i := range n {
		letters := string([]byte{'A' + byte(i%26), 'A' + byte(i/26%26), 'Q'})
		b.WriteString(strings.NewReplacer("#", strconv.Itoa(1000+i), "%", letters).Replace(line))
	}
	return b.String()
}

// scanCrowded scans src and a small second file, so that an analyzer that
// reports only after reading everything is seen to do so with src released.
func scanCrowded(t *testing.T, a scanner, path, src string) (work workcount.Counts, found int) {
	t.Helper()
	typ := discovery.Source
	if filepath.Base(path) == "Dockerfile" {
		typ = discovery.Container
	}
	dir := t.TempDir()
	var arts []discovery.Artifact
	for _, f := range []struct{ path, src string }{
		{path, src},
		{filepath.ToSlash(filepath.Join(filepath.Dir(path), "zz"+filepath.Ext(path))), "x\n"},
	} {
		abs := filepath.Join(dir, filepath.FromSlash(f.path))
		if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(f.src), 0o600); err != nil {
			t.Fatal(err)
		}
		arts = append(arts, discovery.Artifact{Path: f.path, AbsPath: abs, Type: typ, Size: int64(len(f.src))})
	}
	stop := workcount.Start()
	fs, err := a.ScanArtifacts(context.Background(), arts)
	work = stop()
	if err != nil {
		t.Fatal(err)
	}
	return work, len(fs.Findings())
}
