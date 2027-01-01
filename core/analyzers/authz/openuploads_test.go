package authz

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
)

const (
	upExpress = "const uploadDir = path.resolve(process.env.UPLOAD_DIR || './uploads');\napp.use('/uploads', express.static(uploadDir));\n"
	upRoute   = "router.get('/:id/download', authenticate, async (req, res) => {\n  const doc = await find(req.params.id);\n  if (doc.ownerId !== req.user.id) return res.status(403).end();\n  res.download(path.resolve('uploads', doc.fileName));\n});\n"
	upURLs    = "urlpatterns = [] + static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)\n"
	upDebugOn = "DEBUG = os.environ.get(\"DJANGO_DEBUG\", \"1\") == \"1\"\nMEDIA_ROOT = BASE_DIR / \"media\"\n"
	upView    = "@login_required\ndef download(request, pk):\n    doc = get_object_or_404(Document, pk=pk)\n    if not can_see(request.user, doc):\n        raise PermissionDenied\n    return FileResponse(doc.file.open(\"rb\"), as_attachment=True)\n"
)

func openUploadFindings(t *testing.T, files map[string]string) []string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, f := range scanRoot(t, dir, false) {
		if f.RuleID == OpenUploadRuleID {
			got = append(got, f.Location.FilePath+": "+f.Message)
		}
	}
	return got
}

func TestOpenUploadFolderQuiet(t *testing.T) {
	express := func(server, route string) map[string]string {
		return map[string]string{"server.js": server, "routes/docs.js": route}
	}
	django := func(settings, view string) map[string]string {
		return map[string]string{"manage.py": "", "app/urls.py": upURLs, "app/settings.py": settings, "app/views.py": view}
	}
	cases := map[string]map[string]string{
		"DEBUG off by default":                   django("DEBUG = os.getenv(\"DJANGO_DEBUG\", \"False\").lower() in {\"1\", \"true\"}\n", upView),
		"DEBUG from a typed env":                 django("env = environ.Env(\n    DEBUG=(bool, False),\n)\nDEBUG = env(\"DEBUG\")\n", upView),
		"DEBUG not stated":                       django("MEDIA_ROOT = '/m'\n", upView),
		"files stored elsewhere":                 {"manage.py": "", "app/urls.py": upURLs, "app/settings.py": upDebugOn, "app/views.py": upView, "app/models.py": "class Document(models.Model):\n    file = models.FileField(storage=private_storage)\n"},
		"a storage backend":                      django(upDebugOn+"DEFAULT_FILE_STORAGE = 'storages.backends.s3boto3.S3Boto3Storage'\n", upView),
		"an open download":                       django(upDebugOn, "def download(request, pk):\n    return FileResponse(Document.objects.get(pk=pk).file.open(\"rb\"))\n"),
		"no download":                            {"server.js": upExpress},
		"public images, download from elsewhere": express(upExpress, strings.Replace(upRoute, "path.resolve('uploads', doc.fileName)", "path.join(EXPORT_DIR, 'orders.pdf')", 1)),
		"a download without a check":             express(upExpress, "router.get('/:id', async (req, res) => {\n  res.download(path.resolve('uploads', req.params.id));\n});\n"),
		"the folder is guarded":                  express("app.use('/uploads', requireAuth, express.static('uploads'));\n", upRoute),
		"guarded by an earlier use":              express("app.use('/uploads', requireAuth);\napp.use('/uploads', express.static('uploads'));\n", upRoute),
		"sign-in before everything":              express("app.use(authenticate);\napp.use('/uploads', express.static('uploads'));\n", upRoute),
		"a plugin that serves nothing":           express("app.register(fastifyStatic, { root: path.resolve('uploads'), serve: false });\n", upRoute),
		"a commented mount":                      express("// app.use('/uploads', express.static('uploads'));\n", upRoute),
		"another project's folder":               {"a/package.json": "{}", "a/server.js": upExpress, "b/package.json": "{}", "b/docs.js": upRoute},
		"another join above the read":            express(upExpress, "function save(name) {\n  return path.join('uploads', name);\n}\napp.setNotFoundHandler((req, reply) => {\n  if (!req.url) return reply.status(403).send();\n  reply.send(fs.createReadStream(path.join(clientDir, 'index.html')));\n});\n"),
		"a front-end bundle":                     express("const clientDir = path.resolve('dist/client');\napp.register(fastifyStatic, { root: clientDir });\n", "app.get('/x', authenticate, (req, reply) => {\n  reply.send(fs.createReadStream(path.join('dist/client', 'index.html')));\n});\n"),
		"the guard of the route above":           express(upExpress, "app.get('/x', async (req, reply) => {\n  return reply.status(403).send();\n});\napp.setNotFoundHandler((req, reply) => {\n  reply.send(fs.createReadStream(path.join('uploads', 'missing.png')));\n});\n"),
		"an import reading its upload":           express(upExpress, "router.post('/import', authenticate, (req, res) => {\n  if (!req.file) return res.status(403).end();\n  fs.createReadStream(req.file.path).pipe(csv());\n});\n"),
	}
	for name, files := range cases {
		if got := openUploadFindings(t, files); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestOpenUploadFolderReported(t *testing.T) {
	cases := map[string]struct {
		files map[string]string
		at    string
		says  string
	}{
		"express": {map[string]string{"server.js": upExpress, "routes/docs.js": upRoute}, "server.js", ""},
		"fastify, a constant both files name": {map[string]string{
			"src/index.ts": "await app.register(fastifyStatic, {\n  root: UPLOAD_DIR,\n  prefix: '/uploads/',\n});\n",
			"src/docs.ts":  "app.get('/d/:id', { preHandler: [authenticate] }, async (req, reply) => {\n  const filePath = path.join(UPLOAD_DIR, doc.fileName);\n  return reply.send(fs.createReadStream(filePath));\n});\n",
		}, "src/index.ts", ""},
		"the handler's own name for the path": {map[string]string{"server.js": upExpress, "docs.js": "router.get('/a', authenticate, (req, res) => {\n  const filePath = path.resolve('uploads', doc.name);\n  res.download(filePath);\n});\nrouter.get('/b', authenticate, (req, res) => {\n  const filePath = path.resolve('exports', job.name);\n  res.download(filePath);\n});\n"}, "server.js", ""},
		"fastapi": {map[string]string{
			"app/main.py":   "app.mount(\"/uploads\", StaticFiles(directory=settings.UPLOAD_DIR), name=\"uploads\")\n",
			"app/proofs.py": "@router.get(\"/{i}/download\")\ndef get(i: int, user: User = Depends(get_current_user)):\n    file_path = os.path.join(settings.UPLOAD_DIR, proof.file_path)\n    return FileResponse(file_path)\n",
		}, "app/main.py", ""},
		"django": {map[string]string{"manage.py": "", "app/urls.py": upURLs, "app/settings.py": upDebugOn, "app/views.py": upView}, "app/urls.py", "while DEBUG is on"},
	}
	for name, c := range cases {
		got := openUploadFindings(t, c.files)
		if len(got) != 1 || !strings.HasPrefix(got[0], c.at+": ") || !strings.Contains(got[0], c.says) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Many downloads and mounts in one file must not cost them times its size.
func TestOpenUploadFolderReadsAFileOnce(t *testing.T) {
	work := func(n int) int64 {
		src := []byte(strings.Repeat("app.use('/uploads', express.static('uploads'));\n", n) +
			strings.Repeat("router.get('/d', authenticate, (req, res) => {\n  res.download(path.resolve('uploads', doc.name));\n});\n", n))
		u := &openUploads{roots: map[string]bool{}}
		stop := workcount.Start()
		u.read("server.js", false, src)
		counts := stop()
		if len(u.mounts) != n || len(u.reads) != n {
			t.Fatalf("mounts %d, reads %d, want %d", len(u.mounts), len(u.reads), n)
		}
		return counts[workcount.Rescan]
	}
	short, long := work(200), work(800)
	if short == 0 || long > 5*short {
		t.Errorf("%d bytes read for 200 of each, %d for 800: want about four times", short, long)
	}
}

// Two folders are the same when their paths end alike, a sign-in is not a
// session, a guard on the mount's own URL counts whatever it is called, and a
// plugin's options are read as a whole.
func TestOpenUploadFolderNarrow(t *testing.T) {
	project := func(server, route string) map[string]string {
		return map[string]string{"server.js": server, "docs.js": route}
	}
	reads := func(expr string) string {
		return "router.get('/d', authenticate, (req, res) => {\n  res.download(" + expr + ");\n});\n"
	}
	quiet := map[string]map[string]string{
		"a sibling folder":           project("app.use('/uploads', express.static('uploads/public'));\n", reads("path.resolve('uploads/private', doc.name)")),
		"a sibling folder in parts":  project("app.use('/uploads', express.static(path.join(__dirname, 'uploads', 'public')));\n", reads("path.join(__dirname, 'uploads', 'private', doc.name)")),
		"below a shared constant":    project("app.use('/uploads', express.static(path.join(UPLOAD_DIR, 'public')));\n", reads("path.join(UPLOAD_DIR, 'private', doc.name)")),
		"a subfolder of a named one": project(upExpress, reads("path.join(uploadDir, 'exports', doc.name)")),
		"a guard on the same URL":    project("app.use('/files', onlyMembers);\napp.use('/files', express.static('uploads'));\n", upRoute),
		"a guard on a parent URL":    project("app.use('/private', gate.check());\napp.use('/private/files', express.static('uploads'));\n", upRoute),
		"serve false before root":    project("app.register(fastifyStatic, { serve: false, root: path.resolve('uploads') });\n", upRoute),
		"a hook before root":         project("app.register(fastifyStatic, {\n  preHandler: check,\n  root: path.resolve('uploads'),\n});\n", upRoute),
	}
	for name, files := range quiet {
		if got := openUploadFindings(t, files); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
	reported := map[string]map[string]string{
		"a session is no sign-in":             project("app.use(session({ secret: s }));\napp.use('/uploads', express.static('uploads'));\n", upRoute),
		"a guard on another URL":              project("app.use('/admin', onlyAdmins);\napp.use('/uploads', express.static('uploads'));\n", upRoute),
		"the same two segments":               project("app.use('/f', express.static('uploads/invoices'));\n", reads("path.join(__dirname, 'uploads', 'invoices', doc.name)")),
		"a record beside the file name":       project(upExpress, "router.get('/d', authenticate, async (req, res) => {\n  const doc = await repo.findOne({ relations: ['lease'] });\n  res.download(path.join(uploadDir, path.basename(doc.fileUrl)));\n});\n"),
		"a file named in the read":            project("app.use('/uploads', express.static('uploads'));\n", reads("path.join('uploads', 'terms.pdf')")),
		"a constant defined in one file only": project("const UPLOAD_DIR = './uploads';\napp.use('/uploads', express.static(UPLOAD_DIR));\n", reads("path.join(UPLOAD_DIR, doc.name)")),
	}
	for name, files := range reported {
		if got := openUploadFindings(t, files); len(got) != 1 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A handler is read once however many downloads it holds, and neither a long
// run of decorators nor a very long line is read again for each.
func TestOpenUploadFolderHandlersAreReadOnce(t *testing.T) {
	work := func(src string, reads int) {
		t.Helper()
		u := &openUploads{roots: map[string]bool{}}
		stop := workcount.Start()
		u.read("a.py", true, []byte(src))
		read := stop()[workcount.Rescan]
		if len(u.reads) != reads {
			t.Fatalf("reads %d, want %d", len(u.reads), reads)
		}
		if read == 0 || read > 2*int64(len(src)) {
			t.Errorf("%d bytes read for a file of %d: want it read once", read, len(src))
		}
	}
	dl := "    return FileResponse(os.path.join(UPLOAD_DIR, name))\n"
	work("@login_required\ndef get(request):\n"+strings.Repeat(dl, 70), 70)
	work("@login_required\ndef get(request):\n    x = ["+strings.Repeat("FileResponse(p), ", 500)+"]\n", 500)
	work(strings.Repeat("@a\n", 2_000)+"def get(request):\n"+strings.Repeat("    if x: raise Http404\n"+dl, 200), 200)
}

// DEBUG is on only where the settings say so plainly, and never where one of
// them says False.
func TestOpenUploadFolderDebug(t *testing.T) {
	django := func(settings ...string) map[string]string {
		files := map[string]string{"manage.py": "", "app/urls.py": upURLs, "app/views.py": upView}
		for i, s := range settings {
			files[fmt.Sprintf("app/settings%d.py", i)] = s
		}
		return files
	}
	on := []string{
		"DEBUG = True\n",
		"DEBUG = env_bool(\"DJANGO_DEBUG\", True)\n",
		"DEBUG = os.environ.get(\"DJANGO_DEBUG\", \"1\") == \"1\"\n",
		"DEBUG = os.getenv(\"DJANGO_DEBUG\", \"True\").lower() == \"true\"\n",
		"DEBUG = config(\"DEBUG\", default=True, cast=bool)\n",
	}
	for _, settings := range on {
		if got := openUploadFindings(t, django(settings)); len(got) != 1 {
			t.Errorf("%q: %v", settings, got)
		}
	}
	off := [][]string{
		{"DEBUG = os.environ.get(\"DJANGO_DEBUG\", \"True\").lower() in {\"1\", \"true\"}\n"},
		{"DEBUG = os.environ.get(\"MODE\") in (\"dev\", \"true\")\n"},
		{"DEBUG = os.getenv(\"DJANGO_DEBUG\", \"0\") == \"0\"\n"},
		{"DEBUG = os.getenv(\"DJANGO_DEBUG\", \"1\") != \"1\"\n"},
		{"DEBUG = True\n", "DEBUG = False\n"},
		{"DEBUG = True\n", "if PRODUCTION:\n    DEBUG = False\n"},
		{"DEBUG = True\n", "DEBUG = os.getenv(\"DJANGO_DEBUG\", \"False\") == \"True\"\n"},
	}
	for _, settings := range off {
		if got := openUploadFindings(t, django(settings...)); len(got) != 0 {
			t.Errorf("%q: %v", settings, got)
		}
	}
}

// A definition or a mount URL longer than a line that is read is not read.
func TestOpenUploadFolderLongTextIsNotRead(t *testing.T) {
	long := strings.Repeat("a/", 1_500)
	for name, server := range map[string]string{
		"a definition": "const uploadDir = '" + long + "uploads';\napp.use('/u', express.static(uploadDir));\n",
		"a mount URL":  "app.use('/" + long + "', express.static('uploads'));\n",
	} {
		if got := openUploadFindings(t, map[string]string{"server.js": server, "docs.js": upRoute}); len(got) != 0 {
			t.Errorf("%s: reported", name)
		}
	}
}

// A definition many downloads name is taken apart once.
func TestOpenUploadFolderDefinitionsAreReadOnce(t *testing.T) {
	src := []byte("const uploadDir = path.join(" + strings.Repeat("'x', ", 300) + "'uploads');\n" +
		strings.Repeat("router.get('/d', authenticate, (req, res) => {\n  res.download(path.join(uploadDir, name));\n});\n", 500))
	u := &openUploads{roots: map[string]bool{}}
	stop := workcount.Start()
	u.read("server.js", false, src)
	read := stop()[workcount.UseScan]
	if len(u.reads) != 500 {
		t.Fatalf("reads %d, want 500", len(u.reads))
	}
	if read == 0 || read > int64(len(src)) {
		t.Errorf("%d bytes taken apart for a file of %d: want each definition once", read, len(src))
	}
}

// Mounts are not compared with every read, and what one expression follows and
// names is bounded.
func TestOpenUploadFolderMatchingIsLinear(t *testing.T) {
	linear := func(what string, kind workcount.Kind, n int, src func(n int) string) {
		t.Helper()
		work := func(n int) int64 {
			u := &openUploads{roots: map[string]bool{}}
			u.note("a/package.json")
			stop := workcount.Start()
			u.read("a/server.js", false, []byte(src(n)))
			u.findings()
			return stop()[kind]
		}
		if short, long := work(n), work(4*n); short == 0 || long > 5*short {
			t.Errorf("%s: %d units for %d, %d for %d", what, short, n, long, 4*n)
		}
	}
	linear("mounts and reads", workcount.NameLookup, 500, func(n int) string {
		return strings.Repeat("app.use('/u', express.static('uploads/a'));\n", n) +
			strings.Repeat("router.get('/d', authenticate, (req, res) => {\n  res.download(path.join('uploads', 'b', name));\n});\n", n)
	})
	linear("names a folder follows", workcount.NameLookup, 300, func(n int) string {
		var defs, names strings.Builder
		for i := range n {
			fmt.Fprintf(&defs, "const d%d = path.join(%s'x');\n", i, strings.Repeat("'uploads', ", 100))
			fmt.Fprintf(&names, "d%d, ", i%20)
		}
		return defs.String() + strings.Repeat("router.get('/d', authenticate, (req, res) => {\n  res.download(path.join(d0, d1, d2, d3, d4, d5, d6, d7));\n});\n", n)
	})
	deep := "'" + strings.Repeat("a/", 900) + "uploads'"
	if f := folderOf(nil, nil, deep, new(int)); len(f.path) != upSegments || f.path[len(f.path)-1] != "uploads" {
		t.Errorf("a deep path keeps %d segments: %v", len(f.path), f.path[max(0, len(f.path)-2):])
	}
}

// The message names no place, so a finding keeps its fingerprint when the
// download moves; the place is a detail of it.
func TestOpenUploadFolderMessageIsStable(t *testing.T) {
	message := func(route string) (string, string) {
		u := &openUploads{roots: map[string]bool{}}
		u.read("server.js", false, []byte(upExpress))
		u.read("docs.js", false, []byte(route))
		got := u.findings()
		if len(got) != 1 {
			t.Fatalf("findings: %v", got)
		}
		return got[0].Message, got[0].Metadata["download"]
	}
	first, at := message(upRoute)
	moved, atMoved := message("\n\n\n" + upRoute)
	if first != moved || strings.Contains(first, "docs.js") {
		t.Errorf("the message changes when the download moves: %q, %q", first, moved)
	}
	if at != "docs.js:4" || atMoved != "docs.js:7" {
		t.Errorf("the download is at %q and %q", at, atMoved)
	}
}

// Any name's route starts a handler of its own; a lookup inside a handler
// does not.
func TestOpenUploadFolderEveryRouterStartsAHandler(t *testing.T) {
	guarded := "router.get('/a', authenticate, (req, res) => {\n  if (!req.user) return res.status(403).end();\n});\n"
	open := "  res.download(path.resolve('uploads', req.params.name));\n});\n"
	for name, next := range map[string]string{
		"another router":                 "docsRouter.get('/public', (req, res) => {\n" + open,
		"its path on the next line":      "docsRouter.get(\n  '/public',\n  (req, res) => {\n" + open,
		"a route of a plugin, all verbs": "files.all(\"/public\", (req, res) => {\n" + open,
	} {
		if got := openUploadFindings(t, map[string]string{"server.js": upExpress, "docs.js": guarded + next}); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
	lookup := "router.get('/a', authenticate, (req, res) => {\n  cache.delete(req.params.name);\n  res.download(path.resolve('uploads', req.params.name));\n});\n"
	if got := openUploadFindings(t, map[string]string{"server.js": upExpress, "docs.js": lookup}); len(got) != 1 {
		t.Errorf("a lookup inside the handler: %v", got)
	}
}

// A definition's literals are split once, however many downloads name it.
func TestOpenUploadFolderLiteralsAreSplitOnce(t *testing.T) {
	src := []byte("const uploadDir = '" + strings.Repeat("a/", 900) + "uploads';\n" +
		strings.Repeat("router.get('/d', authenticate, (req, res) => {\n  res.download(path.join(uploadDir, name));\n});\n", 500))
	u := &openUploads{roots: map[string]bool{}}
	stop := workcount.Start()
	u.read("server.js", false, src)
	read := stop()[workcount.UseScan]
	if len(u.reads) != 500 {
		t.Fatalf("reads %d, want 500", len(u.reads))
	}
	if read == 0 || read > int64(len(src)) {
		t.Errorf("%d bytes split for a file of %d: want each literal once", read, len(src))
	}
}

// Only a function starts a handler, and mounting a router is no sign-in.
func TestOpenUploadFolderStartsAndSignIns(t *testing.T) {
	open := "res.download(path.resolve('uploads', req.params.name));\n"
	inside := "router.get('/a', authenticate, (req, res) => {\n  if (!req.user) return res.status(403).end();\n  const user = (req as any).user;\n  const ids = (items || []).map(i => i.id);\n  " + open + "});\n"
	if got := openUploadFindings(t, map[string]string{"server.js": upExpress, "docs.ts": inside}); len(got) != 1 {
		t.Errorf("a value in brackets inside the handler: %v", got)
	}
	guarded := "const a = (req, res) => {\n  if (!req.user) return res.status(403).end();\n};\n"
	for _, start := range []string{
		"const b = async (req, res) => {\n", "const b = asyncHandler(async (req: Request, res): Promise<void> => {\n",
		"const b = async (\n  req, res\n) => {\n", "const b = async ({ params }, res) => {\n", "const b = (function (req, res) {\n",
	} {
		if got := openUploadFindings(t, map[string]string{"server.js": upExpress, "docs.ts": guarded + start + "  " + open + "};\n"}); len(got) != 0 {
			t.Errorf("%q: %v", start, got)
		}
	}
	for use, want := range map[string]int{
		"app.use('/', authRoutes);": 1, "app.use(authRouter);": 1, "app.use(requireAuth);": 0, "app.use('/', protect);": 0,
		"app.use(authRouter);\napp.use(requireAuth);": 0,
	} {
		got := openUploadFindings(t, map[string]string{"server.js": use + "\n" + upExpress, "docs.js": upRoute})
		if len(got) != want {
			t.Errorf("%s: %d findings, want %d", use, len(got), want)
		}
	}
}

// A router-wide sign-in speaks only for the routes after it, and mounting a
// router is none.
func TestOpenUploadFolderRouterWideSignIn(t *testing.T) {
	public := "router.get('/d', (req, res) => {\n  res.download(path.resolve('uploads', req.params.name));\n});\n"
	for name, c := range map[string]struct {
		src  string
		want int
	}{
		"before the route":        {"router.use(authenticate);\n" + public, 1},
		"called":                  {"router.use(requireAuth());\n" + public, 1},
		"after the route":         {public + "router.use(authenticate);\n", 0},
		"it only mounts routes":   {"router.use(authRoutes);\n" + public, 0},
		"it only mounts a router": {"router.use(authRouter);\n" + public, 0},
		"a sign-in after a mount": {"router.use(authRouter);\nrouter.use(authenticate);\n" + public, 1},
	} {
		if got := openUploadFindings(t, map[string]string{"server.js": upExpress, "docs.js": c.src}); len(got) != c.want {
			t.Errorf("%s: %d findings, want %d", name, len(got), c.want)
		}
	}
}
