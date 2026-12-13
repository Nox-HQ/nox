package upload

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/lexctx"
)

func lines(path string, lang lexctx.Lang, src string) []int {
	var out []int
	for _, f := range ScanFile(path, lang, []byte(src)) {
		out = append(out, f.Location.StartLine)
	}
	return out
}

type tc struct {
	name, src string
	want      []int
}

func run(t *testing.T, path string, lang lexctx.Lang, cases []tc) {
	t.Helper()
	for _, c := range cases {
		if got := lines(path, lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPython(t *testing.T) {
	run(t, "app/views.py", lexctx.LangPython, []tc{
		// Reported: each source and each sink.
		{"flask save", "@app.route('/up', methods=['POST'])\ndef up():\n    f = request.files['file']\n    f.save(os.path.join(UPLOAD_DIR, secure_filename(f.filename)))\n    return 'ok'\n", []int{4}},
		{"flask inline save", "def up():\n    request.files['file'].save('/srv/' + name)\n", []int{2}},
		{"files.get", "def up():\n    f = request.files.get('doc')\n    f.save('/srv/doc')\n", []int{3}},
		{"files.getlist loop", "def up():\n    for f in request.files.getlist('docs'):\n        f.save('/srv/' + f.filename)\n", []int{3}},
		{"getlist bound then loop", "def up():\n    fs = request.files.getlist('docs')\n    for f in fs:\n        f.save('/srv/' + f.filename)\n", []int{4}},
		{"django FILES", "def up(request):\n    f = request.FILES['doc']\n    default_storage.save('docs/' + f.name, f)\n", []int{3}},
		{"django FILES.get with ContentFile", "def up(request):\n    f = request.FILES.get('doc')\n    data = f.read()\n    default_storage.save('docs/x', ContentFile(data))\n", []int{4}},
		{"django FILES.getlist loop", "def up(request):\n    for f in request.FILES.getlist('doc'):\n        storage.save(f.name, f)\n", []int{3}},
		{"django form", "def up(request):\n    form = DocForm(request.POST, request.FILES)\n    if form.is_valid():\n        form.save()\n", []int{4}},
		{"fastapi UploadFile", "@app.post('/up')\nasync def up(file: UploadFile):\n    with open('/srv/' + file.filename, 'wb') as buf:\n        shutil.copyfileobj(file.file, buf)\n", []int{4}},
		{"fastapi List[UploadFile]", "async def up(files: List[UploadFile] = File(...)):\n    for f in files:\n        data = await f.read()\n        with open('/srv/x', 'wb') as out:\n            out.write(data)\n", []int{5}},
		{"fastapi read then write_bytes", "async def up(file: UploadFile):\n    content = await file.read()\n    Path('/srv/a').write_bytes(content)\n", []int{3}},
		{"fastapi optional", "async def up(file: Optional[UploadFile] = None):\n    data = await file.read()\n    open('/srv/a', 'wb').write(data)\n", []int{3}},
		{"raw body", "async def up(request: Request):\n    body = await request.body()\n    with open('/srv/a.bin', 'wb') as f:\n        f.write(body)\n", []int{4}},
		{"request.data", "def up(request):\n    blob = request.data['file']\n    with open('/srv/a', 'wb') as f:\n        f.write(blob)\n", []int{4}},
		{"request.get_data", "def up():\n    raw = request.get_data()\n    Path('/srv/a').write_bytes(raw)\n", []int{3}},
		{"re-assignment", "def up():\n    f = request.files['x']\n    g = f\n    h = g.stream\n    open('/srv/a', 'wb').write(h.read())\n", []int{5}},
		{"file.write on upload", "def up():\n    f = request.files['x']\n    f.write('/srv/a')\n", []int{3}},
		{"filename only used for a name", "def up():\n    f = request.files['x']\n    ext = os.path.splitext(f.filename)[1]\n    f.save('/srv/' + uuid4().hex + ext)\n", []int{4}},
		{"async method", "class V:\n    async def post(self, request):\n        f = request.FILES['a']\n        f.chunks()\n        storage.save('x', f)\n", []int{5}},

		{"dict get MIME default is not a check", "def up():\n    f = request.files['file']\n    ct = request.headers.get('Content-Type', 'application/octet-stream')\n    f.save('/srv/a')\n    return ct\n", []int{4}},
		{"MIME default is not a check", "def up():\n    f = request.files['file']\n    ct = f.content_type or 'application/octet-stream'\n    f.save('/srv/a')\n    return ct\n", []int{4}},
		{"declared MIME is not a check", "def up():\n    f = request.files['file']\n    f.save('/srv/a')\n    return send_file('/srv/a', mimetype='image/png')\n", []int{3}},
		// Not reported: the function checks the type.
		{"MIME set compared", "def up():\n    f = request.files['file']\n    if f.mimetype not in {'image/png', 'image/jpeg'}:\n        abort(400)\n    f.save('/srv/a')\n", nil},
		{"allowlist constant", "def up():\n    f = request.files['x']\n    if f.filename.rsplit('.', 1)[1].lower() not in ALLOWED_EXTENSIONS:\n        abort(400)\n    f.save('/srv/a')\n", nil},
		{"allowed_ext name", "def up():\n    f = request.files['x']\n    if ext not in allowed_ext:\n        abort(400)\n    f.save('/srv/a')\n", nil},
		{"endswith", "def up():\n    f = request.files['x']\n    if not f.filename.lower().endswith(('.png', '.jpg')):\n        abort(400)\n    f.save('/srv/a')\n", nil},
		{"splitext compared", "def up():\n    f = request.files['x']\n    ext = os.path.splitext(f.filename)[1].lower()\n    if ext not in ('.png', '.jpg'):\n        abort(400)\n    f.save('/srv/a')\n", nil},
		{"splitext equality", "def up():\n    f = request.files['x']\n    _, ext = os.path.splitext(f.filename)\n    if ext != '.pdf':\n        abort(400)\n    f.save('/srv/a')\n", nil},
		{"content_type compared", "def up():\n    f = request.files['x']\n    if f.content_type != 'application/pdf':\n        abort(400)\n    f.save('/srv/a')\n", nil},
		{"content_type startswith", "def up():\n    f = request.files['x']\n    if not f.content_type.startswith('image/'):\n        abort(400)\n    f.save('/srv/a')\n", nil},
		{"mimetype in set", "def up():\n    f = request.files['x']\n    if f.mimetype not in OK_TYPES:\n        abort(400)\n    f.save('/srv/a')\n", nil},
		{"mime string set", "def up():\n    f = request.files['x']\n    if f.content_type not in {'image/png', 'image/jpeg'}:\n        abort(400)\n    f.save('/srv/a')\n", nil},
		{"imghdr", "def up():\n    f = request.files['x']\n    if imghdr.what(f.stream) is None:\n        abort(400)\n    f.save('/srv/a')\n", nil},
		{"magic", "def up():\n    f = request.files['x']\n    kind = magic.from_buffer(f.read(2048), mime=True)\n    f.seek(0)\n    f.save('/srv/a')\n", nil},
		{"filetype", "def up():\n    f = request.files['x']\n    kind = filetype.guess(f.read(261))\n    f.save('/srv/a')\n", nil},
		{"FileExtensionValidator in file", "class Doc(models.Model):\n    f = models.FileField(validators=[FileExtensionValidator(['pdf'])])\n\ndef up(request):\n    f = request.FILES['x']\n    default_storage.save('a', f)\n", nil},
		{"validate_image_file_extension", "def up(request):\n    f = request.FILES['x']\n    validate_image_file_extension(f)\n    default_storage.save('a', f)\n", nil},
		{"clean_ method in file", "class F(forms.ModelForm):\n    def clean_doc(self):\n        return self.cleaned_data['doc']\n\ndef up(request):\n    form = F(request.POST, request.FILES)\n    form.save()\n", nil},
		{"clean_ helper called", "def up(request):\n    f = request.FILES['x']\n    clean_upload(f)\n    default_storage.save('a', f)\n", nil},
		{"validate_file helper", "def up():\n    f = request.files['x']\n    validate_file(f)\n    f.save('/srv/a')\n", nil},
		{"is_image helper", "def up(request):\n    f = request.FILES['x']\n    if not is_image(f):\n        return HttpResponseBadRequest()\n    default_storage.save('a', f)\n", nil},
		{"fastapi content_type check", "async def up(file: UploadFile):\n    if file.content_type not in ('image/png',):\n        raise HTTPException(400)\n    with open('/srv/a', 'wb') as b:\n        shutil.copyfileobj(file.file, b)\n", nil},

		// Not reported: the receiver or argument is not the upload.
		{"model save", "def view(request):\n    f = request.FILES['x']\n    user = User(name='a')\n    user.save()\n", nil},
		{"model save with args", "def view(request):\n    f = request.FILES['x']\n    obj.save(update_fields=['a'])\n", nil},
		{"PIL image save", "def view(request):\n    f = request.FILES['x']\n    img = Image.open('/srv/a.png')\n    buf = io.BytesIO()\n    img.save(buf, format='PNG')\n", nil},
		{"storage save of something else", "def view(request):\n    f = request.FILES['x']\n    default_storage.save('report.txt', ContentFile(report_text))\n", nil},
		{"filename only written", "def view(request):\n    f = request.FILES['x']\n    with open('/srv/names.log', 'a') as log:\n        log.write(f.name)\n", nil},
		{"write to a file not the upload's", "def view():\n    f = request.files['x']\n    with open('/srv/log', 'w') as out:\n        out.write(json.dumps({'size': f.size}))\n", nil},
		{"no upload in function", "def view():\n    with open('/srv/a', 'wb') as f:\n        f.write(compute())\n", nil},
		{"request.data json saved to a model", "def view(request):\n    data = request.data\n    serializer = S(data=data)\n    serializer.save(owner=request.user)\n", nil},
		{"upload read but never written", "def view():\n    f = request.files['x']\n    return jsonify(size=len(f.read()))\n", nil},
		{"form not bound to FILES", "def view(request):\n    form = NameForm(request.POST)\n    form.save()\n    x = request.FILES\n", nil},
		{"comment mentions", "def view():\n    # f = request.files['x']; f.save('/srv/a')\n    pass\n", nil},
	})
}

func TestJavaScript(t *testing.T) {
	run(t, "src/routes/upload.js", lexctx.LangJavaScript, []tc{
		{"express-fileupload mv", "app.post('/up', (req, res) => {\n  const f = req.files.upload;\n  f.mv('/srv/' + f.name, (err) => res.send('ok'));\n});\n", []int{3}},
		{"inline mv", "app.post('/up', (req, res) => {\n  req.files.upload.mv('/srv/a');\n});\n", []int{2}},
		{"multer buffer writeFileSync direct", "app.post('/up', upload.single('f'), (req, res) => {\n  fs.writeFileSync('/srv/' + req.file.originalname, req.file.buffer);\n  res.send('ok');\n});\n", []int{2}},
		{"multer writeFile promise", "router.post('/up', upload.single('f'), async (req, res) => {\n  await fs.promises.writeFile(dest, req.file.buffer);\n});\n", []int{2}},
		{"bound then write", "app.post('/up', upload.single('f'), async function (req, res) {\n  const file = req.file;\n  await writeFile(path.join(dir, file.originalname), file.buffer);\n});\n", []int{3}},
		{"derived buffer", "app.post('/up', (req, res) => {\n  const f = req.files.doc;\n  const data = f.data;\n  fs.writeFile('/srv/a', data, cb);\n});\n", []int{4}},
		{"req.files array loop", "app.post('/up', (req, res) => {\n  for (const f of req.files) {\n    fs.writeFileSync('/srv/' + f.originalname, f.buffer);\n  }\n});\n", []int{3}},
		{"forEach", "app.post('/up', (req, res) => {\n  req.files.forEach((f) => {\n    fs.writeFileSync('/srv/' + f.originalname, f.buffer);\n  });\n});\n", []int{3}},
		{"destructured file", "app.post('/up', (req, res) => {\n  const { file } = req;\n  fs.writeFileSync('/srv/a', file.buffer);\n});\n", []int{3}},
		{"destructured buffer", "app.post('/up', (req, res) => {\n  const { buffer, originalname } = req.file;\n  fs.writeFileSync('/srv/' + originalname, buffer);\n});\n", []int{3}},
		{"pipe to write stream", "app.post('/up', (req, res) => {\n  const f = req.file;\n  f.stream.pipe(fs.createWriteStream('/srv/a'));\n});\n", []int{3}},
		{"pipe to named stream", "app.post('/up', (req, res) => {\n  const out = fs.createWriteStream('/srv/a');\n  const src = req.file.stream;\n  src.pipe(out);\n});\n", []int{4}},
		{"write on a stream", "app.post('/up', (req, res) => {\n  const out = fs.createWriteStream('/srv/a');\n  out.write(req.file.buffer);\n});\n", []int{3}},
		{"base64 body decoded", "app.post('/up', (req, res) => {\n  const { image, name } = req.body;\n  fs.writeFileSync('/srv/' + name, Buffer.from(image, 'base64'));\n});\n", []int{3}},
		{"base64 bound buffer", "app.post('/up', (req, res) => {\n  const img = req.body.image;\n  const buf = Buffer.from(img, 'base64');\n  fs.writeFile('/srv/a.png', buf, cb);\n});\n", []int{4}},
		{"base64 inline with replace", "app.post('/up', (req, res) => {\n  fs.writeFile('/srv/a', Buffer.from(req.body.data.replace(/^data:.*;base64,/, ''), 'base64'), cb);\n});\n", []int{2}},
		{"class method", "class C {\n  async upload(req, res) {\n    const f = req.file;\n    fs.writeFileSync('/srv/a', f.buffer);\n  }\n}\n", []int{4}},
		{"nest UploadedFile", "@Post('up')\nasync up(@UploadedFile() file: Express.Multer.File) {\n  await fs.promises.writeFile('/srv/' + file.originalname, file.buffer);\n}\n", []int{3}},
		{"nest multer type param", "export class C {\n  up(file: Express.Multer.File) {\n    fs.writeFileSync('/srv/a', file.buffer);\n  }\n}\n", []int{3}},
		{"next formData", "export async function POST(request) {\n  const formData = await request.formData();\n  const file = formData.get('file') as File;\n  const bytes = await file.arrayBuffer();\n  await writeFile('/srv/' + file.name, Buffer.from(bytes));\n}\n", []int{5}},
		{"next formData inline buffer", "export async function POST(request) {\n  const form = await request.formData();\n  const file = form.get('file') as File;\n  await writeFile('/srv/a', Buffer.from(await file.arrayBuffer()));\n}\n", []int{4}},
		{"formData file used by name", "export async function POST(req) {\n  const form = await req.formData();\n  const f = form.get('f');\n  const b = await f.arrayBuffer();\n  fs.writeFileSync('/srv/a', new Uint8Array(b));\n}\n", []int{5}},
		{"ts cast", "app.post('/up', (req: Request, res) => {\n  const f = req.file as Express.Multer.File;\n  fs.writeFileSync('/srv/a', f.buffer);\n});\n", []int{3}},

		{"MIME default is not a check", "app.post('/up', (req, res) => {\n  const type = req.file.mimetype || 'application/octet-stream';\n  fs.writeFileSync('/srv/a', req.file.buffer);\n  res.json({ type });\n});\n", []int{3}},
		{"MIME nullish default is not a check", "app.post('/up', (req, res) => {\n  fs.writeFileSync('/srv/a', req.file.buffer);\n  res.json({ contentType: req.file.mimetype ?? \"application/octet-stream\" });\n});\n", []int{2}},
		// Not reported: the function checks the type.
		{"MIME array includes", "app.post('/up', (req, res) => {\n  if (!['image/png', 'image/jpeg'].includes(t)) return res.sendStatus(400);\n  fs.writeFileSync('/srv/a', req.file.buffer);\n});\n", nil},
		{"allowedTypes", "app.post('/up', (req, res) => {\n  const f = req.files.upload;\n  if (!allowedTypes.includes(f.mimetype)) return res.sendStatus(400);\n  f.mv('/srv/a');\n});\n", nil},
		{"mime literals", "app.post('/up', (req, res) => {\n  const f = req.file;\n  if (f.mimetype !== 'image/png') return res.sendStatus(400);\n  fs.writeFileSync('/srv/a', f.buffer);\n});\n", nil},
		{"mimetype startsWith", "app.post('/up', (req, res) => {\n  const f = req.file;\n  if (!f.mimetype.startsWith('image/')) return res.sendStatus(400);\n  fs.writeFileSync('/srv/a', f.buffer);\n});\n", nil},
		{"endsWith", "app.post('/up', (req, res) => {\n  const f = req.file;\n  if (!f.originalname.toLowerCase().endsWith('.png')) return res.sendStatus(400);\n  fs.writeFileSync('/srv/a', f.buffer);\n});\n", nil},
		{"extname compared", "app.post('/up', (req, res) => {\n  const f = req.file;\n  const ext = path.extname(f.originalname).toLowerCase();\n  if (!ALLOWED.has(ext)) return res.sendStatus(400);\n  fs.writeFileSync('/srv/a' + ext, f.buffer);\n});\n", nil},
		{"extname equality", "app.post('/up', (req, res) => {\n  const f = req.file;\n  const ext = path.extname(f.originalname);\n  if (ext !== '.pdf') return res.sendStatus(400);\n  fs.writeFileSync('/srv/a.pdf', f.buffer);\n});\n", nil},
		{"extname inline", "app.post('/up', (req, res) => {\n  const f = req.file;\n  if (['.png', '.jpg'].includes(path.extname(f.originalname))) fs.writeFileSync('/srv/a', f.buffer);\n});\n", nil},
		{"extension regex", "app.post('/up', (req, res) => {\n  const f = req.file;\n  if (!/\\.(png|jpe?g)$/i.test(f.originalname)) return res.sendStatus(400);\n  fs.writeFileSync('/srv/a', f.buffer);\n});\n", nil},
		{"file-type sniff", "app.post('/up', async (req, res) => {\n  const f = req.file;\n  const t = await fileTypeFromBuffer(f.buffer);\n  fs.writeFileSync('/srv/a', f.buffer);\n});\n", nil},
		{"file-type import", "const FileType = require('file-type');\napp.post('/up', async (req, res) => {\n  const t = await FileType.fromBuffer(req.file.buffer);\n  fs.writeFileSync('/srv/a', req.file.buffer);\n});\n", nil},
		{"multer fileFilter", "const upload = multer({ fileFilter: (req, file, cb) => cb(null, true) });\napp.post('/up', upload.single('f'), (req, res) => {\n  fs.writeFileSync('/srv/a', req.file.buffer);\n});\n", nil},
		{"isImage helper", "app.post('/up', (req, res) => {\n  const f = req.file;\n  if (!isImage(f.buffer)) return res.sendStatus(400);\n  fs.writeFileSync('/srv/a', f.buffer);\n});\n", nil},
		{"validateFile helper", "app.post('/up', (req, res) => {\n  validateFile(req.file);\n  fs.writeFileSync('/srv/a', req.file.buffer);\n});\n", nil},
		{"base64 with mime check", "app.post('/up', (req, res) => {\n  const { image } = req.body;\n  if (!image.startsWith('data:image/png;base64,')) return res.sendStatus(400);\n  fs.writeFileSync('/srv/a.png', Buffer.from(image, 'base64'));\n});\n", []int{}},
		{"next formData type check", "export async function POST(request) {\n  const formData = await request.formData();\n  const file = formData.get('file') as File;\n  if (!ALLOWED_TYPES.includes(file.type)) return new Response('no', { status: 400 });\n  await writeFile('/srv/a', Buffer.from(await file.arrayBuffer()));\n}\n", nil},

		// Not reported: the receiver or argument is not the upload.
		{"model save", "app.post('/user', (req, res) => {\n  const f = req.file;\n  user.save();\n});\n", nil},
		{"repository save", "app.post('/user', async (req, res) => {\n  const f = req.file;\n  await repo.save(entity);\n});\n", nil},
		{"filename only", "app.post('/up', (req, res) => {\n  const f = req.file;\n  fs.writeFileSync('/srv/names.txt', f.originalname);\n});\n", nil},
		{"write something else", "app.post('/up', (req, res) => {\n  const f = req.file;\n  fs.writeFileSync('/srv/report.json', JSON.stringify(report));\n});\n", nil},
		{"base64 of non-body", "app.post('/up', (req, res) => {\n  fs.writeFileSync('/srv/a', Buffer.from(token, 'base64'));\n  const x = req.file;\n});\n", nil},
		{"body field written as text", "app.post('/note', (req, res) => {\n  const { text } = req.body;\n  fs.writeFileSync('/srv/note.txt', text);\n});\n", nil},
		{"res.write of upload", "app.post('/echo', (req, res) => {\n  res.write(req.file.buffer);\n});\n", nil},
		{"formData string field", "export async function POST(request) {\n  const formData = await request.formData();\n  const title = formData.get('title');\n  await writeFile('/srv/title.txt', title);\n}\n", nil},
		{"no function-level upload", "const x = 1;\nfs.writeFileSync('/srv/a', data);\n", nil},
	})
}

func TestJavaScriptPaths(t *testing.T) {
	src := "app.post('/up', (req, res) => {\n  fs.writeFileSync('/srv/a', req.file.buffer);\n});\n"
	for _, c := range []struct {
		path string
		want []int
	}{
		{"src/server.ts", []int{2}},
		{"public/js/upload.js", nil},
		{"static/app.js", nil},
		{"assets/upload.js", nil},
		{"wwwroot/js/x.js", nil},
		{"lib/vendor.js", nil},
		{"vendor/x/y.js", nil},
		{"dist/app.min.js", nil},
		{"web/app.min.js", nil},
		{"src/components/Upload.tsx", nil},
		{"src/components/Upload.jsx", nil},
		{"src/api/upload.tsx", []int{2}},
		{"src/__tests__/upload.js", []int{2}}, // test paths are skipped by the analyzer, not ScanFile
	} {
		if got := lines(c.path, lexctx.LangJavaScript, src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.path, got, c.want)
		}
	}
}

func TestJava(t *testing.T) {
	run(t, "src/main/java/app/UploadController.java", lexctx.LangJava, []tc{
		{"transferTo", "class C {\n  @PostMapping(\"/up\")\n  public String up(@RequestParam(\"file\") MultipartFile file) throws IOException {\n    file.transferTo(new File(dir, file.getOriginalFilename()));\n    return \"ok\";\n  }\n}\n", []int{4}},
		{"Files.copy getInputStream", "class C {\n  public String up(MultipartFile file) throws IOException {\n    Files.copy(file.getInputStream(), Paths.get(dir, file.getOriginalFilename()));\n    return \"ok\";\n  }\n}\n", []int{3}},
		{"Files.write getBytes", "class C {\n  public void up(MultipartFile file) throws IOException {\n    byte[] bytes = file.getBytes();\n    Files.write(Paths.get(dir, \"a\"), bytes);\n  }\n}\n", []int{4}},
		{"Files.copy of derived stream", "class C {\n  public void up(MultipartFile file) throws Exception {\n    InputStream in = file.getInputStream();\n    Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);\n  }\n}\n", []int{4}},
		{"FileOutputStream write", "class C {\n  public void up(MultipartFile file) throws Exception {\n    byte[] b = file.getBytes();\n    FileOutputStream out = new FileOutputStream(new File(dir, \"a\"));\n    out.write(b);\n    out.close();\n  }\n}\n", []int{5}},
		{"try-with FileOutputStream", "class C {\n  public void up(MultipartFile file) throws Exception {\n    try (FileOutputStream fos = new FileOutputStream(dest)) {\n      fos.write(file.getBytes());\n    }\n  }\n}\n", []int{4}},
		{"MultipartFile array", "class C {\n  public void up(MultipartFile[] files) throws Exception {\n    for (MultipartFile f : files) {\n      f.transferTo(new File(dir, \"a\"));\n    }\n  }\n}\n", []int{4}},
		{"List of MultipartFile", "class C {\n  public void up(@RequestParam List<MultipartFile> files) throws Exception {\n    for (var f : files) {\n      Files.copy(f.getInputStream(), target);\n    }\n  }\n}\n", []int{4}},
		{"servlet Part write", "class S extends HttpServlet {\n  protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n    Part part = request.getPart(\"file\");\n    part.write(dir + \"/a\");\n  }\n}\n", []int{4}},
		{"servlet Part copy", "class S extends HttpServlet {\n  protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n    Part part = request.getPart(\"file\");\n    Files.copy(part.getInputStream(), target);\n  }\n}\n", []int{4}},
		{"servlet getParts loop", "class S extends HttpServlet {\n  protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n    for (Part p : request.getParts()) {\n      p.write(dir + \"/a\");\n    }\n  }\n}\n", []int{4}},
		{"commons-io", "class C {\n  public void up(MultipartFile file) throws Exception {\n    FileUtils.copyInputStreamToFile(file.getInputStream(), dest);\n  }\n}\n", []int{3}},
		{"FileCopyUtils", "class C {\n  public void up(MultipartFile file) throws Exception {\n    FileCopyUtils.copy(file.getBytes(), new File(dir, \"a\"));\n  }\n}\n", []int{3}},

		{"MIME orElse default is not a check", "class C {\n  public String up(Path target, MultipartFile file) throws IOException {\n    try(InputStream in=file.getInputStream()){Files.copy(in,target,StandardCopyOption.REPLACE_EXISTING);}\n    return Optional.ofNullable(file.getContentType()).orElse(\"application/octet-stream\");\n  }\n}\n", []int{3}},
		{"MIME getOrDefault is not a check", "class C {\n  public void up(MultipartFile file) throws IOException {\n    file.transferTo(dest);\n    meta.put(\"type\", headers.getOrDefault(\"ct\", \"application/pdf\"));\n  }\n}\n", []int{3}},
		{"MIME requireNonNullElse default is not a check", "class C {\n  Map<String, Object> store(Actor a, MultipartFile file)\n      throws Exception {\n    file.transferTo(target.toFile());\n    return Map.of(\"contentType\",\n        Objects.requireNonNullElse(file.getContentType(), \"application/octet-stream\"));\n  }\n}\n", []int{4}},
		{"Micronaut CompletedFileUpload", "class C {\n  @Post(\"/photo\") public HttpResponse<?> photo(Authentication a, @Part CompletedFileUpload photo) throws IOException {\n    Files.copy(photo.getInputStream(), dest, StandardCopyOption.REPLACE_EXISTING);\n    return HttpResponse.ok();\n  }\n}\n", []int{3}},
		{"Micronaut StreamingFileUpload", "class C {\n  public Publisher<Boolean> up(StreamingFileUpload file) {\n    return file.transferTo(new File(dir, file.getFilename()));\n  }\n}\n", []int{3}},
		// Not reported.
		{"MIME set literal contains", "class C {\n  public void up(MultipartFile file) throws Exception {\n    String t = file.getContentType();\n    if (!Set.of(\"image/png\", \"image/jpeg\").contains(t)) throw new BadRequest();\n    file.transferTo(dest);\n  }\n}\n", nil},
		{"endsWith", "class C {\n  public void up(MultipartFile file) throws Exception {\n    if (!file.getOriginalFilename().toLowerCase().endsWith(\".png\")) throw new BadRequest();\n    file.transferTo(new File(dir, \"a.png\"));\n  }\n}\n", nil},
		{"content type compared", "class C {\n  public void up(MultipartFile file) throws Exception {\n    if (!\"image/png\".equals(file.getContentType())) throw new BadRequest();\n    file.transferTo(dest);\n  }\n}\n", nil},
		{"content type in allowed list", "class C {\n  public void up(MultipartFile file) throws Exception {\n    String ct = file.getContentType();\n    if (!ALLOWED_TYPES.contains(ct)) throw new BadRequest();\n    file.transferTo(dest);\n  }\n}\n", nil},
		{"getContentType contains", "class C {\n  public void up(MultipartFile file) throws Exception {\n    if (!ALLOWED.contains(file.getContentType())) throw new BadRequest();\n    Files.copy(file.getInputStream(), target);\n  }\n}\n", nil},
		{"extension compared", "class C {\n  public void up(MultipartFile file) throws Exception {\n    String ext = FilenameUtils.getExtension(file.getOriginalFilename());\n    if (!allowedExt.contains(ext)) throw new BadRequest();\n    file.transferTo(dest);\n  }\n}\n", nil},
		{"extension equals", "class C {\n  public void up(MultipartFile file) throws Exception {\n    String ext = FilenameUtils.getExtension(file.getOriginalFilename());\n    if (!ext.equalsIgnoreCase(\"pdf\")) throw new BadRequest();\n    file.transferTo(dest);\n  }\n}\n", nil},
		{"ImageIO", "class C {\n  public void up(MultipartFile file) throws Exception {\n    if (ImageIO.read(file.getInputStream()) == null) throw new BadRequest();\n    file.transferTo(dest);\n  }\n}\n", nil},
		{"Tika", "class C {\n  public void up(MultipartFile file) throws Exception {\n    String t = new Tika().detect(file.getInputStream());\n    file.transferTo(dest);\n  }\n}\n", nil},
		{"validate helper", "class C {\n  public void up(MultipartFile file) throws Exception {\n    validateFile(file);\n    file.transferTo(dest);\n  }\n}\n", nil},
		{"filename only", "class C {\n  public void up(MultipartFile file) throws Exception {\n    Files.write(log, file.getOriginalFilename().getBytes());\n  }\n}\n", nil},
		{"repository save", "class C {\n  public void up(MultipartFile file) {\n    repo.save(entity);\n    Files.copy(a, b);\n  }\n}\n", nil},
		{"Part class that is not the servlet one", "class C {\n  void f() {\n    Part p = new Part();\n    Files.copy(p, q);\n  }\n}\n", nil},
		{"upload never written", "class C {\n  public long up(MultipartFile file) {\n    return file.getSize();\n  }\n}\n", nil},
	})
}

func TestScanArtifactsSkips(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) discovery.Artifact {
		abs := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return discovery.Artifact{Path: rel, AbsPath: abs}
	}
	vuln := "def up():\n    f = request.files['x']\n    f.save('/srv/a')\n"
	arts := []discovery.Artifact{
		write("app/views.py", vuln),
		write("tests/test_views.py", vuln),
		write("app/test_views.py", vuln),
		write("static/views.py", vuln),
		write("app/gen.py", "# Code generated by protoc. DO NOT EDIT.\n"+vuln),
		write("README.md", vuln),
	}
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	got := fs.Findings()
	if len(got) != 1 || got[0].Location.FilePath != "app/views.py" || got[0].RuleID != RuleID {
		t.Errorf("findings = %+v, want one UPLOAD-001 in app/views.py", got)
	}
}

func TestRuleMetadata(t *testing.T) {
	r, ok := NewAnalyzer().Rules().ByID(RuleID)
	if !ok || r.Metadata["cwe"] != "CWE-434" || len(r.References) != 2 || r.Remediation == "" {
		t.Errorf("rule metadata incomplete: %+v", r)
	}
}
