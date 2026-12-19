package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// Mass assignment (CWE-915) is the WHOLE request object written onto a stored
// record: every field the client sends lands, including the ones the form
// never showed (role, ownerId, isAdmin). A field read from the request and
// written by name is the application choosing the field, and is not.
func TestMassAssignmentJavaScript(t *testing.T) {
	cases := []struct {
		name, path, src string
		want            bool
	}{
		{"Object.assign of the body", "routes/u.js",
			"app.put('/u', async (req, res) => {\n  const user = await User.findById(req.params.id);\n  Object.assign(user, req.body);\n  await user.save();\n});\n", true},
		{"a copy of the body", "routes/u.js",
			"app.put('/u', async (req, res) => {\n  const patch = req.body;\n  Object.assign(deal, patch);\n});\n", true},
		{"a spread copy of the body", "routes/u.js",
			"app.put('/u', async (req, res) => {\n  const patch = { ...req.body };\n  Object.assign(deal, patch);\n});\n", true},
		{"Mongoose create from the body", "routes/u.js",
			"app.post('/u', async (req, res) => {\n  const u = await User.create(req.body);\n});\n", true},
		{"Mongoose update by id from the body", "routes/u.js",
			"app.put('/u/:id', async (req, res) => {\n  await User.findByIdAndUpdate(req.params.id, req.body);\n});\n", true},
		{"NestJS whole DTO saved", "src/deals.controller.ts",
			"class C {\n  @Put(':id')\n  update(@Param('id') id: string, @Body() dto: UpdateDealDto) {\n    return this.repo.save({ ...existing, ...dto });\n  }\n}\n", true},
		{"through a service helper", "src/deals.service.ts",
			"class S {\n  apply(deal, patch) {\n    Object.assign(deal, patch);\n  }\n  @Put(':id')\n  update(@Body() dto: UpdateDealDto) {\n    this.apply(found, dto);\n  }\n}\n", true},
		{"Prisma create with the DTO as data", "src/u.service.ts",
			"class C {\n  @Post()\n  add(@Body() dto: CreateUserDto) {\n    return this.prisma.user.create({ data: dto });\n  }\n}\n", true},
		{"TypeORM repository save", "src/u.service.ts",
			"class C {\n  @Post()\n  add(@Body() dto: CreateUserDto) {\n    return this.usersRepository.save(dto);\n  }\n}\n", true},
		{"a request string parsed as JSON and assigned", "routes/b.js",
			"app.put('/b/:id', async (req, res) => {\n  const draft = JSON.parse(req.body.draft);\n  Object.assign(profile, draft);\n  await repo.save(profile);\n});\n", true},
		{"a decoded path segment parsed as JSON", "routes/b.ts",
			"router.put('/b/:id/:draft', async (req, res) => {\n  const decoded = Buffer.from(req.params.draft, 'base64').toString('utf8');\n  const draft = JSON.parse(decoded);\n  Object.assign(profile, draft);\n});\n", true},
		{"Drizzle update set from the body with a fallback", "src/app.ts",
			"app.put('/w/:id', async (request, reply) => {\n  const updates = request.body || {};\n  const [w] = await db.update(schema.workers).set(updates).where(eq(schema.workers.id, request.params.id)).returning();\n});\n", true},
		{"Drizzle update set from a spread of the body", "src/w.ts",
			"app.put('/w/:id', async (request, reply) => {\n  const formFields = request.body;\n  await db\n    .update(users)\n    .set({\n      ...formFields,\n      updatedAt: new Date(),\n    })\n    .where(eq(users.id, 1));\n});\n", true},
		{"Drizzle insert values from the body", "src/j.ts",
			"app.post('/j', async (request, reply) => {\n  const [job] = await db.insert(schema.jobs).values(request.body).returning();\n});\n", true},
		{"Kysely update set from the body", "src/k.ts",
			"app.put('/k/:id', async (req, res) => {\n  const patch = req.body;\n  await db.updateTable('users').set(patch).where('id', '=', req.params.id).execute();\n});\n", true},
		{"Prisma create with the body as shorthand data", "routes/u.js",
			"app.post('/u', async (req, res) => {\n  const data = req.body;\n  await prisma.user.create({ data });\n});\n", true},
		{"TypeORM save of an array holding the DTO", "src/u.service.ts",
			"class C {\n  @Post()\n  add(@Body() dto: CreateUserDto) {\n    return this.usersRepository.save([first, dto, last]);\n  }\n}\n", true},
		// Not mass assignment.
		{"Prisma create from chosen DTO fields", "src/u.service.ts",
			"class C {\n  @Post()\n  add(@Body() dto: CreateUserDto) {\n    return this.prisma.user.create({ data: { name: dto.name, email: dto.email } });\n  }\n}\n", false},
		{"the DTO handed to the app's own service", "src/deals.controller.ts",
			"class C {\n  @Put(':id')\n  update(@Param('id') id: string, @Body() dto: UpdateDealDto) {\n    return this.dealsService.update(id, dto);\n  }\n}\n", false},
		{"a field written by name", "routes/u.js",
			"app.put('/u', async (req, res) => {\n  Object.assign(user, { name: req.body.name });\n});\n", false},
		{"a field read first", "routes/u.js",
			"app.put('/u', async (req, res) => {\n  const name = req.body.name;\n  Object.assign(user, { name });\n});\n", false},
		{"create from chosen fields", "routes/u.js",
			"app.post('/u', async (req, res) => {\n  await User.create({ name: req.body.name, email: req.body.email });\n});\n", false},
		{"defaults merged into the body", "routes/u.js",
			"app.post('/u', async (req, res) => {\n  Object.assign(req.body, defaults);\n});\n", false},
		{"the body narrowed to chosen fields", "routes/u.js",
			"app.put('/u', async (req, res) => {\n  const patch = req.body;\n  const allowed = pick(patch, ['name', 'email']);\n  Object.assign(user, allowed);\n});\n", false},
		{"fields destructured from the body", "routes/w.js",
			"app.post('/w', async (req, res) => {\n  const { url, event } = req.body;\n  await prisma.webhook.create({ data: { url, event } });\n});\n", false},
		{"fields destructured from a whole DTO", "src/w.service.ts",
			"class C {\n  @Post()\n  add(@Body() dto: Dto) {\n    const { url } = dto;\n    return this.repo.save(url);\n  }\n}\n", false},
		{"a field passed to the same helper", "src/deals.service.ts",
			"class S {\n  apply(deal, patch) {\n    Object.assign(deal, patch);\n  }\n  @Put(':id')\n  rename(@Body('name') name: string) {\n    this.apply(found, { name });\n  }\n}\n", false},
		{"a constant parsed as JSON", "routes/b.js",
			"app.put('/b/:id', async (req, res) => {\n  const draft = JSON.parse('{}');\n  Object.assign(profile, draft);\n});\n", false},
		{"one field of the parsed draft", "routes/b.js",
			"app.put('/b/:id', async (req, res) => {\n  const title = JSON.parse(req.body.draft).title;\n  Object.assign(profile, { title });\n});\n", false},
		{"the parsed draft narrowed to chosen fields", "routes/b.js",
			"app.put('/b/:id', async (req, res) => {\n  const draft = JSON.parse(req.body.draft);\n  Object.assign(profile, pick(draft, ['title']));\n});\n", false},
		{"the body stored in a Map", "routes/c.js",
			"app.post('/c', async (req, res) => {\n  const updates = req.body || {};\n  cache.set(req.params.id, updates);\n  res.set('X-Id', updates);\n});\n", false},
		{"Drizzle update set from chosen fields", "src/w.ts",
			"app.put('/w/:id', async (request, reply) => {\n  const updates = request.body || {};\n  await db.update(users).set({ name: updates.name }).where(eq(users.id, 1));\n});\n", false},
		{"a cache under the database wrapper", "src/c.ts",
			"app.post('/c/:id', async (request, reply) => {\n  const updates = request.body || {};\n  db.cache.set(request.params.id, updates);\n});\n", false},
		{"an immutable state update", "src/s.ts",
			"app.post('/s', async (request, reply) => {\n  const updates = request.body || {};\n  const next = state.update('items', f).set('draft', updates);\n});\n", false},
		{"a deserialized file's field parsed", "routes/b.js",
			"app.put('/b/:id', async (req, res) => {\n  const cfg = JSON.parse(fs.readFileSync('seed.json', 'utf8'));\n  const s = cfg.draft;\n  const d = JSON.parse(s);\n  Object.assign(profile, d);\n});\n", false},
		{"the body stored as one column by shorthand", "src/a.ts",
			"async function audit(userId, details) {\n  await db.insert(schema.auditLogs).values({ userId, details, ip: '' });\n}\napp.post('/x', async (request, reply) => {\n  const details = request.body || {};\n  await db.insert(schema.auditLogs).values({ action: 'x', details });\n});\n", false},
		{"NestJS single field", "src/deals.controller.ts",
			"class C {\n  @Put(':id')\n  rename(@Body('name') name: string) {\n    return this.repo.save({ ...existing, name });\n  }\n}\n", false},
	}
	for _, c := range cases {
		if got := slices.Contains(analyzeRuleIDs(t, c.path, lexctx.LangJavaScript, c.src), "TAINT-014"); got != c.want {
			t.Errorf("%s: TAINT-014 reported=%v, want %v", c.name, got, c.want)
		}
	}
}

// A spread operand is a read: `...dto` was skipped as the attribute after a
// dot, so a tainted value spread into an object or an argument list reached
// no sink in any taint class.
func TestSpreadOperandIsRead(t *testing.T) {
	if got := freeIdentifiers(langJavaScript, "{ ...existing, ...dto }"); !slices.Equal(got, []string{"existing", "dto"}) {
		t.Errorf("object spread: %v", got)
	}
	if got := freeIdentifiers(langJavaScript, "...args"); !slices.Equal(got, []string{"args"}) {
		t.Errorf("argument spread: %v", got)
	}
	if got := freeIdentifiers(langJavaScript, "a.b"); !slices.Equal(got, []string{"a"}) {
		t.Errorf("attribute: %v", got)
	}
	src := "const cp = require('child_process');\napp.get('/x', (req, res) => {\n  cp.execFile('sh', ['-c', ...req.query.args]);\n  cp.exec(...[req.query.cmd]);\n});\n"
	if !slices.Contains(analyzeRuleIDs(t, "r.js", lexctx.LangJavaScript, src), "TAINT-002") {
		t.Errorf("a spread request value reached no command sink")
	}
}

// An object key with the variable's name is a property name, not the value.
func TestUsedWholeSkipsObjectKeys(t *testing.T) {
	for _, c := range []struct {
		arg  string
		want bool
	}{
		{"{ data: { reason: data.reason, status: s } }", false},
		{"{ data: data }", true},
		{"{ where: { id }, data }", true},
		{"cond ? data : fallback", true},
		{"{ ...data }", true},
		{"data.reason", false},
	} {
		if got := usedWhole(c.arg, "data"); got != c.want {
			t.Errorf("usedWhole(%q) = %v, want %v", c.arg, got, c.want)
		}
	}
}

// A name inside a call's argument list may be narrowed by the call; a name in
// a grouping parenthesis, an object or an array is the value itself.
func TestInsideCall(t *testing.T) {
	for before, want := range map[string]bool{
		"pick(":       true,
		"f(a, ":       true,
		"obj.fn()(":   true,
		"list[0](":    true,
		"(":           false,
		"{ ...a, ...": false,
		"[":           false,
		"f(a), ":      false,
		"x = (":       false,
	} {
		if got := insideCall(before); got != want {
			t.Errorf("insideCall(%q) = %v, want %v", before, got, want)
		}
	}
}
