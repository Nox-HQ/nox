package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A value keeps every field the client sent through more than a plain copy: a
// merge into another object, a rest element, a loop over all its keys, a form
// or an upload read as a whole. A list of allowed fields, a check on the key
// and a validating parse end that.
func TestMassAssignmentKeptThroughCopies(t *testing.T) {
	handler := func(body string) string {
		return "router.patch('/p/:id', async (req, res) => {\n" + body + "\n});\n"
	}
	action := func(body string) string {
		return "'use server';\nexport async function save(formData: FormData) {\n" + body + "\n}\n"
	}
	cases := []struct {
		name, src string
		want      bool
	}{
		{"a spread written where the sink is called",
			handler("  await prisma.product.update({ where: { id: 1 }, data: { ...req.body } });"), true},
		{"the body spread over the stored record",
			handler("  const merged = { ...existing, ...req.body };\n  await prisma.user.update({ where: { id: 1 }, data: merged });"), true},
		{"Object.assign into a fresh object",
			handler("  const snapshot = req.body as Record<string, unknown>;\n  const merged = Object.assign({}, customer, snapshot);\n  await db.update(customers).set(merged);"), true},
		{"a parsed query string assigned into the data",
			handler("  const patch = JSON.parse(req.query.patch);\n  await prisma.product.update({ where: { id: 1 }, data: Object.assign({}, patch) });"), true},
		{"the rest of the body",
			handler("  const { id, ...fields } = req.body;\n  await prisma.ticket.update({ where: { id }, data: fields });"), true},
		{"the body through its entries",
			handler("  const data = Object.fromEntries(Object.entries(req.body));\n  await prisma.user.update({ where: { id: 1 }, data });"), true},
		{"a loop over every key",
			handler("  const fields = req.body;\n  const patch = {};\n  for (const key in fields) {\n    patch[key] = fields[key];\n  }\n  await db.update(jobs).set(patch);"), true},
		{"every part of an upload",
			handler("  const fields = {};\n  for await (const part of req.parts()) {\n    if (part.type === 'field') {\n      fields[part.fieldname] = part.value;\n    }\n  }\n  await db.update(users).set({ ...fields });"), true},
		{"every entry of a server action's form",
			action("  const fields = {};\n  for (const [key, value] of formData.entries()) {\n    fields[key] = value;\n  }\n  await db.update(submissions).set({ ...fields, updatedAt: new Date() });"), true},
		{"JSON from a form field",
			action("  const patch = JSON.parse(String(formData.get('patch')) || '{}');\n  await db.update(cohorts).set({ ...patch });"), true},
		{"JSON from an uploaded file",
			action("  const file = formData.get('f') as File;\n  const fields = JSON.parse(await file.text());\n  await db.update(users).set(fields);"), true},

		{"a route handler's JSON body",
			"export async function POST(request: Request) {\n  const data = await request.json();\n  await db.insert(posts).values(data);\n}\n", true},
		{"a route handler's form, entry by entry",
			"export async function POST(request: Request) {\n  const form = await request.formData();\n  await db.insert(posts).values(Object.fromEntries(form));\n}\n", true},
		{"a server action marked inside the function",
			"export async function save(formData: FormData) {\n  'use server';\n  await db.update(users).set(Object.fromEntries(formData.entries()));\n}\n", true},

		// Quiet: the application chooses the fields.
		{"one field of a route handler's JSON body",
			"export async function POST(request: Request) {\n  const data = await request.json();\n  await db.insert(posts).values({ title: data.title });\n}\n", false},
		{"chosen fields spread",
			handler("  await prisma.user.update({ where: { id: 1 }, data: { ...pick(req.body, ['name']) } });"), false},
		{"a validating parse spread",
			handler("  await prisma.user.update({ where: { id: 1 }, data: { ...schema.parse(req.body) } });"), false},
		{"one field spread into the data",
			handler("  await prisma.user.update({ where: { id: 1 }, data: { name: req.body.name, ...stamp } });"), false},
		{"the body stored as one column",
			handler("  await prisma.event.create({ data: { kind: 'x', payload: req.body } });"), false},
		{"the named part of a rest pattern",
			handler("  const { name, ...other } = req.body;\n  await prisma.user.update({ where: { id: 1 }, data: { name } });"), false},
		{"a loop that checks the key",
			handler("  const patch = {};\n  for (const key in req.body) {\n    if (ALLOWED.includes(key)) {\n      patch[key] = req.body[key];\n    }\n  }\n  await db.update(jobs).set(patch);"), false},
		{"a loop that skips keys",
			handler("  const patch = {};\n  for (const key in req.body) {\n    if (!ALLOWED.has(key)) continue;\n    patch[key] = req.body[key];\n  }\n  await db.update(jobs).set(patch);"), false},
		{"upload parts filtered by name",
			handler("  const fields = {};\n  for await (const part of req.parts()) {\n    if (ALLOWED.includes(part.fieldname)) {\n      fields[part.fieldname] = part.value;\n    }\n  }\n  await db.update(users).set({ ...fields });"), false},
		{"a form read field by field",
			action("  const name = formData.get('name');\n  await db.update(users).set({ name });"), false},
		{"a form parameter outside a server action",
			"export async function save(formData: FormData) {\n  const fields = {};\n  for (const [key, value] of formData.entries()) {\n    fields[key] = value;\n  }\n  await db.update(submissions).set(fields);\n}\n", false},
	}
	for _, c := range cases {
		if got := slices.Contains(analyzeRuleIDs(t, "src/a.ts", lexctx.LangJavaScript, c.src), "TAINT-014"); got != c.want {
			t.Errorf("%s: TAINT-014 reported=%v, want %v", c.name, got, c.want)
		}
	}
}

func TestMassAssignmentPythonMerge(t *testing.T) {
	cases := []struct {
		name, src string
		want      bool
	}{
		{"the body merged over defaults",
			"def add():\n    data = {**defaults, **request.json}\n    User.objects.create(**data)\n", true},
		{"one field merged",
			"def add():\n    data = {**defaults, 'name': request.json['name']}\n    User.objects.create(**data)\n", false},
	}
	for _, c := range cases {
		if got := slices.Contains(analyzeRuleIDs(t, "views.py", lexctx.LangPython, c.src), "TAINT-014"); got != c.want {
			t.Errorf("%s: TAINT-014 reported=%v, want %v", c.name, got, c.want)
		}
	}
}

// A value converted or cleaned on the way into the copy is not the client's
// value any more, for mass assignment and for every other rule.
func TestCopyLoopKeepsConversions(t *testing.T) {
	src := "router.post('/p', async (req, res) => {\n  const fields = {};\n  for await (const part of req.parts()) {\n    fields[part.fieldname] = Number(part.value);\n  }\n  await db.query(`SELECT * FROM t WHERE id = ${fields.id}`);\n  const copy = {};\n  for (const key in req.body) {\n    copy[key] = req.body[key] === 'on';\n  }\n  await db.update(users).set(copy);\n});\n"
	ids := analyzeRuleIDs(t, "src/a.ts", lexctx.LangJavaScript, src)
	for _, id := range []string{"TAINT-001", "TAINT-006", "TAINT-014"} {
		if slices.Contains(ids, id) {
			t.Errorf("%s reported for a converted value: %v", id, ids)
		}
	}
}
