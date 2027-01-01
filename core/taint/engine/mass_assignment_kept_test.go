package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// Reading more forms of a whole request must not lose a finding: a copy loop
// adds to what its target holds, and only code is read as a loop.
func TestCopyLoopLosesNothing(t *testing.T) {
	handler := func(body string) string {
		return "app.post('/p', async (req, res) => {\n" + body + "\n});\n"
	}
	cases := []struct{ name, src, rule string }{
		{"a clean object copied over the request",
			handler("  const opts = req.body;\n  for (const k in DEFAULTS) {\n    opts[k] = DEFAULTS[k];\n  }\n  eval(opts.code);"), "TAINT-005"},
		{"clean entries copied over the request",
			handler("  const opts = req.body;\n  for (const [k, v] of Object.entries(DEFAULTS)) {\n    opts[k] = v;\n  }\n  eval(opts.code);"), "TAINT-005"},
		{"a whole body kept beside clean defaults",
			handler("  const opts = req.body;\n  for (const k in DEFAULTS) {\n    opts[k] = DEFAULTS[k];\n  }\n  await User.create(opts);"), "TAINT-014"},
		{"a loop written in a comment",
			handler("  eval(req.query.x); // for (const k in a) { b[k] = a[k]"), "TAINT-005"},
		{"a loop written in a string",
			handler("  eval(req.query.x + 'for (const k in a) { b[k] = a[k]; }');"), "TAINT-005"},
		{"a statement beside the copy on its line",
			handler("  const a = {};\n  for (const k in a) { b[k] = a[k]; eval(req.query.x) }"), "TAINT-005"},
	}
	for _, c := range cases {
		if ids := analyzeRuleIDs(t, "src/a.ts", lexctx.LangJavaScript, c.src); !slices.Contains(ids, c.rule) {
			t.Errorf("%s: %s not reported: %v", c.name, c.rule, ids)
		}
	}
}

// `data` is the row only where a write has it as an option. Anywhere else it
// is a column, and the body stored in one column is not the whole record.
func TestDataIsAnOptionOnlyOfSuchAWrite(t *testing.T) {
	handler := func(body string) string {
		return "app.post('/p', async (req, res) => {\n" + body + "\n});\n"
	}
	cases := []struct {
		name, src string
		want      bool
	}{
		{"a column called data", handler("  await db.insert(events).values({ userId: 1, data: req.body });"), false},
		{"a column called data of a model", handler("  await Event.create({ kind: 'x', data: req.body });"), false},
		{"a column called data inside the option", handler("  await prisma.event.create({ data: { kind: 'x', data: req.body } });"), false},
		{"an object with data, saved later", handler("  const row = { data: req.body };\n  await Event.create(row);"), false},
		{"the option of a Prisma write", handler("  await prisma.event.create({ data: req.body });"), true},
		{"the option of an update", handler("  await Event.update({ where: { id: 1 }, data: { ...req.body } });"), true},
	}
	for _, c := range cases {
		if got := slices.Contains(analyzeRuleIDs(t, "src/a.ts", lexctx.LangJavaScript, c.src), "TAINT-014"); got != c.want {
			t.Errorf("%s: TAINT-014 reported=%v, want %v", c.name, got, c.want)
		}
	}
}

// A check on an upload's part may only ask for its type: anything more chooses
// the fields. A rest element is found whatever stands before it in the pattern.
func TestUploadConditionAndRestPattern(t *testing.T) {
	handler := func(body string) string {
		return "app.post('/p', async (req, res) => {\n" + body + "\n});\n"
	}
	parts := func(cond string) string {
		return handler("  const fields = {};\n  for await (const part of req.parts()) {\n    if (" + cond + ") {\n      fields[part.fieldname] = part.value;\n    }\n  }\n  await db.update(users).set({ ...fields });")
	}
	cases := []struct {
		name, src string
		want      bool
	}{
		{"one named part", parts("part.type === 'field' && part.fieldname === 'name'"), false},
		{"parts on a list", parts("part.type === 'field' && allowed[part.fieldname]"), false},
		{"the type or a name", parts("part.type !== 'file' || part.fieldname == 'avatar'"), false},
		{"the type alone", parts("part.type === \"field\""), true},
		{"rest after a default object", handler("  const { meta = {}, ...fields } = req.body;\n  await User.create(fields);"), true},
		{"rest after a nested pattern", handler("  const { a: { b }, ...fields } = req.body;\n  await User.create(fields);"), true},
		{"a nested rest is a part only", handler("  const { a: { ...inner }, name } = req.body;\n  await User.create(inner);"), false},
	}
	for _, c := range cases {
		if got := slices.Contains(analyzeRuleIDs(t, "src/a.ts", lexctx.LangJavaScript, c.src), "TAINT-014"); got != c.want {
			t.Errorf("%s: TAINT-014 reported=%v, want %v", c.name, got, c.want)
		}
	}
}
