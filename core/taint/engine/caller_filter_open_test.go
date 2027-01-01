package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
)

// Every database read of a statement is looked at, and an object the client
// shapes is one wherever it goes: bound to a name, spread into a literal or
// handed to a function.
func TestCallerFilterOpenEverywhere(t *testing.T) {
	handler := func(body string) string {
		return "app.post('/s', async (req, res) => {\n" + body + "\n});\n"
	}
	helper := "async function findByCriteria(repo, criteria) {\n  return repo.find({ where: criteria });\n}\n"
	call := func(arg string) string {
		return helper + handler("  res.json(await findByCriteria(userRepo, "+arg+"));")
	}
	cases := []struct {
		name, src string
		want      bool
	}{
		{"the second read of a statement", handler("  await Promise.all([prisma.a.findFirst({ where: scope }), prisma.b.findMany({ where: req.body })]);"), true},
		{"the second read of the same name", handler("  await Promise.all([repo.find({ where: req.body }), repo.find({ where: scope })]);"), true},
		{"a member spread into a literal", handler("  const filter = { ...req.body.criteria };\n  await prisma.user.findMany({ where: filter });"), true},
		{"a member handed to a helper", call("req.body.criteria"), true},
		{"a member spread into the helper's argument", call("{ ...req.body.criteria }"), true},
		{"a field of the body handed to a helper", handler("  const body = req.body;\n  res.json(await findByCriteria(userRepo, body.criteria));") + helper, true},

		// Quiet.
		{"the owner set after the spread, bound first", handler("  const filter = { ...req.body, tenantId: req.user.tenantId };\n  await contactRepo.find({ where: filter });"), false},
		{"the owner set after a copy of the body", handler("  const body = req.body;\n  const filter = { ...body, ownerId: req.user.id };\n  await contactRepo.find({ where: filter });"), false},
		{"the owner set in the helper's argument", call("{ ...req.body, ownerId: req.user.id }"), false},
		{"the owner set after a copy handed on", helper + handler("  const body = req.body;\n  res.json(await findByCriteria(userRepo, { ...body, userId: req.user.id }));"), false},
		{"a literal of chosen fields handed on", call("{ name: req.body.name }"), false},
		{"picked keys handed on", call("pick(req.body, ['name'])"), false},
	}
	for _, c := range cases {
		if got := slices.Contains(analyzeRuleIDs(t, "src/a.ts", lexctx.LangJavaScript, c.src), "TAINT-016"); got != c.want {
			t.Errorf("%s: TAINT-016 reported=%v, want %v", c.name, got, c.want)
		}
	}
}

// Many filters in a large file must not cost filters times the file's size.
// This counts the bytes read: the file is read once for the owners it sets.
func TestCallerFilterOwnerSetIsReadOnce(t *testing.T) {
	const n = 2_000
	var content strings.Builder
	d := unitDraft{headerLine: 1}
	for i := range n {
		fmt.Fprintf(&content, "  await contactRepo.find({ where: f%d });\n", i)
		d.stmts = append(d.stmts, stmtDraft{line: i + 1, calls: []string{"contactRepo.find"},
			sinkArgs: map[string]sinkArgDraft{"contactRepo.find": {argsCode: fmt.Sprintf("{ where: f%d }", i)}}})
	}
	drafts := []unitDraft{d}
	stop := workcount.Start()
	applyCallerFilters(drafts, lexctx.LangJavaScript, []byte(content.String()))
	read := stop()[workcount.Rescan]
	if !slices.Contains(drafts[0].stmts[n-1].calls, callerFilterCall) {
		t.Fatal("the last filter was not recorded")
	}
	if read == 0 || read > 2*int64(content.Len()) {
		t.Errorf("%d bytes read for a file of %d: want it read once", read, content.Len())
	}
}

// The result of a call is never an object the client shapes, and an owner set
// on a dotted name quiets the filter as it does on a plain one.
func TestCallerFilterNarrow(t *testing.T) {
	handler := func(body string) string {
		return "app.post('/s', async (req, res) => {\n" + body + "\n});\n"
	}
	helper := "async function findByCriteria(repo, criteria) {\n  return repo.find({ where: criteria });\n}\n"
	call := func(arg string) string {
		return helper + handler("  const body = req.body;\n  res.json(await findByCriteria(userRepo, "+arg+"));")
	}
	cases := []struct {
		name, src string
		want      bool
	}{
		{"picked keys of a copy", call("pick(body, ['name'])"), false},
		{"a field converted", call("String(body.name)"), false},
		{"a method's result", call("body.items.filter(Boolean)"), false},
		{"a call bound first", handler("  const body = req.body;\n  const where = pick(body, ['name']);\n  await prisma.user.findMany({ where });"), false},
		{"a parsed string", handler("  const where = JSON.parse(req.body.filter);\n  await prisma.user.findMany({ where });"), false},
		{"the owner set on the body", handler("  req.body.tenantId = req.user.tenantId;\n  await contactRepo.find({ where: req.body });"), false},
		{"the owner set on a member", handler("  req.body.filters.ownerId = req.user.id;\n  await contactRepo.find({ where: req.body.filters });"), false},

		// Still reported.
		{"the request's own reader", "export async function POST(request: Request) {\n  const filter = await request.json();\n  await prisma.user.findMany({ where: filter });\n}\n", true},
		{"an owner set on another name", handler("  req.query.tenantId = req.user.tenantId;\n  await contactRepo.find({ where: req.body });"), true},
	}
	for _, c := range cases {
		if got := slices.Contains(analyzeRuleIDs(t, "src/a.ts", lexctx.LangJavaScript, c.src), "TAINT-016"); got != c.want {
			t.Errorf("%s: TAINT-016 reported=%v, want %v", c.name, got, c.want)
		}
	}
}

// A literal with many spreads is read once, not once for each of them. This
// counts the bytes of the entries that are asked whether they restrict.
func TestCallerFilterSpreadsAreReadOnce(t *testing.T) {
	const n = 2_000
	var b strings.Builder
	b.WriteString("{ ...a0")
	for i := 1; i < n; i++ {
		fmt.Fprintf(&b, ", ...a%d", i)
	}
	b.WriteString(" }")
	expr := b.String()
	stop := workcount.Start()
	parts := partsOf(expr)
	read := stop()[workcount.Rescan]
	if len(parts) != n || parts[0] != "a0" || parts[n-1] != fmt.Sprintf("a%d", n-1) {
		t.Fatalf("parts: %d", len(parts))
	}
	if read == 0 || read > int64(len(expr)) {
		t.Errorf("%d bytes read for a literal of %d: want each entry read once", read, len(expr))
	}
}

// An owner set in the caller counts where the filter is handed to a helper, as
// it does at the database call itself.
func TestCallerFilterOwnerSetBeforeHelper(t *testing.T) {
	helper := "async function findByCriteria(repo, criteria) {\n  return repo.find({ where: criteria });\n}\n"
	handler := func(body string) string {
		return helper + "app.post('/s', async (req, res) => {\n" + body + "\n});\n"
	}
	cases := []struct {
		name, src string
		want      bool
	}{
		{"set on the name handed on", handler("  const filter = req.body;\n  filter.tenantId = req.user.tenantId;\n  res.json(await findByCriteria(userRepo, filter));"), false},
		{"set on the name spread on", handler("  const filter = req.body;\n  filter.ownerId = req.user.id;\n  res.json(await findByCriteria(userRepo, { ...filter }));"), false},
		{"set on the body handed on", handler("  req.body.tenantId = req.user.tenantId;\n  res.json(await findByCriteria(userRepo, req.body));"), false},

		// Still reported.
		{"no owner set", handler("  const filter = req.body;\n  res.json(await findByCriteria(userRepo, filter));"), true},
		{"set after the call", handler("  const filter = req.body;\n  res.json(await findByCriteria(userRepo, filter));\n  filter.tenantId = req.user.tenantId;"), true},
		{"set in another function", handler("  const filter = req.body;\n  res.json(await findByCriteria(userRepo, filter));") + "app.post('/t', async (req, res) => {\n  filter.tenantId = req.user.tenantId;\n});\n", true},
		{"a field that is no owner", handler("  const filter = req.body;\n  filter.status = 'open';\n  res.json(await findByCriteria(userRepo, filter));"), true},
	}
	for _, c := range cases {
		if got := slices.Contains(analyzeRuleIDs(t, "src/a.ts", lexctx.LangJavaScript, c.src), "TAINT-016"); got != c.want {
			t.Errorf("%s: TAINT-016 reported=%v, want %v", c.name, got, c.want)
		}
	}
}
