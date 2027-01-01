package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// An object the caller sends that becomes a database filter lets them choose
// which fields and values select records (TAINT-016, CWE-639). A list of
// allowed fields, a server scope joined with AND and an owner condition set
// after the caller's object keep the choice with the application.
func TestCallerChoosesFilter(t *testing.T) {
	handler := func(body string) string {
		return "app.post('/s', async (req, res) => {\n" + body + "\n});\n"
	}
	cases := []struct {
		name, src string
		want      bool
	}{
		{"the body as where", handler("  await prisma.user.findMany({ where: req.body });"), true},
		{"a field of the body as where", handler("  const criteria = (req.body?.criteria ?? {}) as Record<string, unknown>;\n  await prisma.user.findMany({ where: { ...criteria }, take: 5 });"), true},
		{"a copy as shorthand where", handler("  const where = { ...req.body };\n  await prisma.user.findMany({ where });"), true},
		{"a repository find", handler("  const filter = { ...(req.body as Record<string, unknown>) };\n  await propertyRepo.find({ where: filter, take: 5 });"), true},
		{"spread after the owner", handler("  await prisma.order.findMany({ where: { buyerId: req.user!.id, ...req.body } });"), true},
		{"spread after a scope", handler("  const scope = roleWhere(req.user);\n  const filter = { ...scope, ...req.body };\n  await contactRepo.findAndCount({ where: filter });"), true},
		{"a condition that is not an owner's after it", handler("  await prisma.order.findMany({ where: { ...req.body, status: 'open' } });"), true},
		{"a bare filter argument", handler("  await userRepo.findBy(req.body);"), true},
		{"through a service function",
			"async function findByCriteria(repo, criteria) {\n  return repo.find({ where: { ...criteria } });\n}\n" + handler("  res.json(await findByCriteria(userRepo, req.body));"), true},
		{"from a controller to a service method",
			"class S {\n  findByView(criteria: Record<string, any>) {\n    return this.apiKeyRepo.find({ where: { ...criteria } });\n  }\n  @Post()\n  search(@Body() criteria: Record<string, any>) {\n    return this.findByView(criteria);\n  }\n}\n", true},
		{"a named object of the body",
			"class C {\n  @Post()\n  run(@Body('criteria') criteria: Record<string, unknown>) {\n    return this.prisma.ticket.findMany({ where: criteria });\n  }\n}\n", true},

		// Quiet: the application chooses.
		{"a scope joined with AND", handler("  const criteria = req.body.criteria;\n  await prisma.ticket.findMany({ where: { AND: [scopeFor(req.user), criteria] } });"), false},
		{"listed keys only", handler("  const criteria = {};\n  for (const field of FIELDS) {\n    const value = req.body[field];\n    if (typeof value === 'string') {\n      criteria[field] = value;\n    }\n  }\n  await prisma.prescription.findMany({ where: criteria });"), false},
		{"picked keys", handler("  await prisma.user.findMany({ where: pick(req.body, ['name']) });"), false},
		{"the owner set after the spread", handler("  await prisma.order.findMany({ where: { ...req.body, buyerId: req.user!.id } });"), false},
		{"a scope spread after it", handler("  await prisma.order.findMany({ where: { ...req.body, ...this.scopeWhere(req.user) } });"), false},
		{"AND added after it", handler("  await prisma.order.findMany({ where: { ...req.body, AND: [scope] } });"), false},
		{"the owner assigned afterwards", handler("  const filter = { ...req.body };\n  filter.tenantId = req.user.tenantId;\n  await contactRepo.find({ where: filter });"), false},
		{"values under chosen fields", handler("  await prisma.user.findMany({ where: { name: req.body.name, role: req.query.role } });"), false},
		{"an id from the path", handler("  const id = req.params.id;\n  await prisma.user.findUnique({ where: { id } });"), false},
		{"a filter the code builds", handler("  const where = { teamId: req.user.teamId };\n  await prisma.ticket.findMany({ where });"), false},
		{"an array's find", handler("  const wanted = req.body;\n  rows.find(wanted);"), false},
		{"the application's own service", handler("  await this.dealsService.findAll({ where: req.body });"), false},
		{"a field passed to the helper",
			"async function findByCriteria(repo, criteria) {\n  return repo.find({ where: { ...criteria } });\n}\n" + handler("  res.json(await findByCriteria(userRepo, { name: req.body.name }));"), false},
	}
	for _, c := range cases {
		if got := slices.Contains(analyzeRuleIDs(t, "src/a.ts", lexctx.LangJavaScript, c.src), "TAINT-016"); got != c.want {
			t.Errorf("%s: TAINT-016 reported=%v, want %v", c.name, got, c.want)
		}
	}
}
