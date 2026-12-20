package authz

import (
	"slices"
	"testing"
)

// An unguarded write among routes most of which carry an authorization guard,
// in the frameworks whose route readers record the guard.
func TestRouteWriteMissingItsSiblingsGuard(t *testing.T) {
	const expressHandler = "async (req, res) => { await db.regions.create(req.body); res.json({}); }"
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"express", express(
			"app.post('/api/regions', requireAuth, " + expressHandler + ");\n" +
				"app.put('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n" +
				"app.delete('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n" +
				"app.post('/api/zones', requireAuth, requireRole('admin'), " + expressHandler + ");\n"),
			[]string{"server.js:4"}},
		{"fastify preHandler", map[string]string{"routes.js": "const fastify = require('fastify')();\n" +
			"fastify.put('/buildings/:id/schedule', { preHandler: [fastify.authenticate] }, async (request, reply) => { await buildings.update(request.params.id, request.body); });\n" +
			"fastify.post('/buildings', { preHandler: [fastify.authenticate, requireRole('admin')] }, async (request, reply) => { await buildings.insert(request.body); });\n" +
			"fastify.delete('/buildings/:id', { preHandler: [fastify.authenticate, requireRole('admin')] }, async (request, reply) => { await buildings.delete(request.params.id); });\n" +
			"fastify.listen({ port: 3000 });\n"},
			[]string{"routes.js:2"}},
		{"nestjs", nestFile("units", "@Controller('units')\n@UseGuards(JwtAuthGuard)\nexport class UnitsController {\n"+
			"  @Patch(':id')\n  update(@Param('id') id: string, @Body() dto: UpdateUnit) { return this.units.update(id, dto); }\n"+
			"  @Post()\n  @Roles('admin')\n  create(@Body() dto: CreateUnit) { return this.units.create(dto); }\n"+
			"  @Delete(':id')\n  @Roles('admin')\n  remove(@Param('id') id: string) { return this.units.remove(id); }\n}\n"),
			[]string{"src/units.controller.ts:5"}},
		{"flask", map[string]string{"app.py": "from flask import Flask, request\nfrom flask_login import login_required\napp = Flask(__name__)\n" +
			"@app.route('/regions', methods=['POST'])\n@login_required\ndef create_region():\n    db.session.add(Region(**request.json))\n    db.session.commit()\n    return {}\n" +
			"@app.route('/regions/<int:rid>', methods=['PUT'])\n@login_required\n@roles_required('admin')\ndef update_region(rid):\n    db.session.merge(Region(id=rid, **request.json))\n    return {}\n" +
			"@app.route('/regions/<int:rid>', methods=['DELETE'])\n@login_required\n@roles_required('admin')\ndef delete_region(rid):\n    db.session.delete(Region.query.get(rid))\n    return {}\n"},
			[]string{"app.py:4"}},
		{"fastapi", map[string]string{"main.py": "from fastapi import FastAPI, Depends\napp = FastAPI()\n" +
			"@app.post('/regions')\ndef create_region(body: RegionIn, user=Depends(get_current_active_user)):\n    return repo.create(body)\n" +
			"@app.put('/regions/{rid}')\ndef update_region(rid: int, body: RegionIn, user=Depends(require_admin)):\n    return repo.update(rid, body)\n" +
			"@app.delete('/regions/{rid}')\ndef delete_region(rid: int, user=Depends(require_admin)):\n    return repo.delete(rid)\n"},
			[]string{"main.py:3"}},
		{"laravel", webApp("Route::middleware('auth')->group(function () {\n"+
			"    Route::post('/regions', function (Request $request) { return Region::create($request->all()); });\n"+
			"    Route::put('/regions/{id}', function (Request $request, $id) { return Region::findOrFail($id)->update($request->all()); })->middleware('can:manage-regions');\n"+
			"    Route::delete('/regions/{id}', function ($id) { return Region::destroy($id); })->middleware('can:manage-regions');\n"+
			"});\n", nil),
			[]string{"routes/web.php:8"}},
		{"aspnet", csCtl("[ApiController]\n[Route(\"api/regions\")]\n[Authorize]\npublic class RegionsController : ControllerBase {\n" +
			"    [HttpPost]\n    public IActionResult Create(Region r) { _db.Regions.Add(r); _db.SaveChanges(); return Ok(); }\n" +
			"    [HttpPut(\"{id}\")]\n    [Authorize(Roles = \"Admin\")]\n    public IActionResult Update(int id, Region r) { _db.Regions.Update(r); _db.SaveChanges(); return Ok(); }\n" +
			"    [HttpDelete(\"{id}\")]\n    [Authorize(Roles = \"Admin\")]\n    public IActionResult Delete(int id) { _db.Regions.Remove(_db.Regions.Find(id)); _db.SaveChanges(); return Ok(); }\n}\n"),
			[]string{"Api/Controllers/UsersController.cs:10"}},
		{"go chi", map[string]string{"main.go": chiHead + "func main() {\n\tr := chi.NewRouter()\n\tr.Use(RequireAuth)\n" +
			"\tr.Post(\"/regions\", createRegion)\n" +
			"\tr.With(RequireRole(\"admin\")).Put(\"/regions/{id}\", updateRegion)\n" +
			"\tr.With(RequireRole(\"admin\")).Delete(\"/regions/{id}\", deleteRegion)\n" +
			"\thttp.ListenAndServe(\":8080\", r)\n}\n" +
			"func createRegion(w http.ResponseWriter, r *http.Request) { store.CreateRegion(r.Context(), decode(r)) }\n" +
			"func updateRegion(w http.ResponseWriter, r *http.Request) { store.UpdateRegion(r.Context(), decode(r)) }\n" +
			"func deleteRegion(w http.ResponseWriter, r *http.Request) { store.DeleteRegion(r.Context(), chi.URLParam(r, \"id\")) }\n"},
			[]string{"main.go:11"}},
		{"go chi on loopback only", map[string]string{"main.go": chiHead + "func main() {\n\tr := chi.NewRouter()\n\tr.Use(RequireAuth)\n" +
			"\tr.Post(\"/regions\", createRegion)\n" +
			"\tr.With(RequireRole(\"admin\")).Put(\"/regions/{id}\", updateRegion)\n" +
			"\tr.With(RequireRole(\"admin\")).Delete(\"/regions/{id}\", deleteRegion)\n" +
			"\thttp.ListenAndServe(\"127.0.0.1:8080\", r)\n}\n" +
			"func createRegion(w http.ResponseWriter, r *http.Request) { store.CreateRegion(r.Context(), decode(r)) }\n" +
			"func updateRegion(w http.ResponseWriter, r *http.Request) { store.UpdateRegion(r.Context(), decode(r)) }\n" +
			"func deleteRegion(w http.ResponseWriter, r *http.Request) { store.DeleteRegion(r.Context(), chi.URLParam(r, \"id\")) }\n"},
			nil},

		// Counterexamples.
		{"an unguarded read beside guarded writes", express(
			"app.get('/api/regions', requireAuth, async (req, res) => res.json(await db.regions.findAll()));\n" +
				"app.put('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n" +
				"app.delete('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n"), nil},
		{"half the routes guarded", express(
			"app.post('/api/regions', requireAuth, " + expressHandler + ");\n" +
				"app.put('/api/regions/:id', requireAuth, " + expressHandler + ");\n" +
				"app.delete('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n" +
				"app.post('/api/zones', requireAuth, requireRole('admin'), " + expressHandler + ");\n"), nil},
		{"the write reads the caller", express(
			"app.post('/api/regions', requireAuth, async (req, res) => { await db.regions.create({ ...req.body, owner: req.user.id }); res.json({}); });\n" +
				"app.put('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n" +
				"app.delete('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n"), nil},
		{"the write checks a role itself", express(
			"app.post('/api/regions', requireAuth, async (req, res) => { if (!hasRole(req, 'admin')) return res.status(403).end(); await db.regions.create(req.body); });\n" +
				"app.put('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n" +
				"app.delete('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n"), nil},
		{"a sign-in write", express(
			"app.post('/api/login', async (req, res) => { const u = await db.users.findOne({ email: req.body.email }); res.json(u); });\n" +
				"app.put('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n" +
				"app.delete('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n"), nil},
		{"routes in an examples directory", map[string]string{"examples/server.js": expressHead +
			"app.post('/api/regions', requireAuth, " + expressHandler + ");\n" +
			"app.put('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n" +
			"app.delete('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\napp.listen(3000);\n"}, nil},
		{"a write that touches no data", express(
			"app.post('/api/echo', requireAuth, (req, res) => { res.set('Cache-Control', 'no-store'); res.json(req.body); });\n" +
				"app.put('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n" +
				"app.delete('/api/regions/:id', requireAuth, requireRole('admin'), " + expressHandler + ");\n"), nil},
		{"fastify write scoped by the caller's id", map[string]string{"routes.js": "const fastify = require('fastify')();\n" +
			"fastify.post('/notifications/read-all', { preHandler: [fastify.authenticate] }, async (request, reply) => { await db.update(notifications).where(eq(notifications.userId, request.userId)); });\n" +
			"fastify.post('/buildings', { preHandler: [fastify.authenticate, requireRole('admin')] }, async (request, reply) => { await buildings.insert(request.body); });\n" +
			"fastify.delete('/buildings/:id', { preHandler: [fastify.authenticate, requireRole('admin')] }, async (request, reply) => { await buildings.delete(request.params.id); });\n" +
			"fastify.listen({ port: 3000 });\n"}, nil},
		{"fastapi write scoped by the current user", map[string]string{"main.py": "from fastapi import FastAPI, Depends\napp = FastAPI()\n" +
			"@app.post('/notifications/{nid}/read')\ndef mark_read(nid: int, db=Depends(get_db), user=Depends(get_current_user)):\n    return repo.update(nid, owner=user.id)\n" +
			"@app.put('/regions/{rid}')\ndef update_region(rid: int, body: RegionIn, user=Depends(require_admin)):\n    return repo.update(rid, body)\n" +
			"@app.delete('/regions/{rid}')\ndef delete_region(rid: int, user=Depends(require_admin)):\n    return repo.delete(rid)\n"}, nil},
		{"nestjs public route", nestFile("hooks", "@Controller('hooks')\nexport class HooksController {\n"+
			"  @Public()\n  @Post('receipt/confirm')\n  confirm(@Body('token') token: string) { return this.hooks.updateReceipt(token); }\n"+
			"  @Post()\n  @Roles('admin')\n  create(@Body() dto: CreateHook) { return this.hooks.create(dto); }\n"+
			"  @Delete(':id')\n  @Roles('admin')\n  remove(@Param('id') id: string) { return this.hooks.remove(id); }\n}\n"), nil},
		{"nestjs caller parameter", nestFile("units", "@Controller('units')\n@UseGuards(JwtAuthGuard)\nexport class UnitsController {\n"+
			"  @Patch(':id')\n  update(@Param('id') id: string, @Body() dto: UpdateUnit, @CurrentUser() me: User) { return this.units.update(id, dto, me); }\n"+
			"  @Post()\n  @Roles('admin')\n  create(@Body() dto: CreateUnit) { return this.units.create(dto); }\n"+
			"  @Delete(':id')\n  @Roles('admin')\n  remove(@Param('id') id: string) { return this.units.remove(id); }\n}\n"), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, fs := scanFiles(t, tc.files)
			if got := peerLines(fs); !slices.Equal(got, tc.want) {
				t.Errorf("findings %q, want %q", got, tc.want)
			}
		})
	}
}
