package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

func jsReviewSites(source string) []string {
	var sites []string
	units := ExtractUnits("route.js", lexctx.LangJavaScript, []byte(source))
	for _, flow := range NewStructuralEngine(nil).AnalyzeFile(units) {
		sites = append(sites, fmt.Sprintf("%s:%d", flow.Sink.RuleID, flow.SinkLine))
	}
	slices.Sort(sites)
	return sites
}

func TestJavaScriptIterationReview(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"promise in forEach", `req.body.links.forEach(link => fetch(link).then(r => r.json()));`, true},
		{"promise in map", `await Promise.all(req.body.links.map(async link => await fetch(link).then(r => r.json()).catch(err => {})));`, true},
		{"callback text is separate", `for (const link of req.body.links) { fetch('https://fixed.example/').then(() => fetch(link)); }`, false},
		{"callback parameter is separate", `for (const link of req.body.links) { const endpoint = make(link => link); fetch(endpoint); }`, false},
		{"var collection", `if (ready) { var links = req.body.links; } for (const link of links) fetch(link);`, true},
		{"var survives redeclaration", `for (const link of req.body.links) {
  var target = link;
  if (ready) { var target; }
  fetch(target);
}`, true},
		{"var stays in its callback", `for (const link of req.body.links) {
  [1].map(() => { if (ready) { var target = link; } });
  fetch(target);
}`, false},
		{"callback var shadows outer binding", `for (const link of req.body.links) {
  [1].map(() => { fetch(link); if (ready) { var link = 'fixed'; } });
}`, false},
		{"outer var is visible in callback", `for (const link of req.body.links) {
  if (ready) { var target = link; }
  [1].map(() => fetch(target));
}`, true},
		{"nested conditional assignments", `for (const link of req.body.links) {
  let target = link;
  switch (mode) { case 'local': target = 'fixed'; }
  ready && (target = 'fixed');
  fetch(target);
}`, true},
		{"conditional request write", `for (const link of req.body.links) {
  let target = 'fixed';
  ready && (target = link);
  fetch(target);
}`, true},
		{"loop header var survives nested loop", `for (const batch of req.body.batches) {
  for (var link of batch) inspect(link);
  fetch(link);
}`, true},
		{"exec with a callback", `for (const link of req.body.links) {
  child_process.exec(command + link, error => reply(error));
}`, true},
		{"fixed endpoint with a callback", `for (const link of req.body.links) {
  http.get('https://files.example/items/' + link, response => response.resume());
}`, false},
		{"unconditional finally write", `let links = req.body.links;
try { inspect(links); } finally { links = []; }
for (const link of links) fetch(link);`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sites := jsReviewSites("app.post('/items', async (req) => {\n" + tc.body + "\n});\n")
			if got := len(sites) > 0; got != tc.want {
				t.Fatalf("got %v, want finding: %t", sites, tc.want)
			}
		})
	}
}

func TestJavaScriptIterationConditionalCollections(t *testing.T) {
	for _, tc := range []struct{ name, code string }{
		{"switch", `switch (mode) { case 'fixed': links = []; break; }`},
		{"for of", `for (const n of []) { links = []; }`},
		{"for in", `for (const key in {}) { links = []; }`},
		{"do", `do { links = []; } while (ready);`},
		{"try", `try { read(); links = []; } finally { finish(); }`},
		{"catch", `try { read(); } catch (err) { links = []; }`},
		{"and", `ready && (links = []);`},
		{"or", `ready || (links = []);`},
		{"nullish", `ready ?? (links = []);`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sites := jsReviewSites("app.post('/items', (req) => {\nlet links = req.body.links;\n" + tc.code +
				"\nfor (const link of links) fetch(link);\n});\n")
			if !slices.Equal(sites, []string{"TAINT-006:4"}) {
				t.Fatalf("got %v, want TAINT-006 on line 4", sites)
			}
		})
	}
}

func TestJavaScriptIterationBodyParity(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"fetch", `fetch(value);`},
		{"fetch with then", `fetch(value).then(response => response.json());`},
		{"fetch with then and catch", `await fetch(value).then(response => response.json()).catch(error => reply(error));`},
		{"multiline promise", "fetch(value).then(response => {\n  reply(response);\n});"},
		{"promise callback is a function", `fetch(value).then(function done(response) { reply(response); });`},
		{"axios", `axios.get(value);`},
		{"axios with then", `axios.get(value).then(response => reply(response.data));`},
		{"axios URL option", `await axios.request({url: value, method: 'GET'});`},
		{"got", `await got(value);`},
		{"got with then", `got(value).then(response => reply(response.body));`},
		{"http get", `http.get(value, response => response.resume());`},
		{"http request", `http.request(value).end();`},
		{"await fetch", `const response = await fetch(value);`},
		{"try fetch", "try {\n  await fetch(value);\n} catch (error) {\n  report(error);\n}"},
		{"fetch in catch", "try {\n  connect();\n} catch (error) {\n  await fetch(value);\n}"},
		{"fetch in finally", "try {\n  connect();\n} finally {\n  await fetch(value);\n}"},
		{"early skip", "if (!ready) EXIT;\nawait fetch(value);"},
		{"fixed endpoint template", "await fetch(`https://files.example/items/${value}`);"},
		{"request endpoint template", "await fetch(`https://${value}/items`);"},
		{"fs read with callback", `fs.readFile(value, (error, data) => reply(data));`},
		{"fs read with promise", `await fs.promises.readFile(value);`},
		{"fs read sync", `const data = fs.readFileSync(value);`},
		{"fs path check", "const full = path.resolve(base, value);\nif (!full.startsWith(base + path.sep)) EXIT;\nfs.readFile(full, cb);"},
		{"fs path without check", "const full = path.resolve(base, value);\nfs.readFile(full, cb);"},
		{"fs path with nonexiting check", "const full = path.resolve(base, value);\nif (!full.startsWith(base + path.sep)) console.warn('outside');\nfs.readFile(full, cb);"},
		{"fs checked path remains text", "const full = path.resolve(base, value);\nif (!full.startsWith(base + path.sep)) EXIT;\nconsole.log(full);"},
		{"exec with callback", `child_process.exec(command + value, (error) => {});`},
		{"exec without callback", `child_process.exec(command + value);`},
		{"exec file", `child_process.execFile(value, ['status'], cb);`},
		{"spawn", `child_process.spawn(value, ['status']);`},
		{"console text", `console.log(value);`},
		{"console template", "console.warn(`item: ${value}`);"},
		{"console encoded", `console.log(JSON.stringify(value));`},
		{"logger text", `logger.info(value);`},
		{"logger structured", `logger.info({item: value}, 'item');`},
		{"set check", "if (!knownSet.has(value)) EXIT;\nfetch(value);"},
		{"list check", "if (!known.includes(value)) EXIT;\nfetch(value);"},
		{"host check", "const url = new URL(value);\nif (url.hostname !== 'files.example') EXIT;\nawait fetch(url.href);"},
		{"host and scheme check", "const url = new URL(value);\nif (url.hostname !== 'files.example' || url.protocol !== 'https:') EXIT;\nawait fetch(url.href);"},
		{"var in block", "if (ready) { var target = value; }\nfetch(target);"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const prefix = "const known = ['https://files.example/'];\nconst knownSet = new Set(['https://files.example/']);\napp.post('/items', async (req) => {\n"
			direct := jsReviewSites(prefix + "const value = req.body.value;\n" +
				strings.ReplaceAll(tc.body, "EXIT", "return") + "\n});\n")
			loop := jsReviewSites(prefix + "for (const value of req.body.values) {\n" +
				strings.ReplaceAll(tc.body, "EXIT", "continue") + "\n}\n});\n")
			t.Logf("direct %v, loop %v", direct, loop)
			if !slices.Equal(loop, direct) {
				t.Fatalf("loop %v, direct %v", loop, direct)
			}
		})
	}
}

func TestJavaScriptNestedCallExtractionIsLinear(t *testing.T) {
	testenv.Linear(t, 80, func(n int) func() {
		content := []byte("for (const link of req.body.links) {\n" +
			strings.Repeat("fetch(link).then(r => r.json());\n[1].map(() => {\n", n) +
			strings.Repeat("});\n", n) + "}\n")
		tree := SyntaxTree("route.js", lexctx.LangJavaScript, content)
		if tree == nil {
			t.Fatal("expected a JavaScript tree")
		}
		regions := lexctx.Classify(lexctx.LangJavaScript, content)
		return func() {
			units := jsIterationUnits(tree, content, regions)
			if len(units) != 1 || len(units[0].stmts) < n+1 {
				t.Fatalf("missing outer call in %d units", len(units))
			}
		}
	})
}

func TestJavaScriptIterationFolderScope(t *testing.T) {
	const start = "app.post('/items', (req) => {\nfor (const item of req.body.items) {\n"
	const end = "\n}\n});\n"
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"guard covers callback call", "const full = path.resolve(base, item);\nif (!full.startsWith(base + path.sep)) continue;\nfs.readFile(full, (error, data) => reply(data));", nil},
		{"checked path is still tainted for logs", "const full = path.resolve(base, item);\nif (!full.startsWith(base + path.sep)) continue;\nconsole.log(full);", []string{"TAINT-013:5"}},
		{"guard shares sink line", "const full = path.resolve(base, item);\nfs.readFile(full, cb); if (!full.startsWith(base + path.sep)) continue; fs.readFile(full, cb);", []string{"TAINT-004:4"}},
		{"folder comes from the request", "const base = item.root;\nconst full = path.resolve(base, item.name);\nif (!full.startsWith(base + path.sep)) continue;\nfs.readFile(full, cb);", []string{"TAINT-004:6"}},
		{"if block can be skipped", "const full = path.resolve(base, item);\nif (ready) {\nif (!full.startsWith(base + path.sep)) continue;\nfs.readFile(full, cb);\n}\nfs.readFile(full, cb);", []string{"TAINT-004:8"}},
		{"callback check does not escape", "const full = path.resolve(base, item);\n[1].forEach(() => {\nif (!full.startsWith(base + path.sep)) return;\nfs.readFile(full, cb);\n});\nfs.readFile(full, cb);", []string{"TAINT-004:8"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := jsReviewSites(start + tc.body + end); !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestJavaScriptIterationShortCircuitSinkLines(t *testing.T) {
	const source = `for (const link of req.body.links) {
  let target;
  fetch(link) && (
    target = fetch(link)
  );
}`
	if got, want := jsReviewSites(source), []string{"TAINT-006:3", "TAINT-006:4"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// A folder that the request chose holds nothing back, wherever it was read.
func TestJavaScriptIterationFolderFromBeforeTheLoop(t *testing.T) {
	const loop = "\nfor (const item of req.body.items) {\nconst full = path.resolve(base, item);\nif (!full.startsWith(base + path.sep)) continue;\nfs.readFile(full, cb);\n}\n});\n"
	reported := []string{"TAINT-004:6"}
	alsoTheJoin := []string{"TAINT-004:2", "TAINT-004:6"}
	for _, tc := range []struct {
		name, before string
		want         []string
	}{
		{"fixed", "const base = path.resolve('/srv/files');", nil},
		{"from the configuration", "const base = path.join(config.root, 'files');", nil},
		{"the request's own", "const base = req.body.root;", reported},
		{"with a part of the request", "const base = path.join(root, req.body.team);", alsoTheJoin},
		{"in a template text", "const base = `/srv/${req.params.team}`;", reported},
		{"through another variable", "const team = req.query.team; const base = path.join(root, team);", alsoTheJoin},
		{"by name out of the body", "const { base } = req.body;", reported},
		{"only sometimes", "let base = '/srv/files'; if (ready) base = path.join(root, req.body.team);", alsoTheJoin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := jsReviewSites("app.post('/items', (req) => {\n" + tc.before + loop); !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
