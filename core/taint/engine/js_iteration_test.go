package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
	"github.com/nox-hq/nox/internal/testenv"
)

func TestJavaScriptIterationValues(t *testing.T) {
	for _, tc := range []struct {
		name, body, rule string
	}{
		{"of", `for (const link of req.body.links) { fetch(link); }`, "TAINT-006"},
		{"of without braces", `for (const link of req.body.links) fetch(link);`, "TAINT-006"},
		{"await of", `for await (const link of req.body.links) { fetch(link); }`, "TAINT-006"},
		{"of object pattern", `for (const { url: link } of req.body.links) { fetch(link); }`, "TAINT-006"},
		{"of array pattern", `for (const [name, link] of req.body.pairs) { fetch(link); }`, "TAINT-006"},
		{"of array pattern first value", `for (const [name, link] of req.body.pairs) { console.log(name); }`, "TAINT-013"},
		{"in", `for (const key in req.body) { fetch(key); }`, "TAINT-006"},
		{"of var", `for (var link of req.body.links) { fetch(link); }`, "TAINT-006"},
		{"in var", `for (var key in req.body) { fetch(key); }`, "TAINT-006"},
		{"of existing binding", `let link; for (link of req.body.links) { fetch(link); }`, "TAINT-006"},
		{"in existing binding", `let key; for (key in req.body) { fetch(key); }`, "TAINT-006"},
		{"fixed list with existing binding", `let link; for (link of ['https://a.example/']) { fetch(link); }`, ""},
		{"forEach arrow", `req.body.links.forEach((link) => { fetch(link); });`, "TAINT-006"},
		{"map expression", `req.body.links.map(link => fetch(link));`, "TAINT-006"},
		{"map function expression", `req.body.links.map(function send(link) { fetch(link); });`, "TAINT-006"},
		{"local collection", `const links = req.body.links; links.forEach(function (link) { fetch(link); });`, "TAINT-006"},
		{"assigned collection", `let links = []; links = req.body.links; for (const link of links) fetch(link);`, "TAINT-006"},
		{"request assignment before fixed branch", `let links = [];
  if (ready) { links = req.body.links; } else { links = []; }
  links.forEach(link => fetch(link));`, "TAINT-006"},
		{"request assignment after fixed branch", `let links = [];
  if (ready) { links = []; } else { links = req.body.links; }
  links.forEach(link => fetch(link));`, "TAINT-006"},
		{"request assignment in a conditional expression", `let links = [];
  ready ? (links = req.body.links) : (links = []);
  links.forEach(link => fetch(link));`, "TAINT-006"},
		{"possibly fixed collection", `let links = req.body.links;
  if (ready) links = [];
  for (const link of links) fetch(link);`, "TAINT-006"},
		{"later conditional assignment in the same branch", `let links = [];
  if (ready) {
    links = req.body.links;
    if (paused) links = [];
    for (const link of links) fetch(link);
  }`, "TAINT-006"},
		{"unconditionally fixed collection", `let links = [];
  if (ready) links = req.body.links;
  links = [];
  for (const link of links) fetch(link);`, ""},
		{"augmented assignment keeps its treatment", `let links = []; links += req.body.links;
  for (const link of links) fetch(link);`, ""},
		{"destructured collection", `const { links } = req.body; links.forEach(link => fetch(link));`, "TAINT-006"},
		{"collection read as JSON", `const body = await request.json(); body.links.forEach(link => fetch(link));`, "TAINT-006"},
		{"collection parsed from request text", `const links = JSON.parse(req.body.text); links.forEach(link => fetch(link));`, "TAINT-006"},
		{"mapped collection", `req.body.entries.map(entry => entry.link).forEach(link => fetch(link));`, "TAINT-006"},
		{"nested iteration", `for (const batch of req.body.batches) { batch.forEach(link => fetch(link)); }`, "TAINT-006"},
		{"passed to a helper", `for (const link of req.body.links) { download(link); }`, "TAINT-006"},
		{"fixed array", `for (const link of ['https://a.example/']) { fetch(link); }`, ""},
		{"fixed object", `for (const key in { first: 'https://a.example/' }) { fetch(key); }`, ""},
		{"filter selects fixed values", `const links = ['https://a.example/'];
  const selected = links.filter(link => link === req.body.link);
  selected.forEach(link => fetch(link));`, ""},
		{"fixed JSON", `const links = JSON.parse('["https://a.example/"]'); links.forEach(link => fetch(link));`, ""},
		{"map returns fixed text", `req.body.entries.map(entry => 'https://a.example/').forEach(link => fetch(link));`, ""},
		{"request index selects a fixed array", `const groups = [['https://a.example/']];
  const selected = groups[req.body.index];
  for (const link of selected) { fetch(link); }`, ""},
		{"request key selects a fixed array", `const groups = { first: ['https://a.example/'] };
  for (const link of groups[req.body.key]) { fetch(link); }`, ""},
		{"keys of a fixed object", `Object.keys({ first: req.body.link }).forEach(key => fetch(key));`, ""},
		{"keys of a request object", `Object.keys(req.body).forEach(key => fetch(key));`, "TAINT-006"},
		{"numeric map", `for (const number of req.body.values.map(Number)) { console.log(number); }`, ""},
		{"converted count", `for (const item of req.body.values) { const count = Number(item); console.log(count); }`, ""},
		{"length field", `for (const item of req.body.values) { console.log(item.length); }`, ""},
		{"size field", `for (const item of req.body.items) { console.log(item.size); }`, "TAINT-013"},
		{"byteLength field", `for (const item of req.body.items) { console.log(item.byteLength); }`, "TAINT-013"},
		{"byteOffset field", `for (const item of req.body.items) { console.log(item.byteOffset); }`, "TAINT-013"},
		{"size on request property", `for (const label of req.body.item.size) console.log(label);`, "TAINT-013"},
		{"second parameter", `req.body.links.map((link, index) => console.log(index));`, ""},
		{"entries index", `for (const [index, link] of req.body.links.entries()) { console.log(index); }`, ""},
		{"entries value", `for (const [index, link] of req.body.links.entries()) { fetch(link); }`, "TAINT-006"},
		{"assignment in uncalled function stays inside it", `let links = req.body.links;
  function reset() { links = []; }
  for (const link of links) fetch(link);`, "TAINT-006"},
		{"request assignment in uncalled function stays inside it", `let links = [];
  function load() { links = req.body.links; }
  for (const link of links) fetch(link);`, ""},
		{"fixed server in callback", `req.body.ids.forEach(id => {
    const url = 'https://a.example/items/' + id;
    fetch(url);
  });`, ""},
		{"fixed server in the request in loop", `for (const id of req.body.ids) { fetch('https://a.example/items/' + id); }`, ""},
		{"host from the list in callback", `req.body.hosts.forEach(host => {
    const url = 'https://' + host + '/items';
    fetch(url);
  });`, "TAINT-006"},
		{"checked host in loop", `for (const link of req.body.links) {
    const url = new URL(link);
    if (url.hostname !== 'a.example') continue;
    fetch(url.href);
  }`, ""},
		{"checked host in callback", `req.body.links.forEach(link => {
    const url = new URL(link);
    if (url.hostname !== 'a.example') return;
    fetch(url.href);
  });`, ""},
		{"checked content", `for (const link of req.body.links) {
    if (!known.includes(link)) continue;
    fetch(link);
  }`, ""},
		{"encoded log value", `req.body.links.forEach(link => console.log(JSON.stringify(link)));`, ""},
		{"catch has another e", `for (const e of req.body.links) { inspect(e); }
  try { check(); } catch (e) { console.log(e); }`, ""},
		{"function has another e", `for (const e of req.body.links) { inspect(e); }
  function record(e) { console.log(e); }
  record('fixed');`, ""},
		{"parameter shadows a collection", `const links = req.body.links;
  function record(links) { links.forEach(link => fetch(link)); }
  record(['https://a.example/']);`, ""},
		{"comment and text", "// for (const e of req.body.links) { fetch(e); }\n  const text = 'req.body.links.map(e => fetch(e))';", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "const known = ['https://a.example/'];\n" +
				"function download(link) {\n  fetch(link);\n}\n" +
				"app.post('/links', async (req) => {\n  " + tc.body + "\n});\n"
			units := ExtractUnits("route.js", lexctx.LangJavaScript, []byte(src))
			flows := NewStructuralEngine(nil).AnalyzeFile(units)
			if tc.rule == "" {
				if len(flows) != 0 {
					t.Fatalf("got %v, want no flows", flows)
				}
				return
			}
			if !slices.ContainsFunc(flows, func(f taint.Flow) bool { return f.Sink.RuleID == tc.rule }) {
				t.Fatalf("got %v, want %s", flows, tc.rule)
			}
		})
	}
}

func TestJavaScriptNestedIteration(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		lines      []int
	}{
		{"fixed inner list", `for (const link of req.body.links) {
  for (const n of [1]) fetch(link);
  }`, []int{4}},
		{"request inner list", `for (const link of req.body.links) {
  for (const other of req.body.more) fetch(link);
  }`, []int{4}},
		{"both iterations reach one sink", `for (const link of req.body.links) {
  for (const other of req.body.more) fetch(link + other);
  }`, []int{4}},
		{"fixed inner callback", `for (const link of req.body.links) {
  [1].forEach(() => fetch(link));
  }`, []int{4}},
		{"request inner callback", `for (const link of req.body.links) {
  req.body.more.map(function (other) { fetch(link + other); });
  }`, []int{4}},
		{"callback inside callback", `req.body.links.map(link => {
  [1].map(n => fetch(link));
  });`, []int{4}},
		{"loop inside callback", `req.body.links.map(link => {
  for (const n of [1]) fetch(link);
  });`, []int{4}},
		{"other origin on the same line", `for (const link of req.body.links) {
  for (const n of [1]) fetch(link + req.body.more);
  }`, []int{4}},
		{"fixed loop shadow", `for (const link of req.body.links) {
  for (const link of ['fixed']) fetch(link);
  fetch(link);
  }`, []int{5}},
		{"fixed callback shadow", `for (const link of req.body.links) {
  ['fixed'].forEach(link => fetch(link));
  fetch(link);
  }`, []int{5}},
		{"callback index shadow", `for (const link of req.body.links) {
  [1].map((n, link) => fetch(link));
  fetch(link);
  }`, []int{5}},
		{"callback name shadow", `for (const link of req.body.links) {
  [1].map(function link(n) { fetch(link); });
  fetch(link);
  }`, []int{5}},
		{"local block shadow", `for (const link of req.body.links) {
  { const link = 'fixed'; fetch(link); }
  fetch(link);
  }`, []int{5}},
		{"inner loop can be skipped", `for (let link of req.body.links) {
  for (const n of []) {
  link = 'fixed';
  fetch(link);
  }
  fetch(link);
  }`, []int{8}},
		{"outer content check with request shadow", `for (const link of req.body.links) {
  if (!known.includes(link)) continue;
  for (const link of req.body.more) fetch(link);
  [1].map(n => fetch(link));
  }`, []int{5}},
		{"outer host check across a loop and callback", `for (const link of req.body.links) {
  const url = new URL(link);
  if (url.hostname !== 'a.example') continue;
  for (const n of req.body.more) {
  [1].map(item => fetch(url.href));
  }
  }`, nil},
		{"inner content check ends with its callback", `for (const link of req.body.links) {
  req.body.more.map(link => {
  if (!known.includes(link)) return;
  fetch(link);
  });
  fetch(link);
  }`, []int{8}},
		{"captured assignment and check end with the callback", `for (let link of req.body.links) {
  [1].map(n => {
  if (!known.includes(link)) return;
  link = 'fixed';
  });
  fetch(link);
  }`, []int{8}},
		{"assignment in callback reaches only its own sink", `for (const link of req.body.links) {
  let target = 'fixed';
  [1].map(n => {
  { target = link; }
  fetch(target);
  });
  fetch(target);
  }`, []int{7}},
		{"fixed server in nested loop and callback", `for (const id of req.body.ids) {
  for (const n of [1]) {
  [1].map(item => fetch('https://a.example/items/' + id));
  }
  }`, nil},
		{"nested entries pattern", `for (const [index, [label]] of req.body.rows.entries()) {
  fetch(index);
  fetch(label);
  }`, []int{5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := []byte("const known = ['https://a.example/'];\napp.post('/links', (req) => {\n" + tc.body + "\n});\n")
			units := ExtractUnits("route.js", lexctx.LangJavaScript, src)
			var lines []int
			for _, flow := range NewStructuralEngine(nil).AnalyzeFile(units) {
				if flow.Sink.RuleID == "TAINT-006" {
					lines = append(lines, flow.SinkLine)
				}
			}
			slices.Sort(lines)
			if !slices.Equal(lines, tc.lines) {
				t.Fatalf("TAINT-006 lines %v, want %v", lines, tc.lines)
			}
		})
	}
}

func TestJavaScriptNestedIterationIsLinear(t *testing.T) {
	testenv.Linear(t, 80, func(n int) func() {
		var src strings.Builder
		src.WriteString("app.post('/links', (req) => {\n")
		for i := range n {
			fmt.Fprintf(&src, "for (const link%d of req.body.links) {\nfetch(link0);\n", i)
		}
		src.WriteString(strings.Repeat("}\n", n) + "});\n")
		content := []byte(src.String())
		return func() {
			units := ExtractUnits("route.js", lexctx.LangJavaScript, content)
			if got := len(NewStructuralEngine(nil).AnalyzeFile(units)); got != n {
				t.Fatalf("got %d flows, want %d", got, n)
			}
		}
	})
}

func TestJavaScriptIterationExtractionIsLinear(t *testing.T) {
	testenv.Linear(t, 100, func(n int) func() {
		var src strings.Builder
		for i := range n {
			fmt.Fprintf(&src, "const links%d = req.body.links;\nlinks%d.forEach(link => fetch(link));\n", i, i)
		}
		content := []byte(src.String())
		tree := SyntaxTree("route.js", lexctx.LangJavaScript, content)
		if tree == nil {
			t.Fatal("expected a JavaScript tree")
		}
		regions := lexctx.Classify(lexctx.LangJavaScript, content)
		return func() {
			if got := len(jsIterationUnits(tree, content, regions)); got != n {
				t.Fatalf("got %d bodies, want %d", got, n)
			}
		}
	})
}
