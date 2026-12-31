package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

func TestJavaScriptIterationAugmentedCollection(t *testing.T) {
	for _, tc := range []struct {
		name, operator, before, after string
		want                          bool
	}{
		{"nullish keeps old list", "??=", "req.body.links", "[]", true},
		{"or keeps old list", "||=", "req.body.links", "[]", true},
		{"and keeps old list", "&&=", "req.body.links", "[]", true},
		{"addition keeps old list", "+=", "req.body.links", "[]", true},
		{"nullish can take new list", "??=", "fallback", "req.body.links", true},
		{"or can take new list", "||=", "fallback", "req.body.links", true},
		{"and can take new list", "&&=", "fallback", "req.body.links", true},
		{"fixed choices", "??=", "[]", "[]", false},
		{"plain assignment replaces list", "=", "req.body.links", "[]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "app.post('/items', (req) => {\nlet links = " + tc.before +
				";\nlinks " + tc.operator + " " + tc.after +
				";\nfor (const link of links) fetch(link);\n});\n"
			var want []string
			if tc.want {
				want = []string{"TAINT-006:4"}
			}
			if got := jsReviewSites(source); !slices.Equal(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}

func TestJavaScriptIterationKeyTypes(t *testing.T) {
	for _, tc := range []struct {
		name, collection, bind, sink string
		want                         bool
	}{
		{"body field entries", "req.body.rows.entries()", "[key, value]", "key", false},
		{"body field keys", "req.body.rows.keys()", "key", "key", false},
		{"form entries", "(await req.formData()).entries()", "[key, value]", "key", true},
		{"form keys", "(await request.formData()).keys()", "key", "key", true},
		{"request URL entries", "new URL(req.url).searchParams.entries()", "[key, value]", "key", true},
		{"query keys", "new URLSearchParams(req.url).keys()", "key", "key", true},
		{"map entries", "new Map(req.body.rows).entries()", "[key, value]", "key", true},
		{"map keys", "new Map(req.body.rows).keys()", "key", "key", true},
		{"map built from object entries", "new Map(Object.entries(req.body)).keys()", "key", "key", true},
		{"object entries index", "Object.entries(req.body).entries()", "[key, value]", "key", false},
		{"object keys index", "Object.keys(req.body).keys()", "key", "key", false},
		{"object values entry", "Object.values(req.body).entries()", "[key, value]", "value", true},
		{"filter index", "req.body.rows.filter(isReady).entries()", "[key, value]", "key", false},
		{"slice index", "req.body.rows.slice(1).keys()", "key", "key", false},
		{"split index", "req.body.text.split(',').keys()", "key", "key", false},
		{"split entry", "req.body.text.split(',').entries()", "[key, value]", "value", true},
		{"literal index", "[req.body.text].entries()", "[key, value]", "key", false},
		{"literal entry", "[req.body.text].entries()", "[key, value]", "value", true},
		{"array of entry", "Array.of(req.body.text).entries()", "[key, value]", "value", true},
		{"sequence result", "(inspect(), req.body.rows).keys()", "key", "key", false},
		{"body field or an empty list", "(req.body.rows ?? []).entries()", "[key, value]", "key", false},
		{"choice between arrays", "(ready ? Object.values(req.body) : []).entries()", "[key, value]", "key", false},
		{"fixed map", "new Map([['a', 'b']]).keys()", "key", "key", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "app.post('/items', async (req, request) => {\nfor (const " + tc.bind +
				" of " + tc.collection + ") {\nfetch(" + tc.sink + ");\n}\n});\n"
			var want []string
			if tc.want {
				want = []string{"TAINT-006:3"}
			}
			if got := jsReviewSites(source); !slices.Equal(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}

func TestJavaScriptIterationGrammarParity(t *testing.T) {
	// The ordinary statement extractor is a separate pass. Pin both outcomes
	// where it skips an expression or misses a definite overwrite.
	iterationOnly := map[string]string{
		"if condition": "TAINT-004:3", "while condition": "TAINT-004:3", "do condition": "TAINT-004:3",
		"for condition": "TAINT-004:3", "for initializer": "TAINT-004:3",
		"for declaration initializer": "TAINT-004:3", "for increment": "TAINT-004:3",
		"for in iterable": "TAINT-004:3", "for of iterable": "TAINT-004:3",
		"switch value": "TAINT-004:3", "switch case value": "TAINT-004:3",
		"optional member call": "TAINT-004:3", "optional call": "TAINT-006:3",
		"class extends": "TAINT-004:3", "class static field": "TAINT-006:3",
		"class static block": "TAINT-006:3", "class computed method": "TAINT-004:3",
		"destructuring default": "TAINT-006:3", "destructuring computed key": "TAINT-004:3",
	}
	directOnly := map[string]string{
		"assignment in while condition": "TAINT-006:5", "assignment in for initializer": "TAINT-006:5",
		"assignment in sequence": "TAINT-006:5", "assignment in call argument": "TAINT-006:5",
		"assignment in array": "TAINT-006:5", "assignment in object": "TAINT-006:5",
		"assignment in class static field": "TAINT-006:5", "assignment in static block": "TAINT-006:5",
	}
	for _, tc := range []struct {
		name, body string
	}{
		{"if condition", "if (fs.readFileSync(value)) use(value);"},
		{"while condition", "while (fs.readFileSync(value)) break;"},
		{"do condition", "do use(value); while (fs.readFileSync(value));"},
		{"for condition", "for (; fs.readFileSync(value);) break;"},
		{"for initializer", "for (fs.readFileSync(value); ready;) break;"},
		{"for declaration initializer", "for (let seen = fs.readFileSync(value); ready;) break;"},
		{"for increment", "for (; ready; fs.readFileSync(value)) use(value);"},
		{"for in iterable", "for (const key in fs.readdirSync(value)) use(key);"},
		{"for of iterable", "for (const name of fs.readdirSync(value)) use(name);"},
		{"switch value", "switch (fs.readFileSync(value)) { case true: break; }"},
		{"switch case value", "switch (ready) { case fs.readFileSync(value): break; }"},
		{"ternary condition", "fs.readFileSync(value) ? found() : missing();"},
		{"ternary value", "const result = ready ? fs.readFileSync(value) : false;"},
		{"ternary in call", "use(fs.readFileSync(value) ? found() : missing());"},
		{"short circuit", "ready && fs.readFileSync(value);"},
		{"nullish", "fallback ?? fs.readFileSync(value);"},
		{"sequence", "use(value), fetch(value);"},
		{"return", "return fetch(value);"},
		{"throw", "throw new Error(fs.readFileSync(value));"},
		{"yield", "yield fetch(value);"},
		{"yield delegation", "yield* [fetch(value)];"},
		{"await", "await fetch(value);"},
		{"template call", "const message = `result: ${fs.readFileSync(value)}`;"},
		{"tagged template", "const message = tag`result: ${fs.readFileSync(value)}`;"},
		{"array", "const results = [fetch(value), ...[]];"},
		{"array spread", "const results = [...fetch(value)];"},
		{"object", "const result = { response: fetch(value), ...{} };"},
		{"object spread", "const result = { ...fetch(value) };"},
		{"object computed key", "const result = { [fs.readFileSync(value)]: true };"},
		{"object computed method", "const result = { [fs.readFileSync(value)]() {} };"},
		{"optional member call", "fs?.readFileSync(value);"},
		{"optional call", "fetch?.(value);"},
		{"optional subscript", "store?.[fs.readFileSync(value)];"},
		{"constructor argument", "new Error(fs.readFileSync(value));"},
		{"dynamic import argument", "await import(fs.readFileSync(value));"},
		{"unary", "void fetch(value);"},
		{"binary", "fetch(value) + 1;"},
		{"subscript", "store[fs.readFileSync(value)];"},
		{"jsx attribute", "const result = <Item response={fetch(value)} />;"},
		{"jsx child", "const result = <Item>{fetch(value)}</Item>;"},
		{"spread argument", "use(...[fetch(value)]);"},
		{"class extends", "class Item extends makeClass(fs.readFileSync(value)) {}"},
		{"class static field", "class Item { static result = fetch(value); }"},
		{"class static block", "class Item { static { fetch(value); } }"},
		{"class instance field", "class Item { result = fetch(value); }"},
		{"class computed method", "class Item { [fs.readFileSync(value)]() {} }"},
		{"label", "item: fetch(value);"},
		{"with object", "with (fs.readFileSync(value)) use();"},
		{"try and finally", "try { inspect(); } finally { fetch(value); }"},
		{"assignment in ternary branch", "let target = value;\nready ? (target = 'fixed') : inspect();\nfetch(target);"},
		{"assignment in while condition", "let target = value;\nwhile ((target = 'fixed')) break;\nfetch(target);"},
		{"assignment in for initializer", "let target = value;\nfor (target = 'fixed'; ready;) break;\nfetch(target);"},
		{"assignment in sequence", "let target = value;\ninspect(), (target = 'fixed');\nfetch(target);"},
		{"assignment in call argument", "let target = value;\ninspect(target = 'fixed');\nfetch(target);"},
		{"assignment in array", "let target = value;\ninspect([target = 'fixed']);\nfetch(target);"},
		{"assignment in object", "let target = value;\ninspect({item: target = 'fixed'});\nfetch(target);"},
		{"assignment in class static field", "let target = value;\nclass Item { static item = (target = 'fixed'); }\nfetch(target);"},
		{"assignment in static block", "let target = value;\nclass Item { static { target = 'fixed'; } }\nfetch(target);"},
		{"assignment in optional subscript", "let target = value;\nstore?.[target = 'fixed'];\nfetch(target);"},
		{"destructuring default", "const { item = fetch(value) } = options;"},
		{"destructuring computed key", "const { [fs.readFileSync(value)]: item } = options;"},
		{"callback default", "[undefined].forEach((item = fetch(value)) => consume(item));"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := "app.post('/items', function* (req) {\n"
			if !strings.HasPrefix(tc.body, "yield") {
				prefix = "app.post('/items', async (req) => {\n"
			}
			direct := jsReviewSites(prefix + "const value = req.body.value;\n" + tc.body + "\n\n});\n")
			loop := jsReviewSites(prefix + "for (const value of req.body.values) {\n" + tc.body + "\n}\n});\n")
			var wantDirect, wantLoop []string
			switch {
			case iterationOnly[tc.name] != "":
				wantLoop = []string{iterationOnly[tc.name]}
			case directOnly[tc.name] != "":
				wantDirect = []string{directOnly[tc.name]}
			case tc.name != "class instance field":
				wantDirect, wantLoop = direct, direct
				if len(direct) == 0 {
					t.Fatal("expected a direct finding for comparison")
				}
			}
			if !slices.Equal(loop, wantLoop) || !slices.Equal(direct, wantDirect) {
				t.Fatalf("direct %v, want %v. Iteration %v, want %v", direct, wantDirect, loop, wantLoop)
			}
		})
	}
}

func TestJavaScriptIterationExpressionWrites(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"new value in a call argument", "let target = 'fixed';\nuse(target = value);", true},
		{"fixed value in a call argument", "let target = value;\nuse(target = 'fixed');", false},
		{"fixed value in a template substitution", "let target = value;\nuse(`value: ${target = 'fixed'}`);", false},
		{"new value in an array element", "let target = 'fixed';\nuse([target = value]);", true},
		{"new value in an object property", "let target = 'fixed';\nuse({label: target = value});", true},
		{"numeric update", "let target = value;\ntarget++;", false},
		{"weak ternary write", "let target = value;\nready ? (target = 'fixed') : use();", true},
		{"weak optional subscript write", "let target = value;\nstore?.[target = 'fixed'];", true},
		{"weak optional call write", "let target = value;\nuse?.(target = 'fixed');", true},
		{"unconditional if condition write", "let target = value;\nif ((target = 'fixed')) use();", false},
		{"unconditional for initializer write", "let target = value;\nfor (target = 'fixed'; ready;) use();", false},
		{"unconditional switch value write", "let target = value;\nswitch ((target = 'fixed')) { case 'local': break; }", false},
		{"weak switch case write", "let target = value;\nswitch (mode) { case 'other': break; case (target = 'fixed'): break; }", true},
		{"weak write in logical assignment RHS", "let target = value;\nlet name;\nname ||= (target = 'fixed');", true},
		{"logical assignment supplies new value", "let target = 'fixed';\ntarget ||= value;", true},
		{"logical assignment retains old value", "let target = value;\ntarget &&= 'fixed';", true},
		{"destructuring write", "let target = 'fixed';\n({item: target} = value);", true},
		{"static block var stays in the block", "let target = value;\nclass Item { static { var target = 'fixed'; } }", true},
		{"deferred instance field", "let target = value;\nclass Item { field = (target = 'fixed'); }", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "app.post('/items', (req) => {\nfor (const value of req.body.values) {\n" +
				tc.body + "\nfetch(target);\n}\n});\n"
			got := jsReviewSites(source)
			if (len(got) > 0) != tc.want {
				t.Fatalf("got %v, want finding: %t", got, tc.want)
			}
		})
	}
}

func TestJavaScriptIterationHeaderOrder(t *testing.T) {
	source := `app.post('/items', (req) => {
  for (const value of req.body.values) {
    let target = 'fixed';
    for (; ready; fetch(target)) {
      target = value;
    }
    const full = path.resolve(base, value);
    if (fs.readFileSync(full)) use();
    if (!full.startsWith(base + path.sep)) continue;
    if (fs.readFileSync(full)) use();
  }
});`
	want := []string{"TAINT-004:8", "TAINT-006:4"}
	if got := jsReviewSites(source); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestJavaScriptIterationConditionFunctions(t *testing.T) {
	source := `app.post('/items', (req) => {
  for (const value of req.body.values) {
    if (fetch(value).then(reply)) use();
    if (connect(() => fetch(value))) use();
  }
});`
	want := []string{"TAINT-006:3"}
	if got := jsReviewSites(source); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestJavaScriptNestedHeadersAndWritesAreLinear(t *testing.T) {
	testenv.Linear(t, 80, func(n int) func() {
		content := []byte("for (const value of req.body.values) {\n" +
			strings.Repeat("if (fs.readFileSync(value)) {\n", n) +
			"let target; use(" + strings.Repeat("target = ", n) + "value);\n" +
			strings.Repeat("}\n", n) + "}\n")
		tree := SyntaxTree("route.js", lexctx.LangJavaScript, content)
		if tree == nil {
			t.Fatal("expected a JavaScript tree")
		}
		regions := lexctx.Classify(lexctx.LangJavaScript, content)
		return func() {
			units := jsIterationUnits(tree, content, regions)
			if len(units) != 1 || len(units[0].stmts) < 2*n {
				t.Fatalf("missing statements in %d units", len(units))
			}
		}
	})
}

func TestJavaScriptIterationConditionSites(t *testing.T) {
	for _, body := range []string{
		"if (fs.readFileSync(value)) use();",
		"while (fs.readFileSync(value)) break;",
		"do use(); while (fs.readFileSync(value));",
		"for (; fs.readFileSync(value);) break;",
		"switch (fs.readFileSync(value)) { case true: break; }",
		"fs.readFileSync(value) ? found() : missing();",
	} {
		t.Run(body, func(t *testing.T) {
			for _, wrappers := range [][2]string{
				{"for (const value of req.body.values) {", "}"},
				{"req.body.values.forEach(value => {", "});"},
				{"req.body.values.map(function (value) {", "});"},
			} {
				source := "app.post('/items', (req) => {\n" + wrappers[0] + "\n" + body + "\n" + wrappers[1] + "\n});\n"
				if got := jsReviewSites(source); !slices.Equal(got, []string{"TAINT-004:3"}) {
					t.Errorf("%s got %v, want TAINT-004 on line 3", wrappers[0], got)
				}
			}
		})
	}
}

func TestJavaScriptIterationSplitOfLocalConfiguration(t *testing.T) {
	for _, input := range []string{"process.env.SEARCH_PATH", "process.argv[2]"} {
		t.Run(input, func(t *testing.T) {
			source := "const folders = (" + input + " ?? '').split(';').filter(Boolean);\n" +
				"for (const folder of folders) fs.readFileSync(path.join(folder, 'settings.json'));\n"
			if got := jsReviewSites(source); len(got) != 0 {
				t.Fatalf("got %v, want no findings", got)
			}
		})
	}
}

func TestJavaScriptIterationLiteralOfLocalConfiguration(t *testing.T) {
	for _, input := range []string{"process.argv[2]", "process.env.FILE_PATH"} {
		t.Run(input, func(t *testing.T) {
			source := "const plans = [['item', " + input + "]];\n" +
				"for (const [folder, file] of plans) {\n" +
				"  const joined = path.join(root, folder);\n" +
				"  fs.readFileSync(file);\n}\n"
			if got := jsReviewSites(source); len(got) != 0 {
				t.Fatalf("got %v, want no findings", got)
			}
		})
	}
}
