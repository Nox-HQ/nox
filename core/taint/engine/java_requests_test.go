package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// The address of a request, handed to a method in another file (#1416).
func TestRequestAddressFromAnotherFile(t *testing.T) {
	const (
		controller       = "package a;\n@RestController\npublic class HookController {\n  Poster poster;\n  @PostMapping(\"/test\")\n  public String test(@RequestParam String url) {\n    return poster.post(url);\n  }\n}\n"
		kotlinController = "package a\n@RestController\nclass HookController(private val poster: Poster) {\n  @PostMapping(\"/test\")\n  fun test(@RequestParam url: String): String {\n    return poster.post(url)\n  }\n}\n"
	)
	for name, c := range map[string]struct {
		fields, body string // of a class with post(String url), in Java
		kotlin       bool
		want         bool
	}{
		"exchange":                       {"RestTemplate rest;", "return rest.exchange(url, HttpMethod.POST, null, String.class).getBody();", false, true},
		"exchange, a parameter":          {"Poster(RestTemplate t) { this.t = t; }", "return t.exchange(url, HttpMethod.POST, null, String.class).getBody();", false, true},
		"exchange, a body":               {"RestTemplate rest;", "return rest.exchange(BASE, HttpMethod.POST, new HttpEntity<>(url), String.class).getBody();", false, false},
		"exchange, an entity":            {"RestTemplate rest;", "RequestEntity<Void> e = RequestEntity.get(URI.create(url)).build();\n    return rest.exchange(e, String.class).getBody();", false, true},
		"exchange, body of entity":       {"RestTemplate restTemplate;", "RequestEntity<String> e = RequestEntity.post(BASE).body(url);\n    return restTemplate.exchange(e, String.class).getBody();", false, false},
		"exchange, entity inline":        {"RestTemplate rest;", "return rest.exchange(new RequestEntity<>(url, HttpMethod.POST, BASE), String.class).getBody();", false, true}, // a limit: the body of an entity counts, too
		"made here":                      {"", "var rest = new RestTemplate();\n    return rest.exchange(url, HttpMethod.POST, null, String.class).getBody();", false, true},
		"exchange, made for it":          {"RestTemplate rest;", "return rest.exchange(new RequestEntity<>(null, HttpMethod.GET, URI.create(url)), String.class).getBody();", false, true},
		"exchange, chosen":               {"RestTemplate rest;\n  RestTemplate chosen() { return flag ? rest : backup; }", "return rest.exchange(url, HttpMethod.GET, null, String.class).getBody();", false, true},
		"put in a map, inferred":         {"RestTemplate other() { RestTemplate rest = make(); return rest; }", "var rest = new HashMap<String, String>();\n    rest.put(url, null);", false, false},
		"an exchange of its own":         {"Market rest;", "return rest.exchange(url, a, b, c);", false, false},
		"put":                            {"RestTemplate rest;", "rest.put(url, null);", false, true},
		"put in a map, one in a comment": {"Map<String, String> rest = make(); // RestTemplate rest;", "rest.put(url, null);", false, false},
		"put, by the interface":          {"private final RestOperations restTemplate;", "restTemplate.put(url, null);", false, true},
		"put, by the full name":          {"org.springframework.web.client.RestTemplate rest;", "rest.put(url, null);", false, true},
		"put, no space before":           {"Poster(String s,RestTemplate rest) { }", "rest.put(url, null);", false, true},
		"put, host filled in":            {"RestTemplate rest;", "rest.put(\"https://{host}/hook\", null, url);", false, true},
		"put, between generics":          {"void s(Map<String, List<String>> h, RestTemplate rest, List<String> t) { }", "rest.put(url, null);", false, true},
		"a field, beside a class":        {"RestTemplate rest;\n  static class Other { Map<String, String> rest; }", "rest.put(url, null);", false, true},
		"a map in this method":           {"RestTemplate rest;", "Map<String, String> rest = make();\n    rest.put(url, null);", false, false},
		"the field beside it":            {"RestTemplate rest;", "Map<String, String> rest = make();\n    this.rest.put(url, null);", false, true},
		"a map in a block before":        {"RestTemplate rest;", "if (x) {\n      Map<String, String> rest = make();\n    }\n    rest.put(url, null);", false, true},
		"a parameter of another one":     {"void other(RestTemplate rest) {\n  }", "Map<String, String> rest = make();\n    rest.put(url, null);", false, false},
		"within a lambda":                {"RestTemplate rest;", "run(() -> {\n      rest.put(url, null);\n    });", false, true},
		"nobody knows what":              {"void other(RestTemplate rest) {\n  }", "var rest = make();\n    rest.put(url, null);", false, true},
		"put in a map, by its name":      {"Map<String, String> restTemplate;", "restTemplate.put(url, null);", false, false},
		"put, query filled in":           {"RestTemplate rest;", "rest.put(\"https://a.example.com?id={id}\", null, url);", false, false},
		"put, path filled in":            {"RestTemplate rest;", "rest.put(\"https://a.example.com/{id}\", null, url);", false, false},
		"put, in two classes":            {"Map<String, String> rest;\n  static class Other { RestTemplate rest; }", "rest.put(url, null);", false, false},
		"put in a map":                   {"Map<String, String> rest;", "rest.put(url, null);", false, false},
		"okhttp":                         {"", "Request r = new Request.Builder().url(url).build();\n    return ok.newCall(r).execute().body().string();", false, true},
		"okhttp, lines":                  {"", "Request r = new Request.Builder()\n        .url(url)\n        .get()\n        .build();\n    return ok.newCall(r).execute().body().string();", false, true},
		"okhttp, a builder":              {"", "Request.Builder b = new Request.Builder();\n    b.url(url);\n    return ok.newCall(b.build()).execute().body().string();", false, true},
		"another builder":                {"", "Hook h = new Hook.Builder().url(url).build();\n    return hooks.save(h);", false, false},
		"a connection":                   {"", "URL u = new URL(url);\n    return read(u.openConnection());", false, true},
		"a connection, by URI":           {"", "URI at = URI.create(url);\n    return read(at.toURL().openConnection());", false, true},
		"what a repository returns":      {"", "URL u = hooks.find(url);\n    return read(u.openConnection());", false, false},
		"a client of its own":            {"Client c;", "return c.target(url).request().get(String.class);", false, false},
		"apache fluent":                  {"", "return Request.Get(url).execute().returnContent().asString();", false, true},
		"unirest":                        {"", "return Unirest.get(url).asString().getBody();", false, true},
		"a client for it":                {"", "return WebClient.create(url).get().retrieve().bodyToMono(String.class).block();", false, true},
		"a client built for it":          {"", "return RestClient.builder().baseUrl(url).build().get().retrieve().body(String.class);", false, true},

		"kotlin, exchange":     {"private val rest: RestTemplate", "return rest.exchange(url, HttpMethod.POST, null, String::class.java).body", true, true},
		"kotlin, a body":       {"private val rest: RestTemplate", "return rest.exchange(BASE, HttpMethod.POST, HttpEntity(url), String::class.java).body", true, false},
		"kotlin, getForObject": {"private val rest: RestTemplate", "return rest.getForObject(url, String::class.java)", true, true},
		"kotlin, uri":          {"private val client: WebClient", "return client.post().uri(url).retrieve().bodyToMono(String::class.java).block()", true, true},
		"kotlin, okhttp":       {"", "val r = Request.Builder().url(url).build()\n    return ok.newCall(r).execute().body!!.string()", true, true},
		"kotlin, another one":  {"", "val h = Hook.Builder().url(url).build()\n    return hooks.save(h)", true, false},
		"kotlin, connection":   {"", "val u = URL(url)\n    return read(u.openConnection())", true, true},
	} {
		t.Run(name, func(t *testing.T) {
			lang, ext, from := lexctx.LangJava, ".java", controller
			to := "package a;\npublic class Poster {\n  " + c.fields + "\n  public String post(String url) throws Exception {\n    " + c.body + "\n  }\n}\n"
			if c.kotlin {
				lang, ext, from = lexctx.LangKotlin, ".kt", kotlinController
				to = "package a\nclass Poster(" + c.fields + ") {\n  fun post(url: String): String {\n    " + c.body + "\n  }\n}\n"
			}
			files := []CrossFile{
				{Path: "HookController" + ext, Units: ExtractUnits("HookController"+ext, lang, []byte(from)), Callees: map[string]CalleeRef{"poster.post": {File: "Poster" + ext, Func: "post"}}},
				{Path: "Poster" + ext, Units: ExtractUnits("Poster"+ext, lang, []byte(to))},
			}
			var got []string
			flows := NewStructuralEngine(nil).AnalyzeCrossFile(files)
			for _, f := range flows {
				if f.Sink.RuleID == "TAINT-006" {
					got = append(got, fmt.Sprintf("%s:%d %s", f.FilePath, f.SinkLine, f.Sink.Call))
				}
			}
			if len(got) > 0 != c.want {
				t.Errorf("flows %q, want one: %v\n%s", got, c.want, to)
			}
		})
	}
}

// Thousands of declarations of one name are read in time that grows with their number.
func TestManyClientScopes(t *testing.T) {
	testenv.Linear(t, 1000, func(n int) func() {
		src := []byte("class A {\n  RestTemplate rest;\n" + strings.Repeat("  void a(RestTemplate rest, String url) {\n    rest.put(url, null);\n  }\n", n) + strings.Repeat("  void b(String url) {\n    rest.put(url, null);\n  }\n", n) + "}\n")
		return func() {
			t := aliasTable{names: map[string]string{}, sep: "."}
			t.scopes = bindClients(false, src, t.names)
			for t.line = 1; t.line < 6*n; t.line++ {
				t.lookup("rest", false)
			}
		}
	})
}

// The parameter of a function without braces counts in no other one.
func TestKotlinScopes(t *testing.T) {
	for name, before := range map[string]string{
		"an expression":  "fun size(rest: Map<String, String>) = rest.size",
		"without a body": "abstract fun size(rest: Map<String, String>)",
		"nothing":        "",
		"a body":         "fun size(rest: Map<String, String>) { }",
	} {
		src := "class A(private val rest: RestTemplate) : Base(1) {\n" + before + "\nfun post(url: String) {\nrest.put(url, null)\n}\n}\n"
		names := aliasTable{names: map[string]string{}, sep: ".", line: 4}
		names.scopes = bindClients(true, []byte(src), names.names)
		if kind, ok := names.lookup("rest", false); !ok || kind != "spring_rest_client" {
			t.Errorf("%s: rest is %q", name, kind)
		}
	}
	short := "class A(private val rest: RestTemplate) {\nfun size(rest: Map<String, String>) = rest.size\ninit {\nrest.put(url, null)\n}\n}\n"
	shown := aliasTable{names: map[string]string{}, sep: ".", line: 4}
	shown.scopes = bindClients(true, []byte(short), shown.names)
	if _, ok := shown.lookup("rest", false); !ok {
		t.Error("the parameter hides the field in the init block")
	}
	below := "class A(private val rest: RestTemplate) {\nfun save(rest: MutableMap<String, String?>, url: String) =\nrest.put(url, null)\n}\n"
	shown = aliasTable{names: map[string]string{}, sep: ".", line: 3}
	shown.scopes = bindClients(true, []byte(below), shown.names)
	if _, ok := shown.lookup("rest", false); ok {
		t.Error("the parameter doesn't hide the field in its own function")
	}
	last := "fun post(rest: RestTemplate, url: String) =\nrun {\nrest.put(url, null)\n}\n"
	shown = aliasTable{names: map[string]string{}, sep: ".", line: 3}
	shown.scopes = bindClients(true, []byte(last), shown.names)
	if _, ok := shown.lookup("rest", false); !ok {
		t.Error("the client is lost in the last function of a file")
	}
	beside := "val rest: MutableMap<String, String?> = make()\nfun size(rest: RestTemplate) = 1\nval previous =\nrest.put(url, null)\n"
	shown = aliasTable{names: map[string]string{}, sep: ".", line: 4}
	shown.scopes = bindClients(true, []byte(beside), shown.names)
	if _, ok := shown.lookup("rest", false); ok {
		t.Error("the client of a function counts in the property below it")
	}
	src := "class A(private val rest: Map<String, String>) {\nfun post(rest: RestTemplate, url: String) = run {\nrest.put(url, null)\n}\nfun size() = rest.size\n}\n"
	names := aliasTable{names: map[string]string{}, sep: "."}
	names.scopes = bindClients(true, []byte(src), names.names)
	for line, want := range map[int]bool{3: true, 5: false} {
		names.line = line
		if _, ok := names.lookup("rest", false); ok != want {
			t.Errorf("line %d: rest is a client: %v, want %v", line, ok, want)
		}
	}
}

// Another class or method of the file may give the name of an HTTP client to something else.
func TestJavaClientNameUsedTwice(t *testing.T) {
	const head = "import org.slf4j.Logger;\nimport org.springframework.web.client.RestTemplate;\n\nclass A {\n  RestTemplate client;\n  String get(String u) { return client.getForObject(\"https://api.example.com/\", String.class); }\n}\n\n"
	for name, c := range map[string]struct{ src, rule string }{
		"a logger":  {"class B {\n  Logger client;\n  void f(HttpServletRequest req) {\n    String v = req.getParameter(\"v\");\n    client.info(\"got \" + v);\n  }\n}\n", "TAINT-013"},
		"a process": {"class B {\n  void f(HttpServletRequest req) throws Exception {\n    String v = req.getParameter(\"v\");\n    ProcessBuilder client = new ProcessBuilder();\n    client.command(\"sh\", \"-c\", v);\n  }\n}\n", "TAINT-002"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, before := range []string{"import org.slf4j.Logger;\n\n", head} {
				if got := analyzeRuleIDs(t, "A.java", lexctx.LangJava, before+c.src); !slices.Contains(got, c.rule) {
					t.Errorf("%v, want %s\n%s", got, c.rule, before+c.src)
				}
			}
		})
	}
}

// Of two requests in one statement, the first counts as well.
func TestTwoRequestsInAStatement(t *testing.T) {
	src := "import org.springframework.http.RequestEntity;\nclass A {\n  void a(HttpServletRequest request) {\n    String v = request.getParameter(\"v\");\n    use(RequestEntity.get(v), RequestEntity.get(\"https://a.example/\"));\n  }\n}\n"
	if got := analyzeRuleIDs(t, "A.java", lexctx.LangJava, src); !slices.Contains(got, "TAINT-006") {
		t.Errorf("not reported: %v", got)
	}
}
