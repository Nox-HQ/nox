package templates

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

// lines returns the lines XSS-001 reports for one template.
func lines(t *testing.T, path, content string) []int {
	t.Helper()
	var out []int
	for _, f := range scanTemplate(templateKind(path), path, []byte(content), "") {
		if f.RuleID != ruleRawOutput {
			t.Fatalf("unexpected rule %s", f.RuleID)
		}
		out = append(out, f.Location.StartLine)
	}
	return out
}

func TestRawTemplateOutput(t *testing.T) {
	cases := []struct {
		name, path, content string
		want                []int
	}{
		// Jinja, Django, Nunjucks
		{"safe filter", "app/templates/note.html", "<p>{{ note.text | safe }}</p>\n", []int{1}},
		{"safe filter without spaces", "app/templates/x.html", "<h1>Hello {{username|safe}},</h1>\n", []int{1}},
		{"safe filter in a .jinja2 file", "views/course.jinja2", "<h2>{{ course.title|safe }}</h2>\n", []int{1}},
		{"a .html outside templates/ with a block tag", "web/page.html", "{% extends 'base.html' %}\n<p>{{ q|safe }}</p>\n", []int{2}},
		{"autoescape off on one line", "templates/i.html",
			"<b>{% autoescape false %}{{search}}{% endautoescape %}</b>\n<p>{{ other }}</p>\n", []int{1}},
		{"autoescape off across lines", "templates/i.html",
			"{% autoescape off %}\n<p>{{ a }}</p>\n<p>{{ b|e }}</p>\n{% endautoescape %}\n<p>{{ c }}</p>\n", []int{2}},
		{"escaped output", "templates/x.html", "<p>{{ note.text }}</p>\n", nil},
		{"safe then escape", "templates/x.html", "<p>{{ note.text|safe|escape }}</p>\n", nil},
		{"a string literal", "templates/x.html", "<p>{{ '<br>'|safe }}</p>\n", nil},
		{"a Django form", "templates/x.html", "{{ form|safe }}\n{{ form.username|safe }}\n", nil},
		{"field help text", "templates/x.html", "<div>{{ field.help_text|safe }}</div>\n", nil},
		{"the CSRF token", "templates/x.html", "const t = \"{{ csrf_token|safe }}\";\n", nil},
		{"inside a template comment", "templates/x.html", "{# {{ q|safe }} #}\n<p>{{ q }}</p>\n", nil},
		{"an Angular template's pipe", "src/app/list.component.html", "<li>{{ item.name | safe }}</li>\n", nil},
		// EJS
		{"EJS raw output", "views/search.ejs", "<h2>Results for: <%- in_query %></h2>\n", []int{1}},
		{"EJS raw output without spaces", "views/p.ejs", "<td><%-product.name%></td>\n", []int{1}},
		{"EJS escaped output", "views/p.ejs", "<td><%= product.name %></td>\n", nil},
		{"EJS layout body", "views/layout.ejs", "<main><%- body %></main>\n<%-body%>\n", nil},
		{"EJS loop counter", "views/s.ejs",
			"<% for (var i = 0; i < products.length; i++) { %>\n<td><%- i + 1 %></td>\n<td><%- i %></td>\n<td><%- 42 %></td>\n<% } %>\n", nil},
		{"EJS counter name not declared as a counter", "views/s.ejs", "<td><%- i + 1 %></td>\n", []int{1}},
		{"EJS value plus a number", "views/s.ejs",
			"<% for (var i = 0; i < p.length; i++) { %>\n<td><%- p[i].name + 1 %></td>\n<% } %>\n", []int{2}},
		{"EJS include", "views/p.ejs", "<%- include('header', { title: t }) %>\n<%- include partials/nav %>\n", nil},
		// JSF, Struts, JSP
		{"JSF escape false", "web/messages.xhtml", "<h:outputText value=\"#{m.body}\" escape=\"false\"/>\n", []int{1}},
		{"Struts escape false", "WEB-INF/list.jsp", "<td><s:property value=\"name\" escape=\"false\"/></td>\n", []int{1}},
		{"JSP expression of a request parameter", "WEB-INF/list.jsp",
			"query: <%= request.getParameter(\"searchQuery\") %>\n", []int{1}},
		{"JSP request value naming an import", "dfi/includable.jsp",
			"<c:import url=\"<%=request.getParameter(\\\"template\\\")%>\" />\n<jsp:include page=\"<%= request.getParameter(\\\"p\\\") %>\"/>\n", nil},
		{"JSP request value after an import on the same line", "x.jsp",
			"<c:import url=\"a.jsp\"/> <%= request.getParameter(\\\"q\\\") %>\n", []int{1}},
		{"JSF escaped output", "web/messages.xhtml", "<h:outputText value=\"#{m.body}\"/>\n", nil},
		// Thymeleaf, Angular: attributes that print without escaping
		{"Thymeleaf th:utext of a model value", "src/main/resources/templates/p.html",
			"<p th:utext=\"${product.description}\">Description</p>\n", []int{1}},
		{"two th:utext on one line", "templates/t.html",
			"<td th:utext=\"${a.body}\"></td><td th:utext=\"${b.body}\"></td>\n", []int{1, 1}},
		{"th:utext of a message key", "templates/t.html",
			"<span th:utext=\"#{header.logout}\"></span>\n<span th:utext=\"#{${field.friendlyName}}\"></span>\n", nil},
		{"th:utext of a message lookup", "templates/t.html",
			"<span th:utext=\"${#messages.msgOrNull(section.key)}\"></span>\n", nil},
		{"th:text is escaped", "templates/t.html", "<p th:text=\"${product.description}\"></p>\n", nil},
		{"single-quoted th:utext", "templates/t.html", "<p th:utext='${product.description}'></p>\n", []int{1}},
		{"th:utext of a string literal", "templates/t.html", "<p th:utext=\"${'<br/>'}\"></p>\n", nil},
		// Not a template
		{"a Python file", "app/views.py", "x = '{{ q|safe }}'\n", nil},
	}
	for _, c := range cases {
		if got := lines(t, c.path, c.content); !slices.Equal(got, c.want) {
			t.Errorf("%s: reported lines %v, want %v", c.name, got, c.want)
		}
	}
}

// TestScanArtifacts reads templates from disk through the analyzer's entry
// point.
func TestScanArtifacts(t *testing.T) {
	dir := t.TempDir()
	rel := filepath.Join("templates", "note.html")
	abs := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte("<p>{{ note.text | safe }}</p>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), []discovery.Artifact{{Path: rel, AbsPath: abs}})
	if err != nil {
		t.Fatal(err)
	}
	got := fs.Findings()
	if len(got) != 1 || got[0].RuleID != "XSS-001" || got[0].Metadata["cwe"] != "CWE-79" {
		t.Fatalf("findings = %+v, want one XSS-001 CWE-79", got)
	}
}

// TestAngularBindHTML reads ng-bind-html with the project's scripts: AngularJS
// sanitizes a bound value unless it was marked trusted with $sce.trustAsHtml or
// $sce is switched off.
func TestAngularBindHTML(t *testing.T) {
	const view = "<pre ng-bind-html=\"vm.searchResults\"></pre>\n<span ng-bind-html='vm.user.firstName'></span>\n<b ng-bind-html=\"'<i>x</i>'\"></b>\n"
	cases := []struct {
		name, script string
		want         []int
	}{
		{"value marked trusted", "vm.searchResults = $sce.trustAsHtml(response);\n", []int{1}},
		{"no value marked trusted: sanitized", "vm.searchResults = response;\n", nil},
		{"$sce switched off", "$sceProvider.enabled(false);\n", []int{1, 2}},
		{"trustAs with the HTML context", "vm.searchResults = $sce.trustAs($sce.HTML, response);\n", []int{1}},
		{"trustAs with the 'html' string", "vm.searchResults = $sce.trustAs('html', response);\n", []int{1}},
		{"trusted value as an object key", "vm.user = { firstName: $sce.trustAsHtml(r.first) };\n", []int{2}},
		{"trustAs of another context", "vm.searchResults = $sce.trustAs($sce.URL, response);\n", nil},
	}
	for _, c := range cases {
		dir := t.TempDir()
		write := func(rel, body string) discovery.Artifact {
			abs := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(abs, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			return discovery.Artifact{Path: rel, AbsPath: abs}
		}
		arts := []discovery.Artifact{write("app/search.html", view), write("app/search.controller.js", c.script)}
		fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
		if err != nil {
			t.Fatal(err)
		}
		var got []int
		for _, f := range fs.Findings() {
			got = append(got, f.Location.StartLine)
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: reported lines %v, want %v", c.name, got, c.want)
		}
	}
}

// TestAngularBindHTMLFilterAndScripts covers a filter that returns a trusted
// value (the binding names the filter) and the script extensions read.
func TestAngularBindHTMLFilterAndScripts(t *testing.T) {
	cases := []struct {
		name, view, scriptPath, script string
		want                           []int
	}{
		{"filter returning a trusted value", "<p ng-bind-html=\"post.body | unsafe\"></p>\n", "app/filters.js",
			"app.filter('unsafe', function($sce) { return function(v) { return $sce.trustAsHtml(v); }; });\n", []int{1}},
		{"filter that returns no trusted value", "<p ng-bind-html=\"post.body | linky\"></p>\n", "app/filters.js",
			"app.filter('linky', function($sce) { return function(v) { return $sce.getTrustedHtml(v); }; });\n", nil},
		{"two filters in one file, only the other returns trusted", "<p ng-bind-html=\"post.body | linky\"></p>\n", "app/filters.js",
			"app.filter('unsafe', function($sce) { return function(v) { return $sce.trustAsHtml(v); }; });\napp.filter('linky', function() { return function(v) { return v; }; });\n", nil},
		{"filter returning a trusted URL, not HTML", "<p ng-bind-html=\"post.body | src\"></p>\n", "app/filters.js",
			"app.filter('src', function($sce) { return function(v) { return $sce.trustAs($sce.URL, v); }; });\n", nil},
		{"an ES module script", "<p ng-bind-html=\"vm.html\"></p>\n", "app/ctrl.mjs", "vm.html = $sce.trustAsHtml(x);\n", []int{1}},
		{"a TSX script", "<p ng-bind-html=\"vm.html\"></p>\n", "app/ctrl.tsx", "vm.html = $sce.trustAsHtml(x);\n", []int{1}},
	}
	for _, c := range cases {
		dir := t.TempDir()
		var arts []discovery.Artifact
		for rel, body := range map[string]string{"app/v.html": c.view, c.scriptPath: c.script} {
			abs := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(abs, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			arts = append(arts, discovery.Artifact{Path: rel, AbsPath: abs})
		}
		fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
		if err != nil {
			t.Fatal(err)
		}
		var got []int
		for _, f := range fs.Findings() {
			got = append(got, f.Location.StartLine)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: reported lines %v, want %v", c.name, got, c.want)
		}
	}
}

// writeTree writes files under a temp dir and returns them as artifacts, in
// path order so findings come back in a stable order.
func writeTree(t *testing.T, files map[string]string) []discovery.Artifact {
	t.Helper()
	dir := t.TempDir()
	paths := make([]string, 0, len(files))
	for rel := range files {
		paths = append(paths, rel)
	}
	slices.Sort(paths)
	var arts []discovery.Artifact
	for _, rel := range paths {
		abs := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(files[rel]), 0o600); err != nil {
			t.Fatal(err)
		}
		arts = append(arts, discovery.Artifact{Path: rel, AbsPath: abs})
	}
	return arts
}

func TestApplicationAutoescapeOff(t *testing.T) {
	view := "{% extends 'base.html' %}\n" +
		"<h2>{{ course.title }}</h2>\n" + // 2: raw when the app switched escaping off
		"<a href=\"/c/{{ course.id }}\">x</a>\n" + // 3: an id cannot carry markup
		"<input name=\"t\" value=\"{{ csrf_token() }}\">\n" + // 4: framework token
		"<span>{{ review.date.date().isoformat() }}</span>\n" + // 5: a date
		"<p>{{ student.name | e }}</p>\n" + // 6: escaped explicitly
		"<p>{{ total | int }}</p>\n" + // 7: a number filter
		"<p>{{ \"literal\" }}</p>\n" + // 8: a literal
		"<title>{{ self.title() }}</title>\n" // 9: the template's own block
	textView := "Dear {{ user.name }},\nyour order shipped.\n" // not HTML

	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"aiohttp_jinja2 setup with autoescape=False", map[string]string{
			"app.py":                     "setup_jinja(app, loader=PackageLoader('sqli', 'templates'),\n    autoescape=False)\n",
			"sqli/templates/c.jinja2":    view,
			"sqli/templates/mail.jinja2": textView,
		}, []string{"sqli/templates/c.jinja2:2"}},
		{"Flask jinja_env.autoescape = False", map[string]string{
			"app.py":           "app.jinja_env.autoescape = False\n",
			"templates/c.html": view,
		}, []string{"templates/c.html:2"}},
		{"swig setDefaults autoescape: false", map[string]string{
			"server.js":        "swig.setDefaults({\n  // off\n  autoescape: false\n});\n",
			"app/views/c.html": view,
		}, []string{"app/views/c.html:2"}},
		{"nunjucks configure autoescape: false", map[string]string{
			"server.ts":        "nunjucks.configure('views', { autoescape: false, express: app });\n",
			"views/c.njk.html": view,
		}, []string{"views/c.njk.html:2"}},
		{"escaping left on", map[string]string{
			"app.py":           "env = Environment(loader=loader, autoescape=True)\n",
			"templates/c.html": view,
		}, nil},
		{"autoescape=False only in a comment", map[string]string{
			"app.py":           "# set autoescape=False to reproduce the bug\nenv = Environment(autoescape=True)\n",
			"templates/c.html": view,
		}, nil},
		{"commented-out swig option", map[string]string{
			"server.js":        "swig.setDefaults({\n  autoescape: true\n  /* autoescape: false */\n});\n",
			"app/views/c.html": view,
		}, nil},
		{"autoescape off in a test file", map[string]string{
			"tests/test_render.py": "env = Environment(autoescape=False)\n",
			"templates/c.html":     view,
		}, nil},
		{"an AngularJS view is not a Jinja template", map[string]string{
			"server.js":         "swig.setDefaults({ autoescape: false });\n",
			"public/app/v.html": "<h2>{{ vm.title }}</h2>\n",
		}, nil},
	}
	for _, c := range cases {
		fs, err := NewAnalyzer().ScanArtifacts(context.Background(), writeTree(t, c.files))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range fs.Findings() {
			got = append(got, f.Location.FilePath+":"+strconv.Itoa(f.Location.StartLine))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.want)
		}
	}
}
