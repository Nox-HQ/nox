package templates

import (
	"slices"
	"strings"
	"testing"
)

// codeLines returns the lines XSS-002 reports for one source file.
func codeLines(path, content string) []int {
	var out []int
	for _, f := range scanCodeHTML(path, []byte(content)) {
		out = append(out, f.Location.StartLine)
	}
	return out
}

func TestCodeHTML(t *testing.T) {
	cases := []struct {
		name, path, src string
		want            []int
	}{
		// Server responses.
		{"express send of a template", "src/app.ts",
			"res.type(\"html\").send(`<div class=\"w\">${vendor.name}</div>`);\n", []int{1}},
		{"assigned, then sent", "src/app.ts",
			"const banner = `<div>Welcome, ${referral}</div>`;\nlog(1);\nres.send(banner);\n", []int{3}},
		{"multi-line ternary, then sent", "src/app.ts",
			"const banner = referral\n  ? `<div>Hi ${referral}</div>`\n  : `<div>Hi</div>`;\nres.type(\"html\").send(banner);\n", []int{4}},
		{"NextResponse of built html", "src/app/api/c/route.ts",
			"const html = `<html><body><h1>${cert.title}</h1></body></html>`;\nreturn new NextResponse(html, { headers: { \"content-type\": \"text/html\" } });\n", []int{2}},
		{"Java concatenation returned as body", "src/main/java/a/C.java",
			"String html = \"<html><body><h1>Slip</h1>\" + memo + \"</body></html>\";\nreturn ResponseEntity.ok().body(html);\n", []int{2}},
		{"Java concatenation on a continuation line", "src/main/java/a/C.java",
			"String page = \"<html><body>\"\n    + (note == null ? \"\" : \"<p>Note: \" + note + \"</p>\")\n    + \"</body></html>\";\nresponse.getWriter().write(page);\n", []int{4}},
		{"Vaadin innerHTML property", "src/main/java/a/V.java",
			"summary.getElement().setProperty(\"innerHTML\", view.description());\n", []int{1}},
		{"Python f-string to HTMLResponse", "app/main.py",
			"content = f\"<h1>Hello, {name}!</h1>\"\nreturn HTMLResponse(content)\n", []int{2}},
		{"Python wfile.write of formatted text", "app/server.py",
			"self.send_header(\"Content-type\", \"text/html\")\nself.wfile.write(bytes(\"Hello %s\" % username, \"utf-8\"))\n", []int{2}},
		{"wfile.write in a handler that never says HTML", "app/proxy.py",
			"self.wfile.write(bytes(f\"No backend found for {host}\\n\", 'utf-8'))\n", nil},
		{"an integration-test package", "ci/src/certbot_integration_tests/utils/h.py",
			"self.send_header('Content-type', 'text/html')\nself.wfile.write(bytes(f\"<p>{host}</p>\", 'utf-8'))\n", nil},
		{"a Go format verb is not Python's % operator", "web/explorer.go",
			"fmt.Fprintf(w, `<a href=\"%v\">%v</a>`, \"/fs/\", \"/fs/\")\n", nil},
		{"Python % with no space", "app/v.py", "return HttpResponse(\"<b>%s</b>\"%name)\n", []int{1}},
		{"C# interpolated string", "Web/C.cs", "Response.Write($\"<p>{comment.Body}</p>\");\n", []int{1}},
		{"Go Fprintf to the response", "web/h.go",
			"fmt.Fprintf(w, \"<h1>Hello %s</h1>\", name)\n", []int{1}},
		{"C# Content with text/html", "Web/C.cs",
			"return Content(\"<p>\" + comment.Body + \"</p>\", \"text/html\");\n", []int{1}},
		{"Ruby html_safe on interpolated markup", "app/helpers/h.rb",
			"\"<b>#{user.name}</b>\".html_safe\n", []int{1}},

		// DOM sinks.
		{"innerHTML from data", "public/app.js", "el.innerHTML = review.content;\n", []int{1}},
		{"innerHTML += concatenated markup", "public/app.js", "out.innerHTML += \"<span>\" + ports[p] + \"</span>\";\n", []int{1}},
		{"dangerouslySetInnerHTML from data", "src/N.tsx", "<div dangerouslySetInnerHTML={{ __html: message }} />\n", []int{1}},
		{"innerHTML in an inline script", "templates/dom.html", "<script>\ndocument.getElementById('m').innerHTML = message;\n</script>\n", []int{2}},

		// Not reported.
		{"escaped value", "src/app.ts", "res.send(`<div>${escapeHtml(name)}</div>`);\n", nil},
		{"sanitized innerHTML", "public/app.js", "el.innerHTML = DOMPurify.sanitize(html);\n", nil},
		{"literal innerHTML", "public/app.js", "el.innerHTML = '<b>Loading</b>';\n", nil},
		{"cleared innerHTML", "public/app.js", "el.innerHTML = '';\n", nil},
		{"innerHTML rewritten from itself", "public/app.js", "el.innerHTML = el.innerHTML.replace(/a/g, 'b');\n", nil},
		{"a function assigned to outerHTML", "public/app.js", "jQuery.fn.outerHTML = function() {\n", nil},
		{"an id cannot carry markup", "src/app.ts", "res.send(`<div data-id=\"${user.id}\"></div>`);\n", nil},
		{"markup built but never sent", "src/app.ts", "const row = `<td>${user.name}</td>`;\nrows.push(row);\n", nil},
		{"a different value is sent", "src/app.ts", "const row = `<td>${user.name}</td>`;\nres.send(other);\n", nil},
		{"innerHTML from a count", "public/app.js", "badge.innerHTML = item.count;\n", nil},
		{"a choice between two literals", "public/app.js", "toggle.innerHTML = dark ? '☀️' : '🌙';\n", nil},
		{"a number", "public/app.js", "price.innerHTML = 2999.99;\n", nil},
		{"a price", "public/app.js", "total.innerHTML = '$' + item.price;\n", nil},
		{"markup copied from another element", "public/app.js", "a.innerHTML = document.getElementById(id).innerHTML;\n", nil},
		{"camelCase counts and ids", "src/app.ts", "res.send(`<div>${unreadCount} unread for ${app.externalId}</div>`);\n", nil},
		{"a value named sanitized", "src/R.tsx", "return <div dangerouslySetInnerHTML={{ __html: clean }} />;\n", nil},
		{"a minified library", "static/js/app.js", "el.innerHTML = label;\n" + strings.Repeat("x", 1200) + "\n", nil},
		{"a Python block is not a continued statement", "app/views.py",
			"if ok:\n    return HttpResponse(f\"<p>{name}</p>\")\n", []int{2}},
		{"Java value escaped on the line before", "src/main/java/a/C.java",
			"String msg = StringEscapeUtils.escapeHtml4(raw);\nresponse.getWriter().println(\"<div>\" + msg + \"</div>\");\n", nil},
		{"C# value encoded on the line before", "Web/C.cs",
			"var safe2 = HttpUtility.HtmlEncode(name);\nResponse.Write(\"<h1>Hello \" + safe2 + \"</h1>\");\n", nil},
		{"reassigned raw after escaping is still raw", "src/main/java/a/C.java",
			"String msg = escapeHtml(raw);\nmsg = raw;\nresponse.getWriter().println(\"<div>\" + msg + \"</div>\");\n", []int{3}},
		{"a value named safe", "Web/C.cs", "Response.Write(\"<h1>Hello \" + safe + \"</h1>\");\n", nil},
		{"template source is template injection, not XSS-002", "app/v.py",
			"return render_template_string(\"<h1>Hello \" + name + \"</h1>\")\n", nil},
		{"DOM value sanitized the line before", "public/app.js",
			"const html = DOMPurify.sanitize(raw);\nel.innerHTML = html;\n", nil},
		{"a repr is not markup", "app/models.py", "return \"<User {0}>\".format(self.username)\n", nil},
		{"text sent without markup", "src/app.ts", "res.send(`Hello ${name}`);\n", nil},
		{"test file", "src/app.test.ts", "res.send(`<div>${name}</div>`);\n", nil},
		{"vendored library", "public/plugins/flot/labels.js", "el.innerHTML = label;\n", nil},
		{"a hashed build chunk", "frontend/copilot-DaciUyLO.js", "el.innerHTML = label;\n", nil},
		{"commented out", "src/app.ts", "// res.send(`<div>${name}</div>`);\n", nil},
	}
	for _, c := range cases {
		if got := codeLines(c.path, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.want)
		}
	}
}
