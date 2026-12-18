package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// append, printf and format write to the response only on a writer the
// response hands out: inline `resp.getWriter().format(...)`, or a local
// assigned from getWriter(). Keyed on the method alone they would name
// StringBuilder.append and String.format, so the clean cases pin those silent.
func TestJavaResponseWriterSinks(t *testing.T) {
	const head = `class X {
	void render(HttpServletRequest request, HttpServletResponse resp) throws Exception {
		String p = request.getParameter("p");
`
	const tail = `
	}
}`
	vulnerable := map[string]string{
		"inline append":           `resp.getWriter().append(p);`,
		"inline printf format":    `resp.getWriter().printf(p, "a");`,
		"inline format locale":    `resp.getWriter().format(java.util.Locale.US, p, "a");`,
		"inline format argument":  "Object[] obj = {\"a\", p};\n\t\tresp.getWriter().printf(\"%s %s\", obj);",
		"local writer format":     "java.io.PrintWriter out = resp.getWriter();\n\t\tout.format(\"<p>%s</p>\", p);",
		"var writer append chain": "var w = resp.getWriter();\n\t\tw.append(\"<p>\").append(p);",
	}
	for name, body := range vulnerable {
		t.Run(name, func(t *testing.T) {
			flows := analyzeJavaFile(t, head+"\t\t"+body+tail)
			if !hasRule(flows, "TAINT-003") {
				t.Errorf("want TAINT-003; got %v", ruleIDs(flows))
			}
		})
	}
	clean := map[string]string{
		"StringBuilder append":      "StringBuilder sb = new StringBuilder();\n\t\tsb.append(p);",
		"String format":             `String s = String.format("x %s", p);`,
		"StringWriter append":       "java.io.StringWriter sw = new java.io.StringWriter();\n\t\tsw.append(p);",
		"Formatter format":          "java.util.Formatter f = new java.util.Formatter();\n\t\tf.format(\"%s\", p);",
		"ESAPI encodeForHTML":       `resp.getWriter().print(org.owasp.esapi.ESAPI.encoder().encodeForHTML(p));`,
		"Commons Lang escapeHtml":   `resp.getWriter().print(org.apache.commons.lang.StringEscapeUtils.escapeHtml(p));`,
		"OWASP Encode content":      `resp.getWriter().print(org.owasp.encoder.Encode.forHtmlContent(p));`,
		"OWASP Encode attribute":    `resp.getWriter().print(Encode.forHtmlAttribute(p));`,
		"jsoup clean":               `resp.getWriter().print(Jsoup.clean(p, Safelist.basic()));`,
		"escaped then format":       "String e = StringEscapeUtils.escapeHtml(p);\n\t\tresp.getWriter().format(\"%s\", e);",
		"constant to writer append": `resp.getWriter().append("<p>static</p>");`,
	}
	for name, body := range clean {
		t.Run("clean "+name, func(t *testing.T) {
			flows := analyzeJavaFile(t, head+"\t\t"+body+tail)
			if hasRule(flows, "TAINT-003") {
				t.Errorf("want no TAINT-003; got %v", ruleIDs(flows))
			}
		})
	}
}

// TestJavaWriteIsXSSOnlyOnTheResponse: write is a reflected-XSS sink on a
// writer or stream the response handed out, and on no other receiver. Read by
// method name alone it reported every audit-log, file and stream write of a
// request value as XSS.
func TestJavaWriteIsXSSOnlyOnTheResponse(t *testing.T) {
	head := "class A {\n  void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n    String p = request.getParameter(\"q\");\n"
	tail := "  }\n}\n"
	for name, body := range map[string]string{
		"local from getWriter":       "    PrintWriter out = response.getWriter();\n    out.write(p);\n",
		"local from getOutputStream": "    ServletOutputStream sos = response.getOutputStream();\n    sos.write(p.getBytes());\n",
		"inline getWriter":           "    response.getWriter().write(p);\n",
		"inline getOutputStream":     "    response.getOutputStream().write(p.getBytes());\n",
	} {
		if got := analyzeRuleIDs(t, "A.java", lexctx.LangJava, head+body+tail); !slices.Contains(got, "TAINT-003") {
			t.Errorf("%s: XSS not reported (got %v)", name, got)
		}
	}
	for name, body := range map[string]string{
		"audit log":   "    audit.write(actor, \"SEARCH\", p);\n",
		"file writer": "    FileWriter w = new FileWriter(\"/var/report.txt\");\n    w.write(p);\n",
	} {
		if got := analyzeRuleIDs(t, "A.java", lexctx.LangJava, head+body+tail); slices.Contains(got, "TAINT-003") {
			t.Errorf("%s: reported as XSS (got %v)", name, got)
		}
	}
}
