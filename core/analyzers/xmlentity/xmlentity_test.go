package xmlentity

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func count(path, src string) int {
	return len(ScanFile(path, lexctx.LangFromPath(path), []byte(src)))
}

func TestUnhardenedJavaFactory(t *testing.T) {
	pos := []struct{ name, src string }{
		{"DOM factory then parse", "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nDocument d = f.newDocumentBuilder().parse(in);\n"},
		{"inline chain", "Document d = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new InputSource(r));\n"},
		{"SAX", "SAXParser p = SAXParserFactory.newInstance().newSAXParser();\np.parse(in, handler);\n"},
		{"StAX", "var f = XMLInputFactory.newInstance();\nvar r = f.createXMLStreamReader(in);\n"},
		{"parse over two lines", "Document d = DocumentBuilderFactory.newInstance().newDocumentBuilder()\n        .parse(new InputSource(new StringReader(xml)));\n"},
		{"XSLT", "TransformerFactory tf = TransformerFactory.newInstance();\nTransformer t = tf.newTransformer(new StreamSource(xsl));\n"},
	}
	for _, c := range pos {
		if got := count("src/main/java/Svc.java", c.src); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
	neg := []struct{ name, src string }{
		{"disallow doctype", "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\nf.newDocumentBuilder().parse(in);\n"},
		{"stax no dtd", "var f = XMLInputFactory.newInstance();\nf.setProperty(XMLInputFactory.SUPPORT_DTD, false);\nf.createXMLStreamReader(in);\n"},
		{"builds a document, parses nothing", "Document d = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();\n"},
		{"factory without any parse", "TransformerFactory tf = TransformerFactory.newInstance();\nTransformer t = tf.newTransformer();\nt.transform(new DOMSource(d), new StreamResult(out));\n"},
		{"commented", "// DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);\n"},
		{"builds a document over two lines", "org.w3c.dom.Document doc = DocumentBuilderFactory.newInstance()\n        .newDocumentBuilder().newDocument();\nother.parse(x);\n"},
		{"parses a bundled resource", "Document doc = DocumentBuilderFactory.newInstance()\n        .newDocumentBuilder()\n        .parse(getClass().getResourceAsStream(\"/plans.xml\"));\n"},
		{"parses a classpath resource opened above", "try (InputStream in =\n        new ClassPathResource(\"register.xml\").getInputStream()) {\n    reg = DocumentBuilderFactory.newInstance().newDocumentBuilder()\n            .parse(new InputSource(in));\n}\n"},
	}
	for _, c := range neg {
		if got := count("src/main/java/Svc.java", c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
	// A file that writes one document and parses another: only the parsing
	// factory is reported.
	mixed := "Document out = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();\n" +
		"SAXParserFactory.newInstance().newSAXParser().parse(in, handler);\n"
	if got := ScanFile("src/main/java/Svc.java", lexctx.LangJava, []byte(mixed)); len(got) != 1 || got[0].Location.StartLine != 2 {
		t.Errorf("mixed build and parse: %+v, want one finding on line 2", got)
	}
	// A factory on its own line is not excused by a resource read above it;
	// only an inline parse of that resource is.
	resourceAbove := "URL schema = getClass().getResource(\"/a.xsd\");\nDocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nf.newDocumentBuilder().parse(upload);\n"
	if got := count("src/main/java/Svc.java", resourceAbove); got != 1 {
		t.Errorf("resource read above a standalone factory: %d findings, want 1", got)
	}
	// Kotlin has no semicolons: the factory statement ends with its line, so
	// a document built on a later line does not excuse it.
	kt := "val f = DocumentBuilderFactory.newInstance()\nval out = f.newDocumentBuilder().newDocument()\nval doc = f.newDocumentBuilder().parse(input)\n"
	if got := count("src/main/kotlin/Svc.kt", kt); got != 1 {
		t.Errorf("kotlin factory then newDocument on its own line: %d findings, want 1", got)
	}
	// A chain whose parse argument opens on one line and closes on the next.
	open := "Document d = DocumentBuilderFactory.newInstance()\n        .newDocumentBuilder().parse(\n            new InputSource(getClass().getResourceAsStream(\"/p.xml\")));\n"
	if got := count("src/main/java/Svc.java", open); got != 0 {
		t.Errorf("bundled resource in an argument on the next line: %d findings, want 0", got)
	}
	// A statement is read for at most five lines: a long argument list does
	// not pull in an unrelated document built further down.
	long := "register(DocumentBuilderFactory.newInstance(),\n    a,\n    b,\n    c,\n    d,\n    other.newDocumentBuilder().newDocument(),\n    parser.parse(in));\n"
	if got := count("src/main/java/Svc.java", long); got != 1 {
		t.Errorf("long argument list: %d findings, want 1", got)
	}
	if got := count("src/test/java/SvcTest.java", pos[0].src); got != 0 {
		t.Errorf("test code: %d findings, want 0", got)
	}
}

func TestHandWrittenEntityExpansion(t *testing.T) {
	expander := "const re = /<!ENTITY\\s+(\\w+)\\s+SYSTEM\\s+\"([^\"]+)\">/g;\nlet m;\nwhile ((m = re.exec(xml))) {\n  entities.set(m[1], fs.readFileSync(m[2], 'utf8'));\n}\n"
	if got := count("server/src/lib/carrierXml.ts", expander); got != 1 {
		t.Errorf("expander: %d findings, want 1", got)
	}
	neg := []struct{ name, path, src string }{
		{"no entity handling", "server/a.ts", "const t = fs.readFileSync(templatePath, 'utf8');\n"},
		{"entity far from the read", "server/a.ts", "// strips <!ENTITY declarations\nconst s = xml.replace(/<!ENTITY[^>]*>/g, '');\n" +
			"\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\nconst t = fs.readFileSync(templatePath, 'utf8');\n"},
		{"literal path", "server/a.ts", "const re = /<!ENTITY/;\nconst dtd = fs.readFileSync('./schema.dtd', 'utf8');\n"},
		{"test code", "server/a.test.ts", expander},
		{"browser bundle", "public/js/app.js", expander},
	}
	for _, c := range neg {
		if got := count(c.path, c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
}
