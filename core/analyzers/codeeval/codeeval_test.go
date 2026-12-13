package codeeval

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func count(path, src string) int {
	return len(ScanFile(path, lexctx.LangFromPath(path), []byte(src)))
}

func TestTextEvaluatedAsCode(t *testing.T) {
	cases := []struct{ name, path, src string }{
		{"js eval of a value", "src/routers/user.js", "res.send('Welcome ' + eval(req.query.name));\n"},
		{"new Function from a template", "server/src/reports.ts", "const project = new Function('context', `return (${formula});`);\n"},
		{"new Function from a concatenation", "server/src/rules.ts", "const fn = new Function('x', 'return ' + rule);\n"},
		{"new Function whose body is a name", "server/src/rules.ts", "const fn = new Function('x', body);\n"},
		{"vm.runInNewContext", "server/sandbox.js", "const out = vm.runInNewContext(code, ctx);\n"},
		{"new vm.Script", "server/sandbox.js", "const s = new vm.Script(source);\n"},
		{"ScriptEngine", "src/main/java/Pay.java", "ScriptEngine engine = new ScriptEngineManager().getEngineByName(\"js\");\nObject v = engine.eval(formula);\n"},
		{"SpEL", "src/main/java/Rules.java", "ExpressionParser parser = new SpelExpressionParser();\nObject v = parser.parseExpression(expr).getValue(ctx);\n"},
		{"OGNL", "src/main/java/Seg.java", "Object result = Ognl.getValue(rule, vars);\n"},
		{"MVEL", "src/main/java/Fee.java", "Object r = MVEL.executeExpression(MVEL.compileExpression(formula), vars);\n"},
		{"GroovyShell", "src/main/java/G.java", "GroovyShell shell = new GroovyShell();\nObject r = shell.evaluate(script);\n"},
		{"Velocity", "src/main/java/Notice.java", "Velocity.evaluate(ctx, writer, \"notice\", body);\n"},
		{"Kotlin ScriptEngine", "src/main/kotlin/K.kt", "val engine = ScriptEngineManager().getEngineByName(\"kotlin\")\nval v = engine.eval(code)\n"},
		{"python eval", "app/views.py", "output = eval(val)\n"},
		{"python eval with empty builtins", "app/ops.py", "result = eval(expr, {\"__builtins__\": {}}, {\"amount\": 42})\n"},
		{"python exec", "app/views.py", "exec(base64.b64decode(payload))\n"},
		{"python compile", "app/views.py", "code = compile(src, '<string>', 'exec')\n"},
		{"argument on the next line", "app/views.py", "result = eval(\n    expression)\n"},
		{"allowlist checks another name", "app/ops.py", "if kind in (\"a\", \"b\"):\n    x = eval(formula)\n"},
		{"allowlist too far above", "app/ops.py", "if value in (\"None\",):\n    pass\npass\npass\nx = eval(value)\n"},
		{"non-literal membership", "app/ops.py", "if value in (allowed_a, allowed_b):\n    x = eval(value)\n"},
		{"expression argument is not resolved", "app/ops.py", "if a + b in (\"x\",):\n    v = eval(a + b)\n"},
		{"two evaluators on one line", "server/sandbox.js", "eval(a); vm.runInNewContext(b, c);\n"},
		{"escaped quote before the call", "src/a.js", "const s = \"a \\\" b\"; eval(code);\n"},
	}
	for _, c := range cases {
		if got := count(c.path, c.src); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
}

func TestNotEvaluatedOrConstant(t *testing.T) {
	cases := []struct{ name, path, src string }{
		{"js eval of a literal", "src/a.js", "eval('1 + 1');\n"},
		{"python allowlist above", "app/renewal.py", "if value in (\"None\", \"True\", \"False\"):\n    # bool(\"False\") == True\n    x = eval(value)\n"},
		{"js includes allowlist", "src/a.js", "if ([\"min\", \"max\"].includes(op)) {\n  return eval(op);\n}\n"},
		{"dotted name allowlisted", "app/a.py", "if cfg.mode in (\"a\", \"b\"):\n    x = eval(cfg.mode)\n"},
		{"js equality to a literal", "src/a.js", "if (mode === \"strict\") { eval(mode); }\n"},
		{"new Function with a literal body", "src/a.js", "const f = new Function('a', 'b', 'return a + b');\n"},
		{"JSON.parse on the line", "src/a.js", "const v = JSON.parse(raw) || eval(x);\n"},
		{"method named eval", "src/a.js", "const v = calculator.eval(expr);\n"},
		{"ast.literal_eval", "app/a.py", "v = ast.literal_eval(raw)\n"},
		{"python literal", "app/a.py", "v = eval('2 * 3')\n"},
		{"python prefixed literal", "app/a.py", "v = eval(r'2 * 3')\n"},
		{"eval without a script engine", "src/main/java/A.java", "Object v = evaluator.eval(expr);\n"},
		{"parseExpression without SpEL", "src/main/java/A.java", "Object v = dates.parseExpression(expr);\n"},
		{"XPath evaluate", "src/main/java/A.java", "NodeList n = (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);\n"},
		{"Velocity with a literal template", "src/main/java/A.java", "Velocity.evaluate(ctx, writer, \"t\", \"Hello $name\");\n"},
		{"call quoted in a string", "src/main/java/A.java", "String key = \"MVEL.eval(\\\"toUpperCase()\\\",\";\n"},
		{"comment", "src/a.js", "// eval(userInput)\n"},
		{"minified line", "src/vendor.js", strings.Repeat("a; ", 200) + "eval(a);\n"},
		{"minified file", "src/lib/ui.min.js", "eval(a);\n"},
		{"python function ending in eval", "app/a.py", "v = myeval(expr)\n"},
		{"browser bundle dir", "src/main/webapp/js/ui.js", "eval(x);\n"},
		{"build config", "webpack.config.js", "eval(x);\n"},
		{"test code", "src/a.test.js", "eval(x);\n"},
		{"unsupported language", "main.go", "eval(x)\n"},
	}
	for _, c := range cases {
		if got := count(c.path, c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
}

func TestFindingNamesTheCall(t *testing.T) {
	fs := ScanFile("app/views.py", lexctx.LangPython, []byte("output = eval(val)\n"))
	if len(fs) != 1 || fs[0].Metadata["cwe"] != "CWE-94" ||
		!strings.Contains(fs[0].Message, "eval(val)") {
		t.Fatalf("got %+v", fs)
	}
}
