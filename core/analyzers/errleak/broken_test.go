package errleak

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A file may be cut off anywhere (#1515).
func TestCutOffCode(t *testing.T) {
	for path, src := range map[string]string{
		"A.java": "@RestController\nclass A {\n  @GetMapping(\"/a\")\n  String a() {\n    try { return run(); } catch (Exception e) { return e.getMessage(); }\n  }\n" +
			"  @ExceptionHandler(Exception.class)\n  String on(Exception e) { return e.getMessage(); }\n}\n",
		"a.js": "app.get('/a', async (req, res) => {\n  try { await run(); } catch (e) { res.send(e.stack); }\n  run().catch((e) => { res.send(e.stack); });\n  run((err, x) => { res.send(err.stack); });\n});\n",
		"a.py": "@app.route('/a')\ndef a():\n    try:\n        run()\n    except Exception as e:\n        return jsonify({'error': str(e)}), 500\n",
	} {
		lang := lexctx.LangFromPath(path)
		if len(ScanFile(path, lang, []byte(src))) == 0 {
			t.Errorf("%s: nothing found in the whole file", path)
		}
		for i := range src {
			ScanFile(path, lang, []byte(src[:i]))
			ScanFile(path, lang, []byte(src[:i]+src[i+1:]))
		}
	}
}
