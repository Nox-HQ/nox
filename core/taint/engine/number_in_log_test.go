package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A number that is made of a request value forges no line of a log; the value beside it does.
func TestNumberInLog(t *testing.T) {
	js := func(body string) string {
		return "app.post('/x', (req, res) => {\nconst { id, name } = req.body\n" + body + "\n})\n"
	}
	py := func(body string) string {
		return "import logging\nfrom flask import request\n@app.route('/x')\ndef x():\n    v = request.args.get('id')\n    " +
			strings.ReplaceAll(body, "\n", "\n    ") + "\n"
	}
	for _, tc := range []struct {
		file, src string
		reported  bool
	}{
		{"a.js", js("console.log(Number(id))"), false},
		{"a.js", js("console.log('id ' + parseInt(req.body.id, 10))"), false},
		{"a.js", js("console.log(`id ${Number.parseFloat(id)}`)"), false},
		{"a.js", js("const n = parseFloat(id)\nconsole.log('n ' + n.toFixed(2))"), false},
		{"a.js", js("const page = parseInt(req.query.page || '1', 10)\nconsole.log({ page })"), false},
		{"a.js", js("const n = Number(id)\nconst line = 'n ' + n\nconsole.log(line)"), false},
		{"a.js", js("for (const x of req.body.ids) { console.log(Number(x)) }"), false},
		{"a.js", js("const line = `${new Date().toISOString()} ${String(Number(id))}`\nconsole.log(line)"), false},
		{"a.js", js("const line = 'n ' + Math.round(parseFloat(id))\nconsole.log(line)"), false},
		{"a.js", js("console.log(Number(id), id)"), true},
		{"a.js", js("console.log(Number(id), name)"), true},
		{"a.js", js("console.log(Number(id) || id)"), true},
		{"a.js", js("console.log(isNaN(Number(id)) ? id : 0)"), true},
		{"a.js", js("console.log(Number(req.body.id), req.body.id)"), true},
		{"a.js", js("const o = { n: Number(id), raw: id }\nconsole.log(o)"), true},
		{"a.js", js("const line = `${name} ${Number(id)}`\nconsole.log(line)"), true},
		{"a.js", js("let v = Number(id)\nif (!v) { v = id }\nconsole.log(v)"), true},
		{"a.js", js("let s = req.body.q\ns += Number(id)\nconsole.log(s)"), true},
		{"a.js", js("console.log(lib.Number(id))"), true},
		{"a.js", js("const line = fmt(req, parseInt(req.query.p))\nconsole.log(line)"), true},
		{"a.js", js("console.log(Number(req.query.p) + utils.raw(req))"), true},
		{"a.js", js("console.log(String.fromCharCode(Number(id)))"), true},
		{"a.js", "function raw(req) { return req.body.name }\n" + js("const line = Number(req.query.p) + ' ' + raw(req)\nconsole.log(line)"), true},
		{"a.js", "function raw(req) {\nreturn req.body.name\n}\n" + js("const line = Number(req.query.p) + ' ' + raw(req)\nconsole.log(line)"), true},
		{"a.js", "function raw(req) {\nreturn req.body.name\n}\n" + js("const line = Number(id) + raw(req)\nconsole.log(line)"), true},
		{"a.js", "function raw(req) {\nreturn req.body.name\n}\n" + js("console.log(Number(req.query.p) + raw(req))"), true},
		{"a.js", "function Number(v) { return v }\n" + js("console.log(Number(id))"), true},
		{"a.js", "const parseInt = (v) => v\n" + js("console.log(parseInt(id))"), true},
		{"a.js", "const { Number } = require('./own')\n" + js("console.log(Number(id))"), true},
		{"a.py", py("logging.info(int(v))"), false},
		{"a.py", py("logging.info('id %d', int(v))"), false},
		{"a.py", py("logging.info(f'id {int(v)}')"), false},
		{"a.py", py("logging.info('id ' + str(float(v)))"), false},
		{"a.py", py("n = int(v)\nlogging.info('id %s', n)"), false},
		{"a.py", py("page = int(request.args.get('page', 1))\nlogging.info('page %s', page)"), false},
		{"a.py", py("logging.info('%s %s', int(v), v)"), true},
		{"a.py", py("logging.info(chr(int(v)))"), true},
		{"a.py", py("logging.info('id %c', int(v))"), true},
		{"a.py", py("logging.info(f'{int(v):c}')"), true},
		{"a.py", py("n = int(v)\nlogging.info(chr(n))"), true},
		{"a.py", "from own import (\n    int,\n)\n" + py("logging.info(int(v))"), true},
		{"a.py", "def show(v: int, n=float(1)):\n    return v\n" + py("logging.info(int(v))"), false},
		{"a.py", py("logging.info('id %s', int(v) if v.isdigit() else v)"), true},
		{"a.py", py("logging.info('id %s', {'n': int(v), 'v': v})"), true},
		{"a.py", py("try:\n    n = int(v)\nexcept ValueError:\n    n = v\nlogging.info('id %s', n)"), true},
		{"a.py", py("s = request.args.get('q')\ns += str(int(v))\nlogging.info(s)"), true},
		{"a.py", "def raw():\n    return request.args.get('q')\n" + py("line = str(int(request.args.get('p'))) + raw()\nlogging.info(line)"), true},
		{"a.py", "def raw():\n    return request.args.get('q')\n" + py("logging.info('%s %s', int(v), raw())"), true},
		{"a.py", "def int(v):\n    return v\n" + py("logging.info(int(v))"), true},
		{"a.py", "from own import int, float\n" + py("logging.info(int(v))"), true},
		{"a.js", "const { Number, parseInt } = require('./own')\n" + js("console.log(parseInt(id))"), true},
		{"a.py", "from own import text as int\n" + py("logging.info(int(v))"), true},
	} {
		lang := lexctx.LangJavaScript
		if tc.file == "a.py" {
			lang = lexctx.LangPython
		}
		flows := NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(tc.file, lang, []byte(tc.src)))
		got := slices.ContainsFunc(flows, func(f taint.Flow) bool { return f.Sink.VulnClass == taint.VulnLogInjection })
		if got != tc.reported {
			t.Errorf("%s: reported %v, want %v\n%s", tc.file, got, tc.reported, tc.src)
		}
	}
}
