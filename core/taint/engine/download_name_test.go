package engine

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// send_file is a path traversal when the request chooses the file. The name offered
// for the download, its type and the like choose no file (#1408).
func TestTheNameOfADownloadIsNotItsPath(t *testing.T) {
	py := func(body string) string {
		return "from flask import request, send_file\n\ndef go():\n    n = request.args.get('f')\n    " + body + "\n"
	}
	helper := func(body string) string {
		return "from flask import request, send_file\nfrom os.path import basename, join\n\ndef go():\n    arg = request.args.get('f')\n    return serve(arg)\n\ndef serve(n):\n    " + body + "\n"
	}
	for _, tc := range []struct {
		name string
		lang lexctx.Lang
		src  string
		want bool
	}{
		{"python download name", lexctx.LangPython, py("return send_file(BytesIO(data), download_name=n)"), false},
		{"python old name of it", lexctx.LangPython, py("return send_file(data, as_attachment=True, attachment_filename=n)"), false},
		{"python type", lexctx.LangPython, py("return send_file(data, mimetype=n)"), false},
		{"python shown or saved", lexctx.LangPython, py("return send_file(data, as_attachment=n)"), false},
		{"python name built from it", lexctx.LangPython, py("return send_file(data, download_name=n + '.pdf')"), false},
		{"python path cleaned, name raw, in a helper", lexctx.LangPython, helper("path = join('shared', basename(n))\n    data = get_data('x', path)\n    return send_file(BytesIO(data), request.environ, download_name=n)"), false},
		{"python the path", lexctx.LangPython, py("return send_file(n)"), true},
		{"python the path and the name", lexctx.LangPython, py("return send_file(n, download_name=n)"), true},
		{"python the path by name", lexctx.LangPython, py("return send_file(path_or_file=n)"), true},
		{"python the path and the name, both by name", lexctx.LangPython, py("return send_file(path_or_file=n, download_name=n)"), true},
		{"python unpacked arguments", lexctx.LangPython, py("return send_file(**n)"), true},
		{"python the root", lexctx.LangPython, py("return send_file('a.txt', root_path=n)"), true},
		{"python an argument nox does not know", lexctx.LangPython, py("return send_file(data, other=n)"), true},
		{"python the path and its last part as the name", lexctx.LangPython, py("return send_file('up/' + n, download_name=basename(n))"), true},
		{"python the path in a helper", lexctx.LangPython, helper("return send_file(join('shared', n), download_name=n)"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := false
			for _, f := range analyzeFile(t, tc.lang, tc.src) {
				got = got || f.Sink.VulnClass == taint.VulnPathTraversal
			}
			if got != tc.want {
				t.Errorf("reported = %v, want %v", got, tc.want)
			}
		})
	}
}
