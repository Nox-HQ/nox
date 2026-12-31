package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A command built from a list is clean only if each item of the list is quoted.
func TestQuotedListInCommand(t *testing.T) {
	const py = "import os, shlex, subprocess, sys\nfrom shlex import quote\nraw = sys.argv[1:]\n"
	const named = "import os, sys\nfrom shlex import quote as q, join\nraw = sys.argv[1:]\n"
	const js = "const { exec } = require('child_process')\nconst { quote } = require('shell-quote')\napp.post('/x', (req, res) => {\nconst list = req.body.list\n"
	const own = "const { exec } = require('child_process')\nconst quote = (a) => a.join(' ')\napp.post('/x', (req, res) => {\nconst list = req.body.list\n"
	for _, tc := range []struct {
		head, line string
		reported   bool
	}{
		{py, "os.system('ls ' + ' '.join(shlex.quote(a) for a in raw))", false},
		{py, "os.system('ls ' + ' '.join([quote(a) for a in raw if a]))", false},
		{py, "os.system('ls ' + ' '.join(map(quote, raw)))", false},
		{py, "os.system('ls ' + ' '.join(map(shlex.quote, sys.argv[1].split())))", false},
		{py, "os.system('ls ' + ' '.join(map(lambda a: quote(a), raw)))", false},
		{py, "os.system(f\"ls {' '.join(quote(a) for a in raw)}\")", false},
		{py, "os.system('ls {}'.format(' '.join(map(quote, raw))))", false},
		{py, "os.system('ls ' + ' '.join('--x=' + quote(a) for a in raw))", false},
		{py, "os.system('ls ' + ' '.join(f'--x={quote(a)}' for a in raw))", false},
		{py, "os.system('ls ' + shlex.join(raw))", false},
		{py, "subprocess.run('ls ' + shlex.join(raw), shell=True)", false},
		{named, "os.system('ls ' + ' '.join(q(a) for a in raw))", false},
		{named, "os.system('ls ' + join(raw))", false},
		{py, "os.system('ls ' + ' '.join(a for a in raw))", true},
		{py, "os.system('ls ' + ' '.join(map(str, raw)))", true},
		{py, "os.system('ls ' + ' '.join(quote(a) if len(a) > 1 else a for a in raw))", true},
		{py, "os.system('ls ' + ' '.join(quote(a) + a for a in raw))", true},
		{py, "os.system('ls ' + ' '.join(quote(a)[1:-1] for a in raw))", true},
		{py, "os.system('ls ' + ' '.join(map(quote, raw)) + raw[0])", true},
		{py, "os.system('ls ' + ' '.join(map(quote, raw))[1:-1])", true},
		{py, "os.system('ls ' + str(' '.join(map(quote, raw)))[1:-1])", true},
		{py, "os.system('ls ' + ' '.join(quote(a) for a in raw).replace(\"'\", ''))", true},
		{py, "os.system('sh -c \"' + ' '.join(quote(a) for a in raw) + '\"')", true},
		{py, "os.system(f\"\"\"sh -c \"{' '.join(quote(a) for a in raw)}\" \"\"\")", true},
		{"import os, sys\nfrom own import shlex\nraw = sys.argv[1:]\n", "os.system(shlex.join(raw))", true},
		{"import os, shlex, sys\nraw = sys.argv[1:]\n", "os.system('ls ' + shlex.join(raw))", false},
		{py, "os.system(';'.join(quote(a) for a in raw))", true},
		{py, "os.system(' && '.join('ls ' + quote(a) for a in raw))", true},
		{js, "exec('ls ' + list.map(v => quote([v])).join(';'))", true},
		{js, "exec(req.query.cmd??list.map(v => quote([v])).join(' '))", true},
		{js, "exec('ls ' + req.body?.list?.map(v => quote([v])).join(' '))", false},
		{py, "os.system(' '.join(map(quote, raw)))", true},
		{py, "os.system(shlex.join(raw))", true},
		{py, "os.system(f\"{shlex.join(raw)} -v\")", true},
		{py, "os.system('cd /srv && ' + shlex.join(raw))", true},
		{py, "os.system('/usr/bin/sudo ' + shlex.join(raw))", true},
		{py, "os.system('sh -c ' + shlex.join(raw))", true},
		{py, "os.system('awk ' + shlex.join(raw))", true},
		{py, "os.system('git ' + shlex.join(raw))", true},
		{py, "os.system('ls ' + q + shlex.join(raw) + q)", true},
		{py, "os.system('ls ' + f + shlex.join(raw) + f)", true},
		{py, "os.system('ls # ' + shlex.join(raw))", true},
		{py, "os.system('ls %r' % shlex.join(raw))", true},
		{py, "os.system('ls {!r}'.format(shlex.join(raw)))", true},
		{py, "os.system('ls %a' % shlex.join(raw))", true},
		{py, "os.system('printf ' + shlex.join(raw))", true},
		{py, "os.system('ls %s' % shlex.join(raw))", false},
		{py, "os.system('. ' + shlex.join(raw))", true},
		{js, "exec(`echo start\n${list.map(v => quote([v])).join(' ')}`)", true},
		{py, "os.system('python3.11 ' + shlex.join(raw))", true},
		{py, "os.system('echo $(' + shlex.join(raw) + ')')", true},
		{py, "os.system('ls ' + d if d else shlex.join(raw))", true},
		{js, "exec(req.x ? 'ls ' + req.x : list.map(v => quote([v])).join(' '))", true},
		{js, "exec('ls ' + list.map(v => $quote([v])).join(' '))", true},
		{py, "os.system('/bin/ls -l ' + shlex.join(raw))", false},
		{js, "exec(list.map(v => quote([v])).join(' '))", true},
		{js, "exec(`${list.map(v => quote([v])).join(' ')} -v`)", true},
		{py, "os.system(raw[0].join(quote(a) for a in raw))", true},
		{py, "os.system('ls ' + shlex.join(raw)[1:])", true},
		{named, "os.system('ls ' + ' '.join(q(a) + b for a, b in zip(raw, raw)))", true},
		{"import os, sys\nfrom urllib.parse import quote\nraw = sys.argv[1:]\n", "os.system(' '.join(quote(a) for a in raw))", true},
		{"import os, sys\ndef quote(a):\n    return a\nraw = sys.argv[1:]\n", "os.system(' '.join(quote(a) for a in raw))", true},
		{"import os, sys\nfrom os.path import join\nraw = sys.argv[1:]\n", "os.system(join(raw))", true},
		{js, "exec('ls ' + list.map(v => quote([v])).join(' '))", false},
		{js, "exec('ls ' + list.filter(Boolean).map((v, i) => quote([v])).join(' '))", false},
		{js, "exec(`ls ${req.body.list.map(v => quote([v])).join(' ')}`)", true}, // see namesProgram
		{js, "exec('ls ' + list.map(v => v).join(' '))", true},
		{js, "exec('ls ' + list.map(v => v ? quote([v]) : v).join(' '))", true},
		{js, "exec('ls ' + list.map(v => quote([v]) + v).join(' '))", true},
		{js, "exec('ls ' + list.map(v => quote([v])).join(' ') + list[0])", true},
		{js, "exec('ls ' + list.map(v => quote([v])).join(req.body.sep))", true},
		{js, "exec('ls ' + list.map(v => quote([v])).join(' ').slice(1))", true},
		{js, "exec(`sh -c \"${list.map(v => quote([v])).join(' ')}\"`)", true},
		{own, "exec(list.map(v => quote([v])).join(' '))", true},
	} {
		file, lang, end := "a.py", lexctx.LangPython, "\n"
		if tc.head == js || tc.head == own {
			file, lang, end = "a.js", lexctx.LangJavaScript, "\n})\n"
		}
		flows := NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(file, lang, []byte(tc.head+tc.line+end)))
		got := slices.ContainsFunc(flows, func(f taint.Flow) bool { return f.Sink.VulnClass == taint.VulnCommandInjection })
		if got != tc.reported {
			t.Errorf("%s: reported %v, want %v", tc.line, got, tc.reported)
		}
	}
}
