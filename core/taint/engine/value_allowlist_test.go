package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A value checked against a fixed list can't be anything else afterwards.
// The taint rules reported it all the same (Nox-HQ/nox#1454). Each "quiet"
// case is one of the forms the issue names; each "kept" case looks like it
// but the value can still be anything the request sent, and stays reported.
func TestValueAllowlistGuardClearsTheValue(t *testing.T) {
	for _, c := range []struct {
		name string
		src  string
		want bool // TAINT-004 reported
	}{
		{"quiet: inline set, raise", "from flask import request\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in {\"photo\", \"invoice\"}:\n        raise ValueError('bad')\n    open('uploads/' + kind, 'wb')\n", false},
		{"quiet: inline list, return", "from flask import request\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in ['photo', 'invoice']:\n        return\n    open('uploads/' + kind, 'wb')\n", false},
		{"quiet: inline tuple, abort", "from flask import request\nfrom flask import abort\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in ('photo', 'invoice'):\n        abort(400)\n    open('uploads/' + kind, 'wb')\n", false},
		{"quiet: named list", "from flask import request\n\nKINDS = ['photo', 'invoice']\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in KINDS:\n        raise ValueError('bad')\n    open('uploads/' + kind, 'wb')\n", false},
		{"quiet: named set", "from flask import request\n\nKINDS = {'photo', 'invoice'}\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in KINDS:\n        raise ValueError('bad')\n    open('uploads/' + kind, 'wb')\n", false},
		{"quiet: enum values", "from flask import request\nfrom enum import Enum\n\nclass Kind(Enum):\n    PHOTO = 'photo'\n    INVOICE = 'invoice'\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in {k.value for k in Kind}:\n        raise ValueError('bad')\n    open('uploads/' + kind, 'wb')\n", false},
		{"quiet: passed to a helper that opens", "from flask import request\n\ndef serve(kind):\n    open('uploads/' + kind, 'wb')\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in {'photo', 'invoice'}:\n        raise ValueError('bad')\n    serve(kind)\n", false},
		{"quiet: or-joined checks of the same value", "from flask import request\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in {'photo'} or kind not in {'invoice'}:\n        raise ValueError('bad')\n    open('uploads/' + kind, 'wb')\n", false},

		{"kept: no guard", "from flask import request\n\ndef h():\n    kind = request.args.get('kind')\n    open('uploads/' + kind, 'wb')\n", true},
		{"kept: branch logs and continues", "from flask import request\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in {'photo', 'invoice'}:\n        print('unexpected')\n    open('uploads/' + kind, 'wb')\n", true},
		{"kept: checks a part of the value", "from flask import request\n\ndef h():\n    kind = request.args.get('kind')\n    if kind.split('.')[0] not in {'photo', 'invoice'}:\n        raise ValueError('bad')\n    open('uploads/' + kind, 'wb')\n", true},
		{"kept: collection holds a variable", "from flask import request\n\nKINDS = ['photo', extra]\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in KINDS:\n        raise ValueError('bad')\n    open('uploads/' + kind, 'wb')\n", true},
		{"kept: collection is a parameter", "from flask import request\n\ndef h(allowed):\n    kind = request.args.get('kind')\n    if kind not in allowed:\n        raise ValueError('bad')\n    open('uploads/' + kind, 'wb')\n", true},
		{"kept: collection is added to", "from flask import request\n\nKINDS = ['photo']\nKINDS.append(request.args.get('extra'))\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in KINDS:\n        raise ValueError('bad')\n    open('uploads/' + kind, 'wb')\n", true},
		{"kept: value set again after the guard", "from flask import request\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in {'photo', 'invoice'}:\n        raise ValueError('bad')\n    kind = request.args.get('other')\n    open('uploads/' + kind, 'wb')\n", true},
		{"kept: sink before the guard", "from flask import request\n\ndef h():\n    kind = request.args.get('kind')\n    open('uploads/' + kind, 'wb')\n    if kind not in {'photo', 'invoice'}:\n        raise ValueError('bad')\n", true},
		{"kept: checks a different value", "from flask import request\n\ndef h():\n    kind = request.args.get('kind')\n    other = request.args.get('other')\n    if other not in {'photo', 'invoice'}:\n        raise ValueError('bad')\n    open('uploads/' + kind, 'wb')\n", true},
	} {
		got := slices.Contains(analyzeRuleIDs(t, "t.py", lexctx.LangPython, c.src), "TAINT-004")
		if got != c.want {
			t.Errorf("%s: TAINT-004 reported = %v, want %v", c.name, got, c.want)
		}
	}
}

// The guard clears every class, not just path traversal: a value pinned to
// literals is one of the code's own strings in any sink.
func TestValueAllowlistGuardClearsEveryClass(t *testing.T) {
	src := "from flask import request\nimport os\n\ndef h():\n    kind = request.args.get('kind')\n    if kind not in {'photo', 'invoice'}:\n        raise ValueError('bad')\n    os.system('ls ' + kind)\n"
	if got := analyzeRuleIDs(t, "t.py", lexctx.LangPython, src); len(got) > 0 {
		t.Errorf("os.system of a guarded value reported %v; the guard must clear command injection too", got)
	}
}
