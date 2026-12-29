package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// Values that are bound are no part of the query's text, also if they are handed over by
// name (#1585).
func TestWhatIsNoPartOfTheQuery(t *testing.T) {
	const (
		request = "from flask import request\n\ndef h(cursor, connection, session, rows):\n    v = request.args['v']\n    w = request.args['w']\n    "
	)
	for _, c := range []struct {
		lang      lexctx.Lang
		src, call string
		end       string
		want      bool
	}{
		{lexctx.LangPython, request, "cursor.execute('a = %s', params=(v,))", "\n", false},
		{lexctx.LangPython, request, "cursor.execute('a = %(v)s', params={'v': v})", "\n", false},
		{lexctx.LangPython, request, "cursor.execute('a = %s', parameters=(v,))", "\n", false},
		{lexctx.LangPython, request, "cursor.execute(operation='a = %s', parameters=(v,))", "\n", false},
		{lexctx.LangPython, request, "cursor.executemany('a = %s', seq_of_params=[(v,)])", "\n", false},
		{lexctx.LangPython, request, "session.execute('a = :v', params={'v': v})", "\n", false},
		{lexctx.LangPython, request, "cursor.execute('a = ' + v, params=(w,))", "\n", true},
		{lexctx.LangPython, request, "cursor.execute(f'a = {v}', params=(v,))", "\n", true},
		{lexctx.LangPython, request, "cursor.execute(params=(w,), query='a = ' + v)", "\n", true},
		{lexctx.LangPython, request, "cursor.execute(params=(w,), operation=v)", "\n", true},
		{lexctx.LangPython, request, "cursor.execute('a', suffix=v)", "\n", true},           // not known to be bound
		{lexctx.LangPython, request, "cursor.execute(operation='a', suffix=v)", "\n", true}, // nor here
		{lexctx.LangPython, request, "cursor.execute('a = %s' % v, params=None)", "\n", true},
	} {
		if got := slices.Contains(analyzeRuleIDs(t, "a", c.lang, c.src+c.call+c.end), "TAINT-001"); got != c.want {
			t.Errorf("%s: reported = %v, want %v", c.call, got, c.want)
		}
	}
}
