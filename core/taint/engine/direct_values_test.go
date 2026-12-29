package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A value counts also when a function returns it right into the call, or when it is given by
// its parameter's name (#1584).
func TestValuesRightInTheCall(t *testing.T) {
	const (
		python = "import os, requests, shlex\nfrom flask import request\n\ndef q(n=1):\n    return 'a ' + request.args['c']\n\ndef fixed():\n    return 'a'\n\ndef number():\n    return int(request.args['c'])\n\ndef both():\n    return str(int(request.args['c'])) + request.args['d']\n\ndef either(x):\n    if x:\n        return int(request.args['c'])\n    return request.args['d']\n\ndef mixed():\n    x = request.args['d']\n    return str(int(request.args['c'])) + x\n\ndef beside(p):\n    return str(int(request.args['c'])) + p\n\ndef onto():\n    x = request.args['d']\n    return x.format(int(request.args['c']))\n\ndef start(p):\n    open(p)\n\ndef h(cursor, db, session, rows):\n    v = request.args['c']\n    "
		php    = "<?php\nfunction q() {\n  return 'a ' . $_GET['c'];\n}\nfunction h($db) {\n  "
		ruby   = "def q\n  return 'a ' + params[:c]\nend\n\ndef h\n  "
		java   = "class A {\n  String q(HttpServletRequest request) { return \"a \" + request.getParameter(\"c\"); }\n  void a(HttpServletRequest request, Statement st) throws Exception {\n    "
		golang = "package a\n\nimport \"net/http\"\n\nfunc q(r *http.Request) string {\n\treturn \"a \" + r.FormValue(\"c\")\n}\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\t"
	)
	for _, c := range []struct {
		lang      lexctx.Lang
		src, call string
		end, rule string
		want      bool
	}{
		{lexctx.LangPython, python, "cursor.execute(q())", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.execute('b ' + q(1))", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.execute('b {}'.format(q()))", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.execute(q().strip(), (1,))", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.execute('b = %s', (q(),))", "\n", "TAINT-001", false},
		{lexctx.LangPython, python, "cursor.execute(fixed())", "\n", "TAINT-001", false},
		{lexctx.LangPython, python, "cursor.execute(number())", "\n", "TAINT-001", false},
		{lexctx.LangPython, python, "x = number()\n    cursor.execute(x)", "\n", "TAINT-001", false},
		{lexctx.LangPython, python, "x = q()\n    cursor.execute(x)", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.execute(mixed())", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "x = beside(request.args['d'])\n    cursor.execute(x)", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "x = beside(v)\n    cursor.execute(x)", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.execute(onto())", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.execute(either(1))", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "x = either(1)\n    cursor.execute(x)", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.execute('a' + number() + q())", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.execute(str(int(request.args['c'])) + q())", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "start(number() + q())", "\n", "TAINT-004", true},
		{lexctx.LangPython, python, "cursor.execute(number() + number())", "\n", "TAINT-001", false},
		{lexctx.LangPython, python, "cursor.execute(both())", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.execute(clean(q()))", "\n", "TAINT-001", false}, // not known
		{lexctx.LangPython, python, "open(q())", "\n", "TAINT-004", true},
		{lexctx.LangPython, python, "start(q())", "\n", "TAINT-004", true},
		{lexctx.LangPython, python, "start(fixed())", "\n", "TAINT-004", false},
		{lexctx.LangPython, python, "requests.get(q())", "\n", "TAINT-006", true},
		{lexctx.LangPython, python, "requests.get('https://a.example/', params=q())", "\n", "TAINT-006", false},
		{lexctx.LangPython, python, "os.system(shlex.quote(q()))", "\n", "TAINT-002", false},
		{lexctx.LangPHP, php, "mysqli_query($db, q());", "\n}\n", "TAINT-001", true},
		{lexctx.LangRuby, ruby, "ActiveRecord::Base.connection.execute(q())", "\nend\n", "TAINT-001", true},
		{lexctx.LangJava, java, "st.executeQuery(q(request));", "\n  }\n}\n", "TAINT-001", true},
		{lexctx.LangGo, golang, "db.Query(q(r))", "\n}\n", "TAINT-001", true},
		{lexctx.LangGo, golang, `db.Query("SELECT $1", q(r))`, "\n}\n", "TAINT-001", false},

		{lexctx.LangPython, python, "cursor.execute(operation='b ' + v)", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.execute(params=(1,), query='b ' + v)", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "session.execute(statement=q())", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.executemany(operation='b ' + v, seq_of_parameters=rows)", "\n", "TAINT-001", true},
		{lexctx.LangPython, python, "cursor.execute(operation='b = %s', parameters=(v,))", "\n", "TAINT-001", false},
		{lexctx.LangPython, python, "cursor.execute(operation='b')", "\n", "TAINT-001", false},
		{lexctx.LangPython, python, "requests.get(url=request.args['c'])", "\n", "TAINT-006", true},
		{lexctx.LangPython, python, "requests.post(json=v, url='https://a.example/')", "\n", "TAINT-006", false},
		{lexctx.LangPython, python, "httpx.patch(url='https://a.example/', json=v)", "\n", "TAINT-006", false},
		{lexctx.LangPython, python, "httpx.head(url=request.args['c'])", "\n", "TAINT-006", true},
		{lexctx.LangPython, python, "requests.request('GET', url=v)", "\n", "TAINT-006", true},
	} {
		if got := slices.Contains(analyzeRuleIDs(t, "a", c.lang, c.src+c.call+c.end), c.rule); got != c.want {
			t.Errorf("%s: reported = %v, want %v", c.call, got, c.want)
		}
	}
}
