package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A browser runs no script in an answer that is JSON, says so and forbids to guess (#1564).
func TestAnswerInJSON(t *testing.T) {
	const (
		dumps = "answer = json.dumps({'saved': body['name']}).encode()"
		typ   = "self.send_header('Content-Type', 'application/json')"
		sniff = "self.send_header('X-Content-Type-Options', 'nosniff')"
		write = "self.wfile.write(answer)"
	)
	for name, c := range map[string]struct {
		lines []string
		want  bool
	}{
		"json":                    {[]string{dumps, typ, sniff, write}, false},
		"json, charset":           {[]string{dumps, `self.send_header("content-type", "application/json; charset=utf-8")`, sniff, write}, false},
		"json, in two steps":      {[]string{"answer = json.dumps(body)", typ, sniff, "self.wfile.write(answer.encode('utf-8'))"}, false},
		"json, right in the call": {[]string{typ, sniff, "self.wfile.write(json.dumps(body).encode())"}, false},
		"json, with its length":   {[]string{dumps, typ, sniff, "self.send_header('Content-Length', str(len(answer)))", write}, false},
		"html":                    {[]string{dumps, "self.send_header('Content-Type', 'text/html')", sniff, write}, true},
		"no type":                 {[]string{dumps, sniff, write}, true},
		"browser may guess":       {[]string{dumps, typ, write}, true},
		"type of a variable":      {[]string{dumps, "self.send_header('Content-Type', kind)", sniff, write}, true},
		"json and html":           {[]string{dumps, typ, "self.send_header('Content-Type', 'text/html')", sniff, write}, true},
		"json in one branch":      {[]string{dumps, "if w:", "    " + typ, sniff, write}, true},
		"no json":                 {[]string{"answer = body['name'].encode()", typ, sniff, write}, true},
		"json within text":        {[]string{"answer = ('<b>' + json.dumps(body['name'])).encode()", typ, sniff, write}, true},
		"text behind json":        {[]string{"answer = json.dumps(1).encode() + body['name'].encode()", typ, sniff, write}, true},
		"made longer":             {[]string{dumps, "answer += body['name'].encode()", typ, sniff, write}, true},
		"replaced in a branch":    {[]string{dumps, "if w:", "    answer = body['name'].encode()", typ, sniff, write}, true},
		"set by a loop":           {[]string{dumps, typ, sniff, "for answer in body['names']:", "    " + write}, true},
		"set with another":        {[]string{dumps, "answer, n = body['name'].encode(), 1", typ, sniff, write}, true},
		"set with a length":       {[]string{dumps, "answer, n = str(body['name']).encode(), len(answer)", typ, sniff, write}, true},
		"length kept":             {[]string{dumps, "n = len(answer)", typ, sniff, write}, false},
		"set by with":             {[]string{dumps, "with body['name'] as answer:", "    " + write, typ, sniff}, true},
		"answer before the type":  {[]string{dumps, "if w:", "    self.end_headers()", "    self.wfile.write(answer)", "    return", typ, sniff, "self.end_headers()"}, true},
		"a second answer":         {[]string{dumps, "if w:", "    self.end_headers()", "    self.wfile.write(answer)", "    return", typ, sniff, "self.end_headers()", write}, true},
		"type after the answer":   {[]string{dumps, "self.end_headers()", write, typ, sniff}, true},
		"set within another":      {[]string{dumps, "n = len(answer := body['name'].encode())", typ, sniff, write}, true},
		"set as a second name":    {[]string{dumps, "n = answer = body['name'].encode()", typ, sniff, write}, true},
		"set within a header":     {[]string{dumps, typ, sniff, "self.send_header('X-Name', str(answer := body['name'].encode()))", write}, true},
		"another value":           {[]string{dumps, typ, sniff, "self.wfile.write(body['name'].encode())"}, true},
		"taken apart":             {[]string{"answer = json.loads(json.dumps(body))['name'].encode()", typ, sniff, write}, true},
		"text of another header":  {[]string{dumps, "self.send_header('X-Type', 'Content-Type application/json')", sniff, write}, true},
	} {
		src := "import json\nfrom http.server import BaseHTTPRequestHandler\n\nclass Handler(BaseHTTPRequestHandler):\n    def do_POST(self):\n        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))\n"
		if ends := "self.end_headers()"; !slices.ContainsFunc(c.lines, func(l string) bool { return strings.Contains(l, ends) }) {
			at := slices.IndexFunc(c.lines, func(l string) bool { return strings.Contains(l, "wfile.write") })
			if at > 0 && strings.HasPrefix(c.lines[at], " ") {
				at--
			}
			c.lines = slices.Insert(c.lines, at, ends)
		}
		for _, line := range c.lines {
			src += "        " + line + "\n"
		}
		if got := slices.Contains(analyzeRuleIDs(t, "a.py", lexctx.LangPython, src), "TAINT-003"); got != c.want {
			t.Errorf("%s: reported = %v, want %v\n%s", name, got, c.want, src)
		}
	}
}
