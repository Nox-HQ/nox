package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A list of arguments starts no shell, also if a function returns it (#1567).
// Only a function of the same file is known here: what another file knows adds findings and
// takes none away.
func TestArgumentListOfAFunction(t *testing.T) {
	const list = "def command(t):\n    return ['tool', '--topic', t]"
	for name, c := range map[string]struct {
		function, call string
		want           bool
	}{
		"list":                    {list, "subprocess.run(command(v))", false},
		"list, with options":      {list, "subprocess.run(command(v), capture_output=True, text=True)", false},
		"list, no shell":          {list, "subprocess.run(command(v), shell=False)", false},
		"other calls":             {list, "subprocess.check_output(command(v))", false},
		"over several lines":      {"def command(t):\n    return [\n        'tool',\n        t,\n    ]", "subprocess.run(command(v))", false},
		"two lists":               {"def command(t):\n    if t:\n        return ['tool', t]\n    return ['other']", "subprocess.run(command(v))", false},
		"handed through":          {list + "\n\ndef ask(t):\n    return subprocess.run(command(t), text=True).stdout", "ask(v)", false},
		"source in the list":      {"def command():\n    return ['tool', request.args['c']]", "subprocess.run(command())", false},
		"return in brackets":      {"def command(t):\n    if t:\n        return(t)\n    return ['tool']", "subprocess.run(command(v))", true},
		"return on the if's line": {"def command(t):\n    if t: return t\n    return ['tool']", "subprocess.run(command(v))", true},
		"return without a blank":  {"def command(t):\n    if t:\n        return'tool ' + t\n    return ['tool']", "subprocess.run(command(v))", true},
		"return in an else":       {"def command(t):\n    if w: return ['tool']\n    else: return t", "subprocess.run(command(v))", true},
		"comment, then a shell":   {"def command(t):\n    return [  # run it\n        'sh', '-c', t]", "subprocess.run(command(v))", true},
		"a shell, then a comment": {"def command(t):\n    return ['sh'  # run it\n        , '-c', t]", "subprocess.run(command(v))", true},
		"a shell in two parts":    {"def command(t):\n    return ['/bin/' 'sh', '-c', t]", "subprocess.run(command(v))", true},
		"list without a blank":    {"def command(t):\n    return['tool', t]", "subprocess.run(command(v))", false},
		"nothing returned":        {"def command(t):\n    if t:\n        return ['tool', t]\n    return", "subprocess.run(command(v))", true},
		"method of another":       {list, "subprocess.run(other.command(v))", true},
		"with a shell":            {list, "subprocess.run(command(v), shell=True)", true},
		"maybe with a shell":      {list, "subprocess.run(command(v), shell=w)", true},
		"another program":         {list, "subprocess.run(command(v), executable='/bin/sh')", true},
		"a shell in the list":     {"def command(t):\n    return ['sh', '-c', t]", "subprocess.run(command(v))", true},
		"program from outside":    {"def command(t):\n    return [t, 'a']", "subprocess.run(command(v))", true},
		"program built":           {"def command(t):\n    return ['/opt/' + t, 'a']", "subprocess.run(command(v))", true},
		"text":                    {"def command(t):\n    return 'tool ' + t", "subprocess.run(command(v), shell=True)", true},
		"text or list":            {"def command(t):\n    if t:\n        return ['tool', t]\n    return 'tool ' + t", "subprocess.run(command(v))", true},
		"list made longer":        {"def command(t):\n    return ['tool'] + t.split()", "subprocess.run(command(v))", true},
		"list joined":             {"def command(t):\n    return ' '.join(['tool', t])", "subprocess.run(command(v), shell=True)", true},
		"element of the list":     {"def command(t):\n    return ['tool', t][1]", "subprocess.run(command(v))", true},
		"list for os.system":      {list, "os.system(' '.join(command(v)))", true},
		"element of the function": {list, "subprocess.run(command(v)[2])", true},
		"namesake, a method":      {"def command(t):\n    return 'tool ' + t\n\nclass A:\n    def command(self, t):\n        return ['tool', t]", "subprocess.run(command(v))", true},
		"namesake, a function":    {"class A:\n    def command(self, t):\n        return t\n\n    def ask(self):\n        subprocess.run(self.command(request.args['c']))\n\n" + list, "pass", true},
		"namesake on one line":    {"def command(t): return t\n\nclass A:\n    def command(self, t):\n        return ['tool', t]", "subprocess.run(command(v))", true},
		"another function":        {list, "subprocess.run(clean(command(v)))", true},
	} {
		src := "import os, subprocess\nfrom flask import request\n\n" + c.function + "\n\ndef h(w):\n    v = request.args['v']\n    " + c.call + "\n"
		if got := slices.Contains(analyzeRuleIDs(t, "a.py", lexctx.LangPython, src), "TAINT-002"); got != c.want {
			t.Errorf("%s: reported = %v, want %v", name, got, c.want)
		}
	}
}
