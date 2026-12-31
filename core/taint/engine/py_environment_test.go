package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// The environment a program is started with is not its command.
func TestEnvironmentByName(t *testing.T) {
	const run = "def execute(command, env=None, shell=True):\n    subprocess.run(command, shell=True, check=False, env=env)\n\n"
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"own environment":              {run + "def f(c):\n    env = os.environ.copy()\n    execute(c, env=env)\n", false},
		"own environment, in place":    {run + "def f(c):\n    execute(c, env=os.environ.copy())\n", false},
		"through another function":     {run + "def more(c, given):\n    execute(c, env=given)\n\ndef f(c):\n    env = os.environ.copy()\n    more(c, given=env)\n", false},
		"by place, then by name":       {run + "def more(c, given):\n    execute(c, given)\n\ndef f(c):\n    env = os.environ.copy()\n    more(c, given=env)\n", false},
		"by place":                     {run + "def f(c):\n    env = os.environ.copy()\n    execute(c, env)\n", true},
		"the command, by name":         {run + "def f():\n    env = os.environ.copy()\n    execute(command=os.environ[\"C\"], env=env)\n", true},
		"the command from outside":     {run + "def f():\n    c = request.args[\"c\"]\n    execute(command=c, env=os.environ.copy())\n", true},
		"in one function":              {"def f(c):\n    env = os.environ.copy()\n    subprocess.run(c, shell=True, env=env)\n", true},
		"also the command":             {"def execute(env):\n    subprocess.run(env, shell=True, env=env)\n\ndef f():\n    execute(env=os.environ[\"C\"])\n", true},
		"also in args":                 {"def execute(env):\n    subprocess.run(args=env, shell=True, env=env)\n\ndef f():\n    execute(env=os.environ[\"C\"])\n", true},
		"the command is made of it":    {"def execute(env):\n    a = \"ls \" + env\n    subprocess.run(a, shell=True, env=env)\n\ndef f():\n    execute(env=os.environ[\"C\"])\n", true},
		"made of it, on the same line": {"def execute(env):\n    a = \"ls \" + env\n    subprocess.run(\"ls\", shell=True, env=env); subprocess.run(a, shell=True)\n\ndef f():\n    execute(env=os.environ[\"C\"])\n", true},
		"behind a start of it":         {"def execute(c, env):\n    print(subprocess.run(env, shell=True), subprocess.run(c, shell=True, env=env))\n\ndef f(c):\n    execute(c, env=os.environ[\"C\"])\n", true},
		"another argument":             {"def execute(c, env):\n    subprocess.run(c, shell=True, executable=env)\n\ndef f(c):\n    execute(c, env=os.environ[\"C\"])\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			src := "import os\nimport subprocess\nfrom flask import request\n\n" + c.body
			if got := slices.Contains(analyzeRuleIDs(t, "a.py", lexctx.LangPython, src), "TAINT-002"); got != c.want {
				t.Errorf("reported = %v, want %v\n%s", got, c.want, src)
			}
		})
	}
}

// One flow is reported for a call: the command's, whatever the variables are called.
func TestCommandBeforeEnvironment(t *testing.T) {
	for _, names := range [][2]string{{"a", "z"}, {"z", "a"}} {
		env, command := names[0], names[1]
		src := "import os\nimport subprocess\nfrom flask import request\n\ndef f():\n    " + env + " = os.environ.copy()\n    " + command +
			" = request.args[\"c\"]\n    subprocess.run(" + command + ", shell=True, env=" + env + ")\n"
		flows := analyzeFile(t, lexctx.LangPython, src)
		if len(flows) != 1 || flows[0].SourceVar != command {
			t.Errorf("flows %+v, want one from %s\n%s", flows, command, src)
		}
	}
}
