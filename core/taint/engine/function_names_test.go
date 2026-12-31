package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A name that the function binds itself, or a field, isn't Python's input().
func TestInputReadWithoutACall(t *testing.T) {
	const write = "def store(path):\n    with open(path, \"w\") as f:\n        f.write(\"x\")\n"
	const convert = "def convert(value, kind):\n    return value\n"
	tests := map[string]struct {
		src   string
		stdin bool
	}{
		"parameter":               {"def run(input):\n    os.system(\"ls \" + input)\n", false},
		"parameter with a type":   {"def run(event, input: str = \"\"):\n    os.system(f\"ls {input}\")\n", false},
		"keyword-only parameter":  {"def run(*, input):\n    os.system(\"ls \" + input)\n", false},
		"member of the parameter": {"def run(input):\n    os.system(\"ls \" + input.name)\n", false},
		"copy of the parameter":   {"def run(input):\n    cmd = input\n    os.system(cmd)\n", false},
		"handed to a helper":      {write + "def run(input):\n    store(input)\n", false},
		"by name":                 {convert + write + "def run(input):\n    p = convert(value=input, kind=str)\n    store(p)\n", false},
		"returned by a helper":    {"def same(input):\n    return input\ndef run(x):\n    os.system(same(x))\n", false},
		"own variable":            {"def run(data):\n    input = data[\"x\"]\n    os.system(input)\n", false},
		"loop variable":           {"def run(names):\n    for input in names:\n        os.system(input)\n", false},
		"field":                   {"def run(node):\n    os.system(\"ls \" + node.input)\n", false},
		"field of self":           {"class A:\n    def run(self):\n        cmd = self.input\n        os.system(cmd)\n", false},

		"call":                         {"def run():\n    os.system(\"ls \" + input())\n", true},
		"call in a text":               {"def run():\n    os.system(f\"ls {input('n')}\")\n", true},
		"call, then a method":          {"def run():\n    v = input(\"n\").strip()\n    os.system(\"ls \" + v)\n", true},
		"variable named like the call": {"def run():\n    input = input(\"n\")\n    os.system(\"ls \" + input)\n", true},
		"through the module":           {"import builtins\ndef run():\n    os.system(\"ls \" + builtins.input(\"n\"))\n", true},
		"call of a parameter":          {"def run(input):\n    os.system(\"ls \" + input(\"n\"))\n", true},
		"returned call":                {"def ask():\n    return input(\"n\")\ndef run():\n    v = ask()\n    os.system(\"ls \" + v)\n", true},
		"call handed to a helper":      {write + "def run():\n    store(input(\"n\"))\n", true},
		"other function's parameter":   {"def a(input):\n    return 1\ndef run():\n    os.system(\"ls \" + input(\"n\"))\n", true},
		"the function handed on":       {"def run():\n    os.system(\" \".join(map(input, [\"a\", \"b\"])))\n", true},
		"the module's function":        {"import builtins\ndef run():\n    ask = builtins.input\n    os.system(\"ls \" + ask(\"n\"))\n", true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			stdin := false
			for _, f := range analyzeFile(t, lexctx.LangPython, "import os\n"+tt.src) {
				stdin = stdin || f.Source.Kind == taint.SourceStdin
			}
			if stdin != tt.stdin {
				t.Errorf("keyboard input reported = %v, want %v for\n%s", stdin, tt.stdin, strings.TrimSpace(tt.src))
			}
		})
	}
}

// A program is judged the same whatever it calls its variables and fields.
func TestInputIsANameLikeAnyOther(t *testing.T) {
	for name, src := range map[string]string{
		"own argument":            "def main():\n    NAME = sys.argv[1]\n    with open(NAME) as f:\n        f.read()\n",
		"own argument, joined":    "def main():\n    NAME = sys.argv[1]\n    p = os.path.join(\"a\", NAME)\n    with open(p) as f:\n        f.read()\n",
		"own argument, a field":   "def main(node):\n    with open(sys.argv[1] + node.NAME) as f:\n        f.read()\n",
		"a field, kept":           "def main(node):\n    p = sys.argv[1] + node.NAME\n    with open(p) as f:\n        f.read()\n",
		"request":                 "def main():\n    NAME = request.args[\"c\"]\n    os.system(NAME)\n",
		"cleaned":                 "def main():\n    NAME = request.args[\"c\"]\n    os.system(shlex.quote(NAME))\n",
		"returned, cleaned":       "def make(NAME):\n    return shlex.quote(NAME)\ndef main():\n    os.system(make(request.args[\"c\"]))\n",
		"returned beside another": "def make(NAME):\n    return shlex.quote(request.args[\"c\"]) + shlex.quote(NAME)\ndef main(x):\n    c = make(x)\n    os.system(c)\n",
	} {
		t.Run(name, func(t *testing.T) {
			judge := func(as string) string {
				var out []string
				for _, f := range analyzeFile(t, lexctx.LangPython, "import os, shlex, sys\nfrom flask import request\n"+strings.ReplaceAll(src, "NAME", as)) {
					out = append(out, fmt.Sprintf("%s:%d %s", f.Sink.RuleID, f.SinkLine, f.Source.Kind))
				}
				return strings.Join(out, ", ")
			}
			if got, want := judge("input"), judge("data"); got != want {
				t.Errorf("called input: %q, called data: %q\n%s", got, want, src)
			}
		})
	}
}
