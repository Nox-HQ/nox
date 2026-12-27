package core

import (
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

// A file named on the program's own command line is the user's to open: info, and only as
// long as no value from outside reaches the same place (#1565).
func TestScan_PathFromTheCommandLine(t *testing.T) {
	const show = "def show(path):\n    return open(path).read()\n"
	const web = "from flask import request\n\ndef handler():\n    show(request.args.get('p'))\n"
	for name, tc := range map[string]struct {
		files map[string]string
		want  findings.Severity
	}{
		"own":                   {map[string]string{"a.py": "import sys\n" + show + "show(sys.argv[1])\n"}, findings.SeverityInfo},
		"own, another file":     {map[string]string{"lib.py": show, "a.py": "import sys\nfrom lib import show\nshow(sys.argv[1])\n"}, findings.SeverityInfo},
		"own, node":             {map[string]string{"a.js": "const fs = require('fs');\nconst p = process.argv[2];\nfs.readFileSync(p);\n"}, findings.SeverityInfo},
		"request":               {map[string]string{"a.py": show + web}, findings.SeverityMedium},
		"both":                  {map[string]string{"a.py": "import sys\n" + show + web + "show(sys.argv[1])\n"}, findings.SeverityMedium},
		"both, another file":    {map[string]string{"lib.py": "import sys\n" + show + "if __name__ == '__main__':\n    show(sys.argv[1])\n", "a.py": "from lib import show\n" + web}, findings.SeverityMedium},
		"joined with a request": {map[string]string{"a.py": "import os, sys\nfrom flask import request\ndef handler():\n    base = sys.argv[1]\n    name = request.args.get('p')\n    open(os.path.join(base, name))\n"}, findings.SeverityMedium},
		"in one variable":       {map[string]string{"a.py": "import os, sys\nfrom flask import request\ndef handler():\n    base = sys.argv[1]\n    name = request.args.get('p')\n    full = base + name\n    open(full)\n"}, findings.SeverityMedium},
		"either one":            {map[string]string{"a.py": "import os, sys\nfrom flask import request\ndef handler():\n    p = sys.argv[1]\n    if p:\n        p = request.args.get('p')\n    open(p)\n"}, findings.SeverityMedium},
		"what the file says":    {map[string]string{"a.py": "import sys\np = sys.argv[1]\ninner = open(p).read()\nopen(inner)\n"}, findings.SeverityMedium},
	} {
		t.Run(name, func(t *testing.T) {
			got := findings.SeverityInfo
			found := false
			for _, f := range taintFindings(t, writeCrossTree(t, tc.files)) {
				if f.RuleID != "TAINT-004" {
					continue
				}
				found = true
				if findings.SeverityRank(f.Severity) < findings.SeverityRank(got) {
					got = f.Severity
				}
			}
			if !found || got != tc.want {
				t.Errorf("found %v, severity %s, want %s", found, got, tc.want)
			}
		})
	}
}

// The list a program is started from can come from a function of another file (#1567).
func TestScan_ArgvFromAnotherFile(t *testing.T) {
	run := "import subprocess\nfrom flask import request\nfrom cmds import command\n\ndef handler():\n    v = request.args.get('v')\n    subprocess.run(command(v)"
	for name, tc := range map[string]struct {
		cmds, call string
		want       int
	}{
		"a list":             {"def command(v):\n    return ['tool', v]\n", ")\n", 0},
		"a list, kept first": {"def command(v):\n    return ['tool', v]\n", ")\n    c = command(v)\n    subprocess.run(c)\n", 0},
		"a list, one line":   {"def command(v):\n    return ['tool', v]\n", "); subprocess.run(v)\n", 1},
		"a text":             {"def command(v):\n    return v\n", ")\n", 1},
		"a list in a shell":  {"def command(v):\n    return ['tool', v]\n", ", shell=True)\n", 1},
	} {
		t.Run(name, func(t *testing.T) {
			got := 0
			for _, f := range taintFindings(t, writeCrossTree(t, map[string]string{"cmds.py": tc.cmds, "a.py": run + tc.call})) {
				if f.RuleID == "TAINT-002" {
					got++
				}
			}
			if got != tc.want {
				t.Errorf("%d findings, want %d", got, tc.want)
			}
		})
	}
}
