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
		"own":                {map[string]string{"a.py": "import sys\n" + show + "show(sys.argv[1])\n"}, findings.SeverityInfo},
		"own, another file":  {map[string]string{"lib.py": show, "a.py": "import sys\nfrom lib import show\nshow(sys.argv[1])\n"}, findings.SeverityInfo},
		"own, node":          {map[string]string{"a.js": "const fs = require('fs');\nconst p = process.argv[2];\nfs.readFileSync(p);\n"}, findings.SeverityInfo},
		"request":            {map[string]string{"a.py": show + web}, findings.SeverityMedium},
		"both":               {map[string]string{"a.py": "import sys\n" + show + web + "show(sys.argv[1])\n"}, findings.SeverityMedium},
		"both, another file": {map[string]string{"lib.py": "import sys\n" + show + "if __name__ == '__main__':\n    show(sys.argv[1])\n", "a.py": "from lib import show\n" + web}, findings.SeverityMedium},
		"helper picks one":   {map[string]string{"a.py": "import sys\nfrom flask import request\ndef pick(base, web):\n    if web:\n        return request.args.get('p')\n    return base\np = pick(sys.argv[1], True)\nopen(p)\n"}, findings.SeverityMedium},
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
