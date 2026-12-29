package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// node:child_process is child_process (#1626).
func TestModulesOfNodeWithTheirPrefix(t *testing.T) {
	for _, c := range []struct{ name, src, rule string }{
		{"a member", "import { exec } from 'node:child_process'\nexec('git show ' + process.argv[2])\n", "TAINT-002"},
		{"a member by another name", "import { exec as run } from 'node:child_process'\nrun('git show ' + process.argv[2])\n", "TAINT-002"},
		{"the module", "import cp from 'node:child_process'\ncp.exec('git show ' + process.argv[2])\n", "TAINT-002"},
		{"all of it", "import * as cp from 'node:child_process'\ncp.exec('git show ' + process.argv[2])\n", "TAINT-002"},
		{"required", "const { exec } = require('node:child_process')\nexec('git show ' + process.argv[2])\n", "TAINT-002"},
		{"required as a whole", "const cp = require(\"node:child_process\")\ncp.execSync('git show ' + process.argv[2])\n", "TAINT-002"},
		{"a file", "import { readFileSync } from 'node:fs'\napp.get('/x', (req, res) => {\n  res.send(readFileSync(req.query.name))\n})\n", "TAINT-004"},
		{"its own environment", "import { spawnSync } from 'node:child_process'\nspawnSync('git', ['status'], { env: process.env })\n", ""},
		{"another module", "import { exec } from 'other:child_process'\nexec('git show ' + process.argv[2])\n", ""},
		{"a fixed command", "import { exec } from 'node:child_process'\nexec('git status')\n", ""},
	} {
		flows := NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.mjs", lexctx.LangJavaScript, []byte(c.src)))
		if c.rule == "" && len(flows) > 0 {
			t.Errorf("%s: reported %s", c.name, flows[0].Sink.RuleID)
		}
		if c.rule != "" && !slices.ContainsFunc(flows, func(f taint.Flow) bool { return f.Sink.RuleID == c.rule }) {
			t.Errorf("%s: %s not reported\n%s", c.name, c.rule, c.src)
		}
	}
}
