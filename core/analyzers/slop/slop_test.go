package slop

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/nox-hq/nox/core/reasoning"

	"github.com/nox-hq/nox/core/discovery"
)

// writeTree writes files under a temp dir and returns discovery.Artifacts for
// each, classified by extension/name so ScanArtifacts can read them from disk.
func writeTree(t *testing.T, files map[string]string) []discovery.Artifact {
	t.Helper()
	root := t.TempDir()
	var arts []discovery.Artifact
	for rel, content := range files {
		abs := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		typ := discovery.Unknown
		switch ext := filepath.Ext(rel); {
		case ecosystemForExt(ext) != "":
			typ = discovery.Source
		case isManifest(filepath.Base(rel)):
			typ = discovery.Lockfile
		}
		arts = append(arts, discovery.Artifact{Path: rel, AbsPath: abs, Type: typ})
	}
	return arts
}

func findingsFor(t *testing.T, files map[string]string) []string {
	t.Helper()
	arts := writeTree(t, files)
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	var pkgs []string
	items := fs.Findings()
	for i := range items {
		if items[i].RuleID == "SLOP-001" {
			pkgs = append(pkgs, items[i].Metadata["package"])
		}
	}
	return pkgs
}

func hasPkg(pkgs []string, name string) bool {
	for _, p := range pkgs {
		if p == name {
			return true
		}
	}
	return false
}

func TestScanFlagsHallucinatedPython(t *testing.T) {
	pkgs := findingsFor(t, map[string]string{
		"requirements.txt": "flask>=2.0\nrequests\n",
		"app.py": `import os
import flask
import requests
import smart_config_parser_ai
from . import helpers
`,
	})
	if !hasPkg(pkgs, "smart_config_parser_ai") {
		t.Errorf("expected hallucinated package flagged; got %v", pkgs)
	}
	for _, real := range []string{"os", "flask", "requests"} {
		if hasPkg(pkgs, real) {
			t.Errorf("false positive: %q flagged; got %v", real, pkgs)
		}
	}
}

func TestScanFlagsHallucinatedNPM(t *testing.T) {
	pkgs := findingsFor(t, map[string]string{
		"package.json": `{"dependencies":{"express":"^4"},"devDependencies":{"@types/node":"20"}}`,
		"server.ts": `import express from 'express';
import { readFile } from 'node:fs';
import { magicAuth } from 'ultra-secure-auth-helper';
import './local';
`,
	})
	if !hasPkg(pkgs, "ultra-secure-auth-helper") {
		t.Errorf("expected hallucinated npm package flagged; got %v", pkgs)
	}
	for _, real := range []string{"express", "fs"} {
		if hasPkg(pkgs, real) {
			t.Errorf("false positive: %q flagged; got %v", real, pkgs)
		}
	}
}

// node: names a module of Node itself, some of which have no other name (#1615).
func TestScanModuleOfNodeIsNoPackage(t *testing.T) {
	for _, c := range []struct {
		spec, pkg string // pkg is what is reported, if anything
	}{
		{"node:test", ""}, {"node:test/reporters", ""}, {"node:sqlite", ""}, {"node:sea", ""},
		{"node:fs", ""}, {"node:one-of-tomorrow", ""},
		{"test", "test"}, {"sqlite", "sqlite"}, {"test/reporters", "test"}, {"node", "node"}, {"node-test", "node-test"},
	} {
		for _, form := range []string{"import x from '%s';\n", "import '%s';\n", "const x = require('%s');\n", "const x = await import('%s');\n"} {
			src := fmt.Sprintf(form, c.spec)
			pkgs := findingsFor(t, map[string]string{"package.json": `{"dependencies":{"express":"^4"}}`, "a.mjs": src})
			if c.pkg == "" && len(pkgs) > 0 || c.pkg != "" && !hasPkg(pkgs, c.pkg) {
				t.Errorf("%q: got %v, want %q", src, pkgs, c.pkg)
			}
		}
	}
}

// Why it is none is on record, for those with another name as well.
func TestAModuleOfNodeIsRecorded(t *testing.T) {
	a, store := NewAnalyzer(), reasoning.New()
	a.RecordReasoningTo(store)
	if _, err := a.ScanArtifacts(context.Background(), writeTree(t, map[string]string{"a.mjs": "import 'node:test';\nimport 'node:fs';\nimport 'fs';\n"})); err != nil {
		t.Fatal(err)
	}
	reasons := 0
	for _, s := range store.Subjects() {
		for _, c := range store.About(s).Claims {
			if c.Refutes() {
				reasons++
			}
		}
	}
	if reasons != 3 {
		t.Errorf("%d reasons on record, want one for each of 3 imports", reasons)
	}
}

func TestScanNoFalsePositiveOnLocalModule(t *testing.T) {
	// A first-party package imported across files must not be flagged.
	pkgs := findingsFor(t, map[string]string{
		"myapp/__init__.py": "",
		"myapp/core.py":     "from myapp import config\nimport myapp.utils\n",
		"myapp/config.py":   "value = 1\n",
	})
	if hasPkg(pkgs, "myapp") {
		t.Errorf("first-party module myapp should not be flagged; got %v", pkgs)
	}
}

func TestScanImportDistMismatchNotFlagged(t *testing.T) {
	pkgs := findingsFor(t, map[string]string{
		"requirements.txt": "pyyaml\nopencv-python\n",
		"m.py":             "import yaml\nimport cv2\n",
	})
	if hasPkg(pkgs, "yaml") || hasPkg(pkgs, "cv2") {
		t.Errorf("import/dist-name mismatch should not be flagged; got %v", pkgs)
	}
}

func TestScanDeduplicatesPerFile(t *testing.T) {
	arts := writeTree(t, map[string]string{
		"a.py": "import ghostpkg\nimport ghostpkg\nfrom ghostpkg import x\n",
	})
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range fs.Findings() {
		if f.Metadata["package"] == "ghostpkg" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected ghostpkg flagged once per file, got %d", count)
	}
}

func TestScanPrivateAndLegacyPythonModulesNotFlagged(t *testing.T) {
	// Underscore-led modules cannot be registry packages (PEP 508 names start
	// with a letter or digit); Python 2 names live in compatibility shims.
	pkgs := findingsFor(t, map[string]string{
		"m.py": "from _typeshed import StrPath\nimport _ssl\nfrom _pytest.fixtures import fixture\n" +
			"try:\n    import queue\nexcept ImportError:\n    import Queue\n" +
			"import distutils.util\nfrom compression import zstd\nimport urllib2\n",
	})
	if len(pkgs) != 0 {
		t.Errorf("private and legacy stdlib names must not be flagged; got %v", pkgs)
	}
}

func TestScanMonorepoSrcLayoutIsLocal(t *testing.T) {
	// certbot-ci/src/certbot_integration_tests is first-party even though the
	// src segment is not at the tree root; myapp/plugins is a subpackage, so a
	// bare `import plugins` remains external.
	pkgs := findingsFor(t, map[string]string{
		"certbot-ci/src/certbot_integration_tests/__init__.py": "",
		"certbot-ci/src/certbot_integration_tests/utils/x.py":  "import certbot_integration_tests.conftest\n",
		"tools/pkg/myapp/__init__.py":                          "",
		"tools/pkg/myapp/plugins/__init__.py":                  "",
		"tools/pkg/myapp/plugins/a.py":                         "import myapp.plugins\nimport plugins\n",
	})
	if hasPkg(pkgs, "certbot_integration_tests") || hasPkg(pkgs, "myapp") {
		t.Errorf("first-party packages flagged: %v", pkgs)
	}
	if !hasPkg(pkgs, "plugins") {
		t.Errorf("a nested subpackage name must not vouch for a bare import; got %v", pkgs)
	}
}

func TestScanSkipsVendoredCode(t *testing.T) {
	// Imports inside a vendored library are the library's, resolved against a
	// manifest that is not in this tree. The project's own file still counts.
	pkgs := findingsFor(t, map[string]string{
		"pipenv/vendor/rich/live.py":            "import ipywidgets\n",
		"pipenv/patched/pip/_vendor/socks.py":   "import socks\n",
		"web/static/node_modules/left-pad/i.js": "const x = require('phantom-left-pad');\n",
		"pipenv/help.py":                        "import totally_made_up_pkg\n",
	})
	for _, p := range []string{"ipywidgets", "socks", "phantom-left-pad"} {
		if hasPkg(pkgs, p) {
			t.Errorf("vendored import %q flagged; got %v", p, pkgs)
		}
	}
	if !hasPkg(pkgs, "totally_made_up_pkg") {
		t.Errorf("project import must still be flagged; got %v", pkgs)
	}
}

// The Z3 SMT solver's Python bindings install as the z3-solver distribution
// and import as z3. A declared z3-solver must cover `import z3` and
// `from z3 import …`, including in a subdirectory, and an undeclared z3 must
// still be flagged: the mapping resolves a name, it does not exempt one.
func TestScanZ3SolverImportResolvesToItsDistribution(t *testing.T) {
	pkgs := findingsFor(t, map[string]string{
		"requirements.txt": "z3-solver>=4.13\n",
		"smt.py":           "import z3\n",
		"toy/solve.py":     "from z3 import Solver, String\n",
	})
	if hasPkg(pkgs, "z3") {
		t.Errorf("z3 is declared as z3-solver and must not be flagged; got %v", pkgs)
	}
	undeclared := findingsFor(t, map[string]string{
		"requirements.txt": "requests\n",
		"smt.py":           "import z3\n",
	})
	if !hasPkg(undeclared, "z3") {
		t.Errorf("an undeclared z3 must still be flagged; got %v", undeclared)
	}
}
