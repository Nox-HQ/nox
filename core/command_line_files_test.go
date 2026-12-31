package core

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

func TestCommandLineFilesConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("digest.py", `import argparse, hashlib, os, sys
from pathlib import Path
def digest(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.sha256(f.read()).hexdigest()
p = argparse.ArgumentParser()
p.add_argument("file")
print(digest(Path(p.parse_args().file)))
os.system(sys.argv[1])
`)
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	scan := func() ([]byte, []findings.Finding) {
		t.Helper()
		res, err := RunScanWithOptions(dir, ScanOptions{Offline: true})
		if err != nil {
			t.Fatal(err)
		}
		data, err := res.JSONReporter("test").Generate(res.Findings)
		if err != nil {
			t.Fatal(err)
		}
		return data, res.Findings.Findings()
	}
	baseline, _ := scan()
	write(".nox.yaml", "scan:\n  command_line_files: report\n")
	off, _ := scan()
	if !bytes.Equal(baseline, off) {
		t.Fatal("explicitly off changed the report")
	}

	write(".nox.yaml", "scan:\n  command_line_files: downgrade\n")
	on, ff := scan()
	if !bytes.Contains(on, []byte(`"command_line_files": "downgrade"`)) {
		t.Error("report does not record opt-in")
	}
	assertCommandLineSeverity(t, ff, findings.SeverityLow, true)

	write(".nox.yaml", "scan:\n  command_line_files: downgrade\n  rules:\n    severity_override:\n      TAINT-004: high\n")
	_, ff = scan()
	assertCommandLineSeverity(t, ff, findings.SeverityHigh, false)

	write(".nox.yaml", "scan:\n  command_line_files: downgrade\n  conditional_severity:\n    - rules: [TAINT-004]\n      paths: [digest.py]\n      severity: high\n")
	_, ff = scan()
	assertCommandLineSeverity(t, ff, findings.SeverityHigh, false)

	write(".nox.yaml", "scan:\n  command_line_files: typo\n")
	if _, err := LoadScanConfig(dir); err == nil || !strings.Contains(err.Error(), "scan.command_line_files") {
		t.Errorf("expected a config error, got %v", err)
	}
}

func TestCommandLineFilesCatalog(t *testing.T) {
	cases := map[string]string{
		"cli.py":  "import sys\nopen(sys.argv[1])\n",
		"cli.js":  "const fs = require('fs');\nconst file = process.argv[2];\nfs.readFileSync(file, 'utf8');\n",
		"cli.go":  "package main\nimport \"os\"\nfunc main() {\n file := os.Args[1]\n _, _ = os.ReadFile(file)\n}\n",
		"cli.rb":  "file = ARGV[0]\nFile.read(file)\n",
		"cli.rs":  "fn main() {\n let file = std::env::args().nth(1).unwrap();\n let _ = std::fs::read_to_string(file);\n}\n",
		"cli.pl":  "my $file = $ARGV[0];\nopen(FH, $file);\n",
		"cli.lua": "local file = arg[1]\nio.open(file)\n",
		"cli.exs": "file = Enum.at(System.argv(), 0)\nFile.read(file)\n",
		"cli.clj": "(slurp (first *command-line-args*))\n",
		"cli.sh":  "#!/bin/sh\nfile=\"$1\"\n. \"$file\"\n",
		"cli.ps1": "$file = $args[0]\nGet-Content $file\n",
		"cli.swift": "let file = CommandLine.arguments[1]\n" +
			"let body = try String(contentsOfFile: file)\n",
		"cli.dart": "String readAsString(String path) => File(path).readAsStringSync();\n" +
			"void main(List<String> args) {\n print(readAsString(args[0]));\n}\n",
		"cli.m": "extern char **argv;\nvoid run() {\n fopen(argv[1], \"r\");\n}\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range map[string]string{
				".nox.yaml": "scan:\n  command_line_files: downgrade\n",
				name:        src,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := RunScanWithOptions(dir, ScanOptions{Offline: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range res.Findings.Findings() {
				if f.RuleID != "TAINT-004" {
					continue
				}
				if f.Severity != findings.SeverityLow || f.Metadata["severity_reason"] == "" {
					t.Errorf("TAINT-004 severity %s, metadata %v", f.Severity, f.Metadata)
				}
				return
			}
			t.Fatal("no TAINT-004 finding")
		})
	}
}

func assertCommandLineSeverity(t *testing.T, ff []findings.Finding, want findings.Severity, reason bool) {
	t.Helper()
	path, command := false, false
	for _, f := range ff {
		switch f.RuleID {
		case "TAINT-004":
			path = true
			if f.Severity != want || (f.Metadata["severity_reason"] != "") != reason {
				t.Errorf("TAINT-004 severity %s, metadata %v", f.Severity, f.Metadata)
			}
		case "TAINT-002":
			command = true
			if f.Severity != findings.SeverityHigh || f.Metadata["severity_reason"] != "" {
				t.Errorf("TAINT-002 severity %s, metadata %v", f.Severity, f.Metadata)
			}
		}
	}
	if !path || !command {
		t.Fatalf("path finding %v, command finding %v", path, command)
	}
}

func TestCommandLineFilesMixedSources(t *testing.T) {
	cases := map[string]string{
		"inline request":           "open(sys.argv[1] + request.args['suffix'])\n",
		"request through join":     "open(os.path.join(sys.argv[1], request.args['suffix']))\n",
		"inline environment":       "open(sys.argv[1] + os.environ['SUFFIX'])\n",
		"inline stdin":             "open(sys.argv[1] + input())\n",
		"file contents":            "open(sys.argv[1] + file.read())\n",
		"separate calls":           "def read(p):\n    open(p)\nread(sys.argv[1])\nread(request.args['file'])\n",
		"helper joins source":      "def read(p):\n    open(p + os.environ['SUFFIX'])\nread(sys.argv[1])\n",
		"two paths":                "import shutil\nshutil.copy(sys.argv[1], request.args['dst'])\n",
		"second path by keyword":   "import shutil\nshutil.copy(sys.argv[1], dst=request.args['d'])\n",
		"keyword from a variable":  "import shutil\nd = request.args['d']\nshutil.copy(sys.argv[1], dst=d)\n",
		"two paths reversed":       "import shutil\nshutil.copy(request.args['src'], sys.argv[1])\n",
		"two paths in a helper":    "import shutil\ndef copy(p, q):\n    shutil.copy(p, q)\ncopy(sys.argv[1], request.args['other'])\n",
		"argv only as default":     "def read(p):\n    if not p:\n        p = sys.argv[1]\n    open(p)\nread(request.args['file'])\n",
		"argv in the helper":       "def serve(name):\n    open(os.path.join(sys.argv[1], name))\nserve(request.args['f'])\n",
		"helper adds and returns":  "def add(p):\n    if not p:\n        return None\n    return p + os.environ['SUFFIX']\na = sys.argv[1]\np = add(a)\nopen(p)\n",
		"helper given argv adds":   "def add(p):\n    if not p:\n        return None\n    return p + os.environ['SUFFIX']\np = add(sys.argv[1])\nopen(p)\n",
		"helper adds in place":     "def add(p):\n    return p + os.environ['SUFFIX']\nopen(add(sys.argv[1]))\n",
		"helper joins both":        "def build(name):\n    return os.path.join(sys.argv[1], name)\nf = request.args['f']\np = build(f)\nopen(p)\n",
		"helper calls a getter":    "def suffix():\n    return request.args['s']\ndef join(p):\n    return p + suffix()\na = sys.argv[1]\np = join(a)\nopen(p)\n",
		"helper reads it first":    "def join(p):\n    q = request.args['s']\n    return p + q\np = join(sys.argv[1])\nopen(p)\n",
		"beside an unused input":   "def keep(p, ignore):\n    return p\na = sys.argv[1]\nz = os.environ['FILE']\np = keep(a, z)\nopen(p)\n",
		"getter that sets it anew": "def suffix():\n    v = os.environ['S']\n    if enabled:\n        return v\n    v = ''\n    return v\nopen(sys.argv[1] + suffix())\n",
		"getter with two returns":  "def suffix():\n    if not enabled:\n        return ''\n    return request.args['s']\nopen(sys.argv[1] + suffix())\n",
		"two calls in one line":    "x = [open(sys.argv[1]), open(request.args['f'])]\n",
		"two helper calls":         "def read(p):\n    return open(p)\nx = [read(sys.argv[1]), read(request.args['f'])]\n",
		"through two helpers":      "def inner(x):\n    open(x)\ndef outer(name):\n    p = os.path.join(sys.argv[1], name)\n    inner(p)\nouter(request.args['f'])\n",
		"through three helpers":    "def a(x):\n    open(x)\ndef b(x):\n    a(x)\ndef c(name):\n    b(sys.argv[1] + name)\nc(request.args['f'])\n",
		"helper joins a name":      "def serve(name):\n    p = os.path.join(sys.argv[1], name)\n    open(p)\nserve(request.args['f'])\n",
		"helper joins in steps":    "def serve(name):\n    base = sys.argv[1]\n    p = base + '/' + name\n    q = p.strip()\n    open(q)\nserve(request.args['f'])\n",
		"getter beside argv":       "def suffix():\n    return request.args['s']\np = sys.argv[1] + suffix()\nopen(p)\n",
		"alternative assignment":   "p = sys.argv[1]\nif enabled:\n    p = request.args['suffix']\nopen(p)\n",
	}
	for kind, source := range map[string]string{
		"request":     "request.args['suffix']",
		"environment": "os.environ['SUFFIX']",
		"stdin":       "input()",
	} {
		for _, names := range [][2]string{{"a", "z"}, {"z", "a"}} {
			argv, other := names[0], names[1]
			setup := argv + " = sys.argv[1]\n" + other + " = " + source + "\n"
			path := argv + " + " + other
			for shape, body := range map[string]string{
				"argument":          "open(" + path + ")\n",
				"variable":          "p = " + path + "\nopen(p)\n",
				"joined":            "p = os.path.join(" + argv + ", " + other + ")\nopen(p)\n",
				"joined in place":   "open(os.path.join(" + other + ", sys.argv[1]))\nopen(os.path.join(sys.argv[1], " + other + "))\n",
				"helper argument":   "def read(p):\n    open(p)\nread(" + path + ")\n",
				"helper parameters": "def read(p, suffix):\n    open(p + suffix)\nread(" + argv + ", " + other + ")\n",
				"returning helper":  "def join(p, suffix):\n    return p + suffix\np = join(" + argv + ", " + other + ")\nopen(p)\n",
				"helper plus value": "def keep(p):\n    return p\np = keep(" + argv + ") + " + other + "\nopen(p)\n",
			} {
				cases[kind+"/"+argv+"/"+shape] = setup + body
			}
		}
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			checkCommandLinePath(t, src, findings.SeverityMedium)
		})
	}
}

func TestCommandLineFilesTrustProject(t *testing.T) {
	for name, src := range map[string]string{
		"unknown call":         "open(sys.argv[1] + latest())\n",
		"clean helper":         "def norm(p):\n    return os.path.normpath(p)\nopen(norm(sys.argv[1]))\n",
		"helper logs the user": "def norm(p):\n    print(os.environ['USER'])\n    return p\np = norm(sys.argv[1])\nopen(p)\n",
		"unknown wrapper":      "p = latest(sys.argv[1])\nopen(p)\n",
		"parser defaults":      "import argparse\np = argparse.ArgumentParser()\np.add_argument('file', default=os.environ['FILE'])\nopen(p.parse_args().file)\n",
		"parser subcommands":   "import argparse\np = argparse.ArgumentParser()\nsubs = p.add_subparsers()\nread = subs.add_parser('read')\nread.add_argument('file')\nopen(p.parse_args().file)\n",
		"argv mutation":        "sys.argv.insert(1, request.args['file'])\nopen(sys.argv[1])\n",
	} {
		t.Run(name, func(t *testing.T) {
			checkCommandLinePath(t, src, findings.SeverityLow)
		})
	}
}

func checkCommandLinePath(t *testing.T, src string, want findings.Severity) {
	t.Helper()
	dir := t.TempDir()
	for name, data := range map[string]string{
		".nox.yaml": "scan:\n  command_line_files: downgrade\n",
		"cli.py":    "import sys, os\n" + src,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := RunScanWithOptions(dir, ScanOptions{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings.Findings() {
		if f.RuleID != "TAINT-004" {
			continue
		}
		found = true
		if f.Severity != want || (f.Metadata["severity_reason"] != "") != (want == findings.SeverityLow) {
			t.Errorf("want %s path finding, got %+v", want, f)
		}
		if want == findings.SeverityMedium && f.Metadata["source_kind"] == "argv" && f.Metadata["secondary_source_kind"] == "" {
			t.Errorf("argv finding is missing its second source: %+v", f)
		}
	}
	if !found {
		t.Fatal("no TAINT-004 finding")
	}
}

func TestCommandLineFilesCrossFile(t *testing.T) {
	for name, tc := range map[string]struct {
		path string
		want findings.Severity
	}{
		"argv":  {"sys.argv[1]", findings.SeverityLow},
		"mixed": {"sys.argv[1] + os.environ['SUFFIX']", findings.SeverityMedium},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range map[string]string{
				".nox.yaml": "scan:\n  command_line_files: downgrade\n",
				"cli.py":    "import os, sys\nfrom reader import read_file\nread_file(" + tc.path + ")\n",
				"reader.py": "def read_file(path):\n    open(path)\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := RunScanWithOptions(dir, ScanOptions{Offline: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range res.Findings.Findings() {
				if f.RuleID != "TAINT-004" {
					continue
				}
				if f.Severity != tc.want || (f.Metadata["severity_reason"] != "") != (tc.want == findings.SeverityLow) ||
					f.Metadata["cross_file"] != "true" {
					t.Errorf("expected a %s cross-file finding, got %+v", tc.want, f)
				}
				return
			}
			t.Fatal("no cross-file TAINT-004 finding")
		})
	}
}

// A request that comes from another file keeps the severity of a path that the helper
// can also take from its own command line.
func TestCommandLineFilesRequestFromAnotherFile(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string]string{
		".nox.yaml": "scan:\n  command_line_files: downgrade\n",
		"web.py":    "from flask import request\nfrom reader import read_file\ndef view():\n    return read_file(request.args['f'])\n",
		"reader.py": "import sys\ndef read_file(path):\n    if not path:\n        path = sys.argv[1]\n    return open(path)\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := RunScanWithOptions(dir, ScanOptions{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings.Findings() {
		if f.RuleID == "TAINT-004" {
			found = true
			if f.Severity != findings.SeverityMedium {
				t.Errorf("got %+v", f)
			}
		}
	}
	if !found {
		t.Fatal("no TAINT-004 finding")
	}
}

// A script among the tests goes down for its place as well, as it does without the setting.
func TestCommandLineFilesKeepsContextDowngrade(t *testing.T) {
	severity := func(config string) findings.Severity {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "tests"), 0o755); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string]string{".nox.yaml": config, "tests/tool.py": "import sys\nopen(sys.argv[1])\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		res, err := RunScanWithOptions(dir, ScanOptions{Offline: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range res.Findings.Findings() {
			if f.RuleID == "TAINT-004" {
				return f.Severity
			}
		}
		t.Fatal("no TAINT-004 finding")
		return ""
	}
	usual, lowered := severity("scan: {}\n"), severity("scan:\n  command_line_files: downgrade\n")
	if lowered != usual && lowered != findings.SeverityInfo {
		t.Errorf("without the setting %s, with it %s", usual, lowered)
	}
}

func TestCommandLineFilesGo(t *testing.T) {
	const reads = "\tfile := os.Args[1]\n\tdata, _ := os.ReadFile(%)\n\t_, _ = w.Write(data)\n"
	low, medium := findings.SeverityLow, findings.SeverityMedium
	for name, tc := range map[string]struct {
		helper, body string
		want         findings.Severity
	}{
		"alone":            {"", strings.Replace(reads, "%", `filepath.Join(file, "a.txt")`, 1), low},
		"request in place": {"", strings.Replace(reads, "%", `filepath.Join(file, r.FormValue("f"))`, 1), medium},
		"request added":    {"", strings.Replace(reads, "%", `file + r.FormValue("f")`, 1), medium},
		"request assigned": {"", "\tfile := os.Args[1] + r.FormValue(\"x\")\n\tdata, _ := os.ReadFile(file)\n\t_, _ = w.Write(data)\n", medium},
		"request in a helper": {
			"func add(r *http.Request, p string) string {\n\tif p == \"\" {\n\t\treturn \"\"\n\t}\n\treturn p + r.FormValue(\"x\")\n}\n",
			strings.Replace(reads, "%", "add(r, file)", 1), medium,
		},
		"request to a helper": {
			"func load(p string) []byte {\n\tdata, _ := os.ReadFile(p)\n\treturn data\n}\n",
			"\tfile := os.Args[1]\n\t_, _ = w.Write(load(file + r.FormValue(\"f\")))\n", medium,
		},
		"argv to a helper": {
			"func load(p string) []byte {\n\tdata, _ := os.ReadFile(p)\n\treturn data\n}\n",
			"\tfile := os.Args[1]\n\t_, _ = w.Write(load(file))\n", low,
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			src := "package main\n\nimport (\n\t\"net/http\"\n\t\"os\"\n\t\"path/filepath\"\n)\n\n" + tc.helper +
				"\nfunc handle(w http.ResponseWriter, r *http.Request) {\n" + tc.body + "}\n"
			for name, data := range map[string]string{".nox.yaml": "scan:\n  command_line_files: downgrade\n", "main.go": src} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := RunScanWithOptions(dir, ScanOptions{Offline: true})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, f := range res.Findings.Findings() {
				if f.RuleID == "TAINT-004" {
					found = true
					if f.Severity != tc.want {
						t.Errorf("line %d: severity %s, want %s", f.Location.StartLine, f.Severity, tc.want)
					}
				}
			}
			if !found {
				t.Error("no TAINT-004 finding")
			}
		})
	}
}

// In a loop over request values the path can hold one beside argv.
func TestCommandLineFilesInALoop(t *testing.T) {
	low, medium := findings.SeverityLow, findings.SeverityMedium
	for name, tc := range map[string]struct {
		body string
		want findings.Severity
	}{
		"argv alone":              {"for (const item of req.body.items) { count(item); fs.readFile(process.argv[2], done); }", low},
		"list of argv":            {"for (const file of process.argv.slice(2)) { fs.readFile(file, done); }", low},
		"request item in place":   {"for (const item of req.body.items) { fs.readFile(process.argv[2] + '/' + item, done); }", medium},
		"request item assigned":   {"for (const item of req.body.items) { const file = process.argv[2] + '/' + item; fs.readFile(file, done); }", medium},
		"request item in a map":   {"req.body.items.map((item) => { fs.readFile(process.argv[2] + '/' + item, done); });", medium},
		"argv name, request item": {"const dir = process.argv[2];\nreq.body.items.forEach((item) => { fs.readFile(dir + '/' + item, done); });", medium},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			src := "const fs = require('fs');\napp.post('/x', (req, res) => {\n" + tc.body + "\n});\n"
			for name, data := range map[string]string{".nox.yaml": "scan:\n  command_line_files: downgrade\n", "app.js": src} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := RunScanWithOptions(dir, ScanOptions{Offline: true})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, f := range res.Findings.Findings() {
				if f.RuleID == "TAINT-004" {
					found = true
					if f.Severity != tc.want {
						t.Errorf("line %d: severity %s, want %s", f.Location.StartLine, f.Severity, tc.want)
					}
				}
			}
			if !found {
				t.Error("no TAINT-004 finding")
			}
		})
	}
}
