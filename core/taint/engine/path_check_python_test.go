package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
)

const pathHead = "import os\nfrom flask import request, abort\nfrom pathlib import Path\n\nROOT = Path('/srv/notes')\n\n\n"

// A file that a function of its own resolves and opens is followed into it.
func TestPythonPathIsFollowedIntoAHelper(t *testing.T) {
	for _, build := range []string{
		"(ROOT / name).resolve()", "(ROOT / name).resolve(strict=True)", "(ROOT / name).absolute()", "(ROOT / name).expanduser()",
		"ROOT.joinpath(name)", "ROOT.joinpath(name).resolve()", "Path(name)", "Path(ROOT, name)", "Path(name).resolve()", "ROOT / Path(name)",
	} {
		src := pathHead + "def read(name):\n    full = " + build + "\n    return open(full).read()\n\n\ndef show():\n    return read(request.args['name'])\n"
		if !taintRule(t, "a.py", src, "TAINT-004") {
			t.Errorf("%s: not reported", build)
		}
	}
	for _, build := range []string{"lookup(name)", "ROOT / NAMES.get(name)", "view.resolve(name)", "resolve(name)", "(ROOT / os.path.basename(name)).resolve()", "ROOT / str(int(name))"} {
		src := pathHead + "def read(name):\n    full = " + build + "\n    return open(full).read()\n\n\ndef show():\n    return read(request.args['name'])\n"
		if taintRule(t, "a.py", src, "TAINT-004") {
			t.Errorf("%s: reported", build)
		}
	}
}

// A resolved path that the function refuses outside the folder is safe, in one function and in a helper.
func TestPythonPathCheck(t *testing.T) {
	const (
		starts = "if not str(full).startswith(str(ROOT.resolve()) + os.sep):\n    raise ValueError('outside')"
		under  = "if not full.is_relative_to(ROOT.resolve()):\n    raise ValueError('outside')"
		open   = "\nreturn open(full).read()"
		full   = "full = (ROOT / name).resolve()\n"
	)
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"prefix with os.sep":         {full + starts + open, false},
		"prefix with a slash":        {full + "if not str(full).startswith(str(ROOT) + '/'):\n    return None" + open, false},
		"is_relative_to":             {full + under + open, false},
		"is_relative_to, root as is": {full + "if not full.is_relative_to(ROOT):\n    return None" + open, false},
		"is_relative_to, abort":      {full + "if not full.is_relative_to(ROOT):\n    abort(404)" + open, false},
		"is_relative_to, on a line":  {full + "if not full.is_relative_to(ROOT): return None" + open, false},
		"logs and leaves":            {full + "if not full.is_relative_to(ROOT):\n    print('outside', full)\n    raise ValueError(\n        'outside',\n    )" + open, false},
		"relative_to":                {full + "full.relative_to(ROOT.resolve())" + open, false},
		"used where it is checked":   {full + "if STRICT:\n    if not full.is_relative_to(ROOT):\n        return None\n    return open(full).read()", false},
		"relative_to in a try":       {"try:\n    " + full + "    full.relative_to(ROOT.resolve())\n    return open(full).read()\nexcept ValueError:\n    return None", false},
		"parents":                    {full + "if ROOT.resolve() not in full.parents:\n    return None" + open, false},
		"a folder of the function":   {"base = ROOT.resolve()\n" + full + "if not full.is_relative_to(base):\n    return None" + open, false},
		"with":                       {full + under + "\nwith open(full) as f:\n    return f.read()", false},
		"resolved in a second step":  {"full = ROOT / name\nfull = full.resolve()\n" + under + open, false},
		"from the request at once":   {"full = (ROOT / request.args['name']).resolve()\n" + under + open, false},
		"Path of the name":           {"full = Path(ROOT, name).resolve()\n" + under + open, false},

		"relative_to, error leaves": {full + "try:\n    full.relative_to(ROOT.resolve())\nexcept ValueError:\n    abort(404)" + open, false},
		"relative_to, error raises": {full + "try:\n    full.relative_to(ROOT)\nexcept ValueError as e:\n    raise OSError('outside') from e" + open, false},
		"over two lines":            {full + "if not str(full).startswith(\n    str(ROOT.resolve()) + os.sep\n):\n    return None" + open, false},

		"relative_to, error is logged":  {full + "try:\n    full.relative_to(ROOT)\nexcept ValueError:\n    print('outside')" + open, true},
		"relative_to, one of two stays": {full + "try:\n    full.relative_to(ROOT)\nexcept TypeError:\n    return None\nexcept ValueError:\n    pass" + open, true},
		"relative_to after an or":       {full + "STRICT and \\\n    full.relative_to(ROOT)" + open, true},
		"relative_to, a line goes on":   {full + "ok = STRICT and \\\nfull.relative_to(ROOT)" + open, true},
		"only one way is resolved":      {"full = Path(name) if QUICK else ROOT.resolve()\n" + under + open, true},
		"an object made of the value":   {full + "notes = Notes(full.parent)\nif not full.is_relative_to(notes.root):\n    return None" + open, true},
		"a field made of the value":     {full + "notes.root = full.parent\nif not full.is_relative_to(notes.root):\n    return None" + open, true},
		"a field of the name":           {"notes.root = Path(name).parent\n" + full + "if not full.is_relative_to(notes.root):\n    return None" + open, true},
		"relative_to, walks up":         {full + "full.relative_to(ROOT, walk_up=True)" + open, true},
		"no check":                      {full + open[1:], true},
		"no separator":                  {full + "if not str(full).startswith(str(ROOT.resolve())):\n    raise ValueError('outside')" + open, true},
		"only prints":                   {full + "if not full.is_relative_to(ROOT):\n    print('outside')" + open, true},
		"leaves on one way":             {full + "if not full.is_relative_to(ROOT):\n    if DEBUG:\n        raise ValueError('outside')" + open, true},
		"turned round":                  {full + "if full.is_relative_to(ROOT):\n    raise ValueError('inside')" + open, true},
		"turned round, prefix":          {full + "if str(full).startswith(str(ROOT.resolve()) + os.sep):\n    raise ValueError('inside')" + open, true},
		"turned round, parents":         {full + "if ROOT in full.parents:\n    return None" + open, true},
		"and something else":            {full + "if not full.is_relative_to(ROOT) and STRICT:\n    return None" + open, true},
		"not resolved":                  {"full = ROOT / name\n" + under + open, true},
		"only made absolute":            {"full = (ROOT / name).absolute()\n" + under + open, true},
		"only a part is resolved":       {"full = ROOT.resolve() / name\n" + under + open, true},
		"another value":                 {full + "if not OTHER.is_relative_to(ROOT):\n    return None" + open, true},
		"the value's own folder":        {full + "if not full.is_relative_to(full.parent):\n    return None" + open, true},
		"a folder made of the value":    {full + "base = full.parent\nif not full.is_relative_to(base):\n    return None" + open, true},
		"a folder made of the name":     {"base = Path(name).parent\n" + full + "if not full.is_relative_to(base):\n    return None" + open, true},
		"set again after the check":     {full + under + "\nfull = ROOT / name" + open, true},
		"set again before the check":    {full + "full = full / name\n" + under + open, true},
		"opened before the check":       {full + "text = open(full).read()\n" + under + "\nreturn text", true},
		"opened in the branch":          {full + "if not full.is_relative_to(ROOT):\n    return open(full).read()\nreturn None", true},
		"checked on one way":            {full + "if STRICT:\n    if not full.is_relative_to(ROOT):\n        return None" + open, true},
		"swallowed":                     {"try:\n    " + full + "    full.relative_to(ROOT)\nexcept ValueError:\n    pass" + open, true},
		"swallowed, raised":             {"try:\n    " + full + "    if not full.is_relative_to(ROOT):\n        raise ValueError()\nexcept ValueError:\n    pass" + open, true},
		"another value is opened":       {full + under + "\nreturn open(ROOT / name).read()", true},
		"joined again":                  {full + under + "\nreturn open(full / name).read()", true},
		"in a string":                   {full + "note = '''\nif not full.is_relative_to(ROOT):\n    return None\n'''" + open, true},
	} {
		one := pathHead + "def show():\n    name = request.args['name']\n" + indentBy(c.body, "    ") + "\n"
		two := pathHead + "def read(name):\n" + indentBy(c.body, "    ") + "\n\n\ndef show():\n    return read(request.args['name'])\n"
		for where, src := range map[string]string{"one function": one, "a helper": two} {
			if got := taintRule(t, "a.py", src, "TAINT-004"); got != c.want {
				t.Errorf("%s, %s: reported %v, want %v\n%s", name, where, got, c.want, strings.TrimPrefix(src, pathHead))
			}
		}
	}
}

// Only the framework's abort leaves.
func TestPythonPathCheckNeedsAnAbortThatLeaves(t *testing.T) {
	src := strings.Replace(pathHead, ", abort", "", 1) + "from notes import abort\n\n\ndef show():\n    name = request.args['name']\n    full = (ROOT / name).resolve()\n    if not full.is_relative_to(ROOT):\n        abort(404)\n    return open(full).read()\n"
	if !taintRule(t, "a.py", src, "TAINT-004") {
		t.Error("not reported")
	}
}

// The folder is often handed to the function that checks, or kept in an object.
func TestPythonPathCheckOfAFolderHandedIn(t *testing.T) {
	const check = "    full = (root / name).resolve()\n    if not full.is_relative_to(root):\n        raise ValueError('outside')\n"
	for name, c := range map[string]struct {
		src  string
		want bool
	}{
		"opens":                      {"def read(root, name):\n" + check + "    return open(full).read()\n\n\ndef show():\n    return read(ROOT, request.args['name'])\n", false},
		"returns":                    {"def inside(root, name):\n" + check + "    return full\n\n\ndef show():\n    full = inside(ROOT, request.args['name'])\n    return open(full).read()\n", false},
		"an object's folder":         {"class Notes:\n    def read(self, name):\n        full = (self.root / name).resolve()\n        if not full.is_relative_to(self.root):\n            raise ValueError('outside')\n        return open(full).read()\n\n\ndef show():\n    return Notes().read(request.args['name'])\n", false},
		"returns before the check":   {"def inside(root, name):\n    full = (root / name).resolve()\n    if QUICK:\n        return full\n    if not full.is_relative_to(root):\n        raise ValueError('outside')\n    return full\n\n\ndef show():\n    full = inside(ROOT, request.args['name'])\n    return open(full).read()\n", true},
		"returns without a check":    {"def inside(root, name):\n    return (root / name).resolve()\n\n\ndef show():\n    full = inside(ROOT, request.args['name'])\n    return open(full).read()\n", true},
		"the folder is the client's": {"def show():\n    root = Path(request.args['root'])\n    name = request.args['name']\n" + check + "    return open(full).read()\n", true},
	} {
		if got := taintRule(t, "a.py", pathHead+c.src, "TAINT-004"); got != c.want {
			t.Errorf("%s: reported %v, want %v", name, got, c.want)
		}
	}
}

// Each function looks at its own checks only, and each binding at those before the next one.
func TestPythonPathChecksCostGrowsWithTheFile(t *testing.T) {
	const body = "    full = (ROOT / name).resolve()\n    try:\n        full.relative_to(ROOT)\n    except ValueError:\n        return None\n    open(full)\n"
	for name, build := range map[string]func(n int) string{
		"many functions": func(n int) string {
			return strings.Repeat("def read(name):\n"+body+"\n\n", n)
		},
		"many functions that end with the try": func(n int) string {
			return strings.Repeat("def check(full):\n    try:\n        full.relative_to(ROOT)\n    except ValueError:\n        return None\n\n\n", n) +
				"def read(name):\n    full = (ROOT / name).resolve()\n    open(full)\n"
		},
		"many blocks that end with the try": func(n int) string {
			return "def read(name):\n    full = (ROOT / name).resolve()\n" +
				strings.Repeat("    if A:\n        try:\n            full.relative_to(ROOT)\n        except ValueError:\n            return None\n", n) + "    open(full)\n"
		},
		"one function": func(n int) string {
			return "def show():\n    name = request.args['name']\n" + strings.Repeat(body, n)
		},
		"many checks of one value": func(n int) string {
			return "def show():\n    name = request.args['name']\n" + body + strings.Repeat("    if not full.is_relative_to(ROOT):\n        return None\n", n)
		},
	} {
		cost := func(n int) int64 {
			stop := workcount.Start()
			taintRule(t, "a.py", pathHead+build(n), "TAINT-004")
			return stop()[workcount.UseScan]
		}
		small, large := cost(50), cost(200)
		if small == 0 || large > 6*small {
			t.Errorf("%s: %d steps for 50, %d for 200", name, small, large)
		}
	}
}
