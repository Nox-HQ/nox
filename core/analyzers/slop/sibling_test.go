package slop

import (
	"slices"
	"testing"
)

// Python looks for an import in the directory of the script it runs first, so a
// module beside the importing file is local, whatever directory that is (#1357).
func TestScanSiblingModuleIsLocal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"a file beside it", map[string]string{"ci/tools/run.py": "import gatelib\n", "ci/tools/gatelib.py": ""}, nil},
		{"from a file beside it", map[string]string{"ci/tools/run.py": "from gatelib import x\n", "ci/tools/gatelib.py": ""}, nil},
		{"a package beside it", map[string]string{"ci/__init__.py": "", "ci/tools/run.py": "import gatelib.x\n", "ci/tools/gatelib/__init__.py": ""}, nil},
		{"in a folder at the top", map[string]string{"scripts/gatelib_test.py": "import gatelib\n", "scripts/gatelib.py": ""}, nil},
		{"beside a package's module", map[string]string{"ci/tools/__init__.py": "", "ci/tools/run.py": "import gatelib\n", "ci/tools/gatelib.py": ""}, []string{"gatelib"}},
		{"beside a package's script", map[string]string{"ci/tools/__init__.py": "", "ci/tools/run.py": "import gatelib\n\nif __name__ == '__main__':\n    gatelib.run()\n", "ci/tools/gatelib.py": ""}, nil},
		{"one directory up", map[string]string{"ci/tools/run.py": "import gatelib\n", "ci/gatelib.py": ""}, []string{"gatelib"}},
		{"in another directory", map[string]string{"ci/tools/run.py": "import gatelib\n", "ci/other/gatelib.py": ""}, []string{"gatelib"}},
		{"in a directory below", map[string]string{"ci/tools/run.py": "import gatelib\n", "ci/tools/sub/gatelib.py": ""}, []string{"gatelib"}},
		{"a longer name beside it", map[string]string{"ci/tools/run.py": "import gatelib\n", "ci/tools/gatelib_old.py": ""}, []string{"gatelib"}},
		{"the importing file itself", map[string]string{"contrib/__init__.py": "", "contrib/x/socks.py": "import socks\n"}, []string{"socks"}},
		{"not a Python file", map[string]string{"ci/tools/run.py": "import gatelib\n", "ci/tools/gatelib.js": ""}, []string{"gatelib"}},
		{"JavaScript names no neighbour", map[string]string{"ci/tools/run.js": "import x from 'gatelib'\n", "ci/tools/gatelib.js": "", "ci/tools/gatelib.py": ""}, []string{"gatelib"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := findingsFor(t, tc.files); !slices.Equal(got, tc.want) {
				t.Errorf("SLOP-001 packages = %v, want %v", got, tc.want)
			}
		})
	}
}
