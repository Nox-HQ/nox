package shellcmd

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// spawn runs its command through a shell only when its shell option is on. Off
// is a plain false, null or undefined that nothing after it can change; any
// other value may turn the shell on (#1364).
func TestSpawnShellOption(t *testing.T) {
	for _, tc := range []struct {
		name, options string
		reported      bool
	}{
		{"off", "{ shell: false }", false},
		{"off, null", "{ shell: null }", false},
		{"off, undefined", "{ shell: undefined }", false},
		{"off, more options after it", "{ shell: false, cwd: dir }", false},
		{"off, a trailing comma and lines", "{\n  cwd: dir,\n  shell: false,\n}", false},
		{"off, after a spread", "{ ...opts, shell: false }", false},
		{"on", "{ shell: true }", true},
		{"a shell by path", "{ shell: SHELL }", true},
		{"a variable", "{ shell: useShell }", true},
		{"a field", "{ shell: opts.shell }", true},
		{"a name that starts like off", "{ shell: falseByDefault }", true},
		{"off, or something else", "{ shell: false || opts.shell }", true},
		{"off in one case", "{ shell: win ? true : false }", true},
		{"off, then a spread", "{ shell: false, ...opts }", true},
		{"off, then on", "{ shell: false, shell: true }", true},
		{"off for something else", "{ env: { shell: false }, shell: true }", true},
		{"no option", "{ cwd: dir }", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, call := range []string{"spawn(bin, ['--to', format], ", "child_process.spawnSync(bin, args, "} {
				src := call + tc.options + ");\n"
				if got := len(ScanFile("a.ts", lexctx.LangFromPath("a.ts"), []byte(src))) > 0; got != tc.reported {
					t.Errorf("reported = %v, want %v: %s", got, tc.reported, src)
				}
			}
		})
	}
}
