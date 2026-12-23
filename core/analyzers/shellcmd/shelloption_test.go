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
		{"off, empty text", "{ shell: '' }", false},
		{"off, with a spread further in", "{ shell: false, env: { ...process.env, A: '1' } }", false},
		{"off, with comments", "{\n  // shell: true, don't\n  shell: false, // no shell: true\n}", false},
		{"off, a quoted key", "{ 'shell': false }", false},
		{"the shell of something else", "{ env: { shell: name } }", false},
		{"another option", "{ windowsShell: true, shellPath: p }", false},
		{"on", "{ shell: true }", true},
		{"on, a quoted key", "{ 'shell': true }", true},
		{"on, a double-quoted key", "{ \"shell\": true }", true},
		{"a shell as text", "{ shell: '/bin/bash' }", true},
		{"a shell as double-quoted text", "{ shell: \"/bin/sh\" }", true},
		{"off, then a shell as text", "{ shell: false, shell: '/bin/bash' }", true},
		{"on, then off", "{ shell: true, shell: false }", false},
		{"on, below a comment", "{\n  // needs a shell\n  shell: true }", true},
		{"the variable shell", "{ cwd: dir, shell }", true},
		{"off, empty double-quoted text", "{ shell: \"\" }", false},
		{"only a spread", "{ ...opts }", false},
		{"an empty entry", "{ cwd: dir, , shell: true }", true},
		{"brackets that do not match", "{ shell: true ]", true},
		{"named only in a text", "withEnv('shell: true')", false},
		{"text that names the option", "{ title: 'x', note: 'shell' }", false},
		{"one of two objects", "win ? { shell: true } : {}", true},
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
