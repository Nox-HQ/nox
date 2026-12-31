package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func shellClasses(src string) string {
	var got []string
	for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.sh", lexctx.LangShell, []byte("#!/bin/bash\n"+src+"\n"))) {
		got = append(got, string(f.Sink.VulnClass))
	}
	return strings.Join(got, " ")
}

// A host check counts to the end of its block, and only if it stops the script (#1511).
func TestShellHostCheckThatMayNotRun(t *testing.T) {
	const (
		arms  = "case \"$url\" in\n  https://api.example.com/*) ;;\n"
		check = arms + "  *) echo no; exit 1 ;;\nesac"
		fetch = "\ncurl \"$url\""
	)
	for body, silent := range map[string]bool{
		check + fetch: true,
		"if [ -n \"$S\" ]; then\n" + check + fetch + "\nfi":               true,
		"if a; then b; fi\n" + check + fetch:                              true,
		"echo if\n" + check + "\necho fi done }" + fetch:                  true,
		check + "\nif a; then b; elif c; then d; else e; fi" + fetch:      true,
		check + "\nfor x in 1 2; do y; done\nwhile a; do b; done" + fetch: true,
		check + "\nf() { g; }\nfunction h { i; }" + fetch:                 true,
		check + "\na=(1 if 2)\nb=$(c | d)\n[[ $a =~ ^(x|y)$ ]]" + fetch:   true,
		"a && B=1\n" + check + fetch:                                      true,
		check + " || true" + fetch:                                        true,
		check + " 2>&1" + fetch:                                           true,
		"\"./tool\" if\n" + check + fetch:                                 true,
		"a=(\n  if\n  done\n)\n" + check + fetch:                          true,
		"# if\n" + check + fetch:                                          true,
		arms + "  *)\n    echo no >&2\n    exit 1\n    ;;\nesac" + fetch:  true,
		arms + "  *) { echo no; exit 1; } ;;\nesac" + fetch:               true,
		arms + "  *) echo no >&2 && exit 1 ;;\nesac" + fetch:              true,
		"case \"$m\" in\n  a) b ;;\nesac\n" + check + fetch:               true,
		"x() {\n" + check + "\n}\n" + check + fetch:                       true,

		fetch: false,
		"if [ -n \"$S\" ]; then\n" + check + "\nfi" + fetch:                false,
		"if a; then b; else\n" + check + "\nfi" + fetch:                    false,
		"if a; then\n" + check + "\nelse" + fetch + "\nfi":                 false,
		"if a; then\n" + check + "\nelif b; then" + fetch + "\nfi":         false,
		"while read x; do\n" + check + "\ndone" + fetch:                    false,
		"until a; do\n" + check + "\ndone" + fetch:                         false,
		"for x in 1 2; do\n" + check + "\ndone" + fetch:                    false,
		"select x in 1 2; do\n" + check + "\ndone" + fetch:                 false,
		"(\n" + check + "\n)" + fetch:                                      false,
		"[ -z \"$S\" ] || {\n" + check + "\n}" + fetch:                     false,
		"[ -n \"$S\" ] && \\\n" + check + fetch:                            false,
		"chk() {\n" + check + "\n}" + fetch:                                false,
		"function chk {\n" + check + "\n}" + fetch:                         false,
		"case \"$m\" in\na)\n" + check + "\n;;\nesac" + fetch:              false,
		"case \"$m\" in\na)\n" + check + "\n;;\nb)" + fetch + "\n;;\nesac": false,
		"cat <<E\n" + check + "\nE" + fetch:                                false,
		check + " | cat" + fetch:                                           false,
		check + " &" + fetch:                                               false,
		"cat f |\n" + check + fetch:                                        false,
		check + "\nfi" + fetch:                                             false,
		"if a; then\n" + check + fetch:                                     false,

		arms + "  *) echo no ;;\nesac" + fetch:                                             false,
		arms + "  *) echo \"no exit 1\" ;;\nesac" + fetch:                                  false,
		arms + "  *) echo no # exit 1\n  ;;\nesac" + fetch:                                 false,
		arms + "  *) echo exit 1 ;;\nesac" + fetch:                                         false,
		arms + "  *) [ -n \"$S\" ] && exit 1 ;;\nesac" + fetch:                             false,
		arms + "  *) ok || exit 1 ;;\nesac" + fetch:                                        false,
		arms + "  *) if a; then exit 1; fi ;;\nesac" + fetch:                               false,
		arms + "  *) (exit 1) ;;\nesac" + fetch:                                            false,
		arms + "  *) f() { exit 1; } ;;\nesac" + fetch:                                     false,
		arms + "  *) function f { exit 1; } ;;\nesac" + fetch:                              false,
		"if a; then b; done\n" + check + fetch:                                             false,
		arms + "  *) a && { exit 1; } ;;\nesac" + fetch:                                    false,
		arms + "  b) exit 1 ;;\nesac" + fetch:                                              false,
		arms + "  http*) ;;\n  *) exit 1 ;;\nesac" + fetch:                                 false,
		"case \"$other\" in\n  https://a.b/*) ;;\n  *) exit 1 ;;\nesac" + fetch:            false,
		"case \"$url\" in\n  https://a.b/*|https://c.d*) ;;\n  *) exit 1 ;;\nesac" + fetch: false,
	} {
		t.Run(body, func(t *testing.T) {
			if got := shellClasses("url=$1\n" + body); (got == "") != silent {
				t.Errorf("found %q, want it silent: %v", got, silent)
			}
		})
	}
}

// exec hands a quoted argument to the program the script names (#1457).
func TestShellExecOfAFixedProgram(t *testing.T) {
	for body, silent := range map[string]bool{
		"dir=\"${TOOL_DIR:?}\"\nexec \"$dir/tool\" \"$@\"":       true,
		`exec "$dir/tool" verify "$@"`:                           true,
		"exec \"$dir/tool\" verify \\\n  --x \\\n  \"$@\"":       true,
		`exec tool "$1" --to="${2:-x}"`:                          true,
		"a=$1\nexec tool \"$a\"":                                 true,
		`exec "$(dirname "$0")/tool" "$@"`:                       true,
		`exec "${0%/*}/tool" "$@"`:                               true,
		`exec /usr/bin/env A="$B" tool "$@"`:                     true,
		`exec sudo -u www tool "$1"`:                             true,
		`exec timeout -k 5 10 tool "$1"`:                         true,
		`exec bash -x run.sh "$@"`:                               true,
		`exec java --add-exports=a/b=ALL -jar "$dir/x.jar" "$@"`: true,
		`exec python3.12 -u -m tool "$@"`:                        true,

		`exec "$1"`:                                     false,
		`exec "$@"`:                                     false,
		"exec \\\n  \"$1\"":                             false,
		`exec "/opt/$1" x`:                              false,
		"d=$1\nexec \"$d/tool\"":                        false,
		`exec "$tool" "$1"`:                             false,
		`exec tool $1`:                                  false,
		"exec tool \\\n  $1":                            false,
		`exec tool "a"$1`:                               false,
		"a=$1\nexec tool $a":                            false,
		"exec tool \"$(eval $1)\"":                      false,
		"exec tool \"`eval $1`\"":                       false,
		`exec bash -c "$1"`:                             false,
		`exec bash -xc "$1"`:                            false,
		`exec bash --rcfile a "$1"`:                     false,
		`exec python3 "$1"`:                             false,
		`exec node -e "$1"`:                             false,
		`exec node -u "$1"`:                             false,
		`exec python3 "$script" "$@"`:                   false,
		`exec python3 -W ignore "$1"`:                   false,
		`exec env -S "perl -e system(@ARGV)" tool "$1"`: false,
		`exec env -vS "bash -c" "$1"`:                   false,
		`exec java "$@" -jar x.jar`:                     false,
		`exec java Main x "$1"`:                         false,
		`exec java "$@"`:                                false,
		`exec java -jar "$1"`:                           false,
		`exec java -jar "$x" "$1"`:                      false,
		`exec xvfb-run java "$@"`:                       false,
		`exec env "$1"`:                                 false,
		`exec env -S "$1"`:                              false,
		`exec env "$1" tool`:                            false,
		`exec env bash -c "$1"`:                         false,
		`exec timeout 5 "$1"`:                           false,
		`exec sudo "$1"`:                                false,
		`exec git "$1"`:                                 false,
		`exec git -c "$1" fetch`:                        false,
		`exec /usr/bin/git clone --upload-pack="$1" x`:  false,
		`exec tar --checkpoint-action="$1" -xf a.tar`:   false,
		`exec tar "$@"`:                                 false,
		`exec rsync -e "$1" a b`:                        false,
		`exec sqlite3 "$1"`:                             false,
		`exec curl "$1"`:                                false,
		`exec sudo git "$1"`:                            false,
		`exec ssh host "$1"`:                            false,
		`exec xargs "$1"`:                               false,
		`exec -a name "$1"`:                             false,
		`exec tool a || sh -c "$1"`:                     false,
		`bash -c "$1"`:                                  false,
		`eval "$1"`:                                     false,
	} {
		t.Run(body, func(t *testing.T) {
			if got := shellClasses(body); (got == "") != silent {
				t.Errorf("found %q, want it silent: %v", got, silent)
			}
		})
	}
}
