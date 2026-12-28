package shellcmd

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// An escape protects nothing inside single quotes of the shell.
func TestEscapeInQuotes(t *testing.T) {
	for _, c := range []struct {
		path, src string
		want      bool
	}{
		{"a.rb", "def a(x)\n  名前 = Shellwords.escape(x)\n  system(\"echo '#{名前}'\")\nend\n", true},
		{"a.rb", "def a(x)\n  名前 = Shellwords.escape(x)\n  system(\"echo #{名前}\")\nend\n", true},
		{"a.rb", "def a(x, y)\n  n = Integer(x)\n  /(?<=a)(?<n>.*)/ =~ y\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x)\n  n = \"\\x25c\" % Integer(x)\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x)\n  n = \"%\\x63\" % Integer(x)\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x)\n  n = \"'%s'\" % Shellwords.escape(x)\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x)\n  n = \"%s\" % Shellwords.escape(x)\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x)\n  n = Shellwords.escape(x)\n  system(%(echo '#{n}'))\nend\n", true},
		{"a.rb", "def a(x)\n  n = Shellwords.escape(x)\n  system(%Q{echo '#{n}'})\nend\n", true},
		{"a.rb", "def a(x)\n  n = Shellwords.escape(x)\n  system(\"echo \" + %('#{n}'))\nend\n", true},
		{"a.rb", "def a(x)\n  n = Integer(x)\n  system(%(kill '#{n}'))\nend\n", true},
		{"a.py", "def a(x):\n    n = shlex.quote(x)\n    os.system(f\"echo '{n}'\")\n", true},
		{"a.py", "def a(x):\n    n = shlex.quote(x)\n    os.system(f\"echo {n}\")\n", false},
		{"a.py", "def a(x):\n    os.system(\"echo '%s'\" \\\n              % shlex.quote(x))\n", true},
		{"a.rb", "def a(x)\n  system(%(echo '#{Shellwords.escape(x)}'))\nend\n", true},
		{"a.rb", "def a(x)\n  system(%(echo #{Shellwords.escape(x)}))\nend\n", false},
		{"a.py", "def a(x, hs):\n    n = shlex.quote(x)\n    for h in hs:\n        os.system(f\"echo '{n}'\")\n        n = int(h)\n", true},
		{"a.py", "def a(x):\n    n = int(x)\n    os.system(f\"echo '{n}'\")\n", false},
		{"a.py", "def a(x, y):\n    n = shlex.quote(x)\n    m = int(y)\n    os.system(f\"echo {n} '{m}'\")\n", false},
		{"a.php", "<?php\nfunction a($x) {\n  $n = escapeshellarg($x);\n  exec(\"echo '$n'\");\n}\n", true},
		{"a.py", "def a(x):\n    os.system(\"echo '%s'\" % shlex.quote(x))\n", true},
		{"a.py", "def a(x):\n    os.system(\"echo 'a' %s\" % shlex.quote(x))\n", false},
		{"a.py", "def a(x):\n    os.system(f\"\"\"echo \"{shlex.quote(x)}\" \"\"\")\n", true},
		{"a.py", "def a(x):\n    os.system(f\"\"\"echo \"a\" {shlex.quote(x)} \"\"\")\n", false},
		{"a.py", "def a(x):\n    os.system(f'''echo '{shlex.quote(x)}' ''')\n", true},
		{"a.py", "def a(x):\n    os.system(\"\" f\"echo '{shlex.quote(x)}'\")\n", true},
		{"a.py", "def a(x):\n    os.system(  # \"\n        \"echo '%s'\" % shlex.quote(x))\n", true},
		{"a.py", "def a(x):\n    os.system(  # it's fine\n        \"echo %s\" % shlex.quote(x))\n", false},
		{"a.rb", "def a(x)\n  n = Integer(x) rescue x\n  system(\"kill #{n}\")\nend\n", true},
		{"a.py", "def a(x):\n    os.system(\"echo '100%%' %s\" % shlex.quote(x))\n", false},
		{"a.rb", "def Integer(x) = x\n\ndef a(x)\n  n = Integer(x)\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x, y)\n  n = Shellwords.escape(x)\n  m = Integer(y)\n  system(\"echo #{n} '#{m}' #{n}\")\nend\n", true},
		{"a.rb", "def a(x, y)\n  n = Shellwords.escape(x)\n  m = Integer(y)\n  system(\"echo #{n} #{m} '#{n}'\")\nend\n", true},
		{"a.rb", "def a(x)\n  n = \"%cid\" % Integer(x)\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x)\n  n = \"%<n>c\" % { n: Integer(x) }\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x)\n  n = \"%-3c\" % Integer(x)\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x, y)\n  n = \"%d\" % x.to_i\n  n << y\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x)\n  n = x.to_i\n  use(n)\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x)\n  n = Integer(x)\n  use(n)\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x)\n  n = \"%d\" % x.to_i\n  use(n)\n  system(\"echo #{n}\")\nend\n", true},
		{"a.rb", "def a(x)\n  system(\"echo '#{Shellwords.escape(x)}'\")\nend\n", true},
		{"a.py", "def a(x):\n    os.system(f\"echo '{shlex.quote(x)}'\")\n", true},
		{"a.py", "def a(x):\n    os.system(f\"echo {shlex.quote(x)}\")\n", false},
		{"a.py", "def a(x):\n    os.system('echo ' + shlex.quote(x))\n", false},
		{"a.py", "def a(x):\n    os.system(f\"echo '{int(x)}'\")\n", false},
		{"a.py", "def a(x):\n    os.system(f\"echo \\\"don't\\\" {shlex.quote(x)}\")\n", false},
		{"a.py", "def a(x):\n    os.system(f\"echo \\\"{shlex.quote(x)}\\\"\")\n", true},
		{"a.py", "def a(x):\n    os.system(f'echo \"{shlex.quote(x)}\"')\n", true},
		{"a.py", "def a(x):\n    os.system(f'echo \"{int(x)}\"')\n", false},
		{"a.rb", "def a(x)\n  n = \"#{Integer(x)}\"\n  system(\"echo '#{n}'\")\nend\n", true},
		{"a.rb", "def a(x)\n  n = \"#{Shellwords.escape(x)}\"\n  system(\"echo '#{n}'\")\nend\n", true},
		{"a.py", "def a(x):\n    os.system(f'echo \"$(echo \"{shlex.quote(x)}\")\"')\n", true},
		{"a.py", "def a(x):\n    os.system(f'echo \"$(date)\" {shlex.quote(x)}')\n", false},
		{"a.py", "def a(x):\n    os.system(f'echo \"$(cat (a) {shlex.quote(x)}) b\"')\n", false},
		{"a.py", "def a(x):\n    os.system(f'echo \"$(date) {shlex.quote(x)}\"')\n", true},
		{"a.py", "def a(x):\n    os.system(f'echo \"`date` {shlex.quote(x)}\"')\n", true},
		{"a.py", "def a(x):\n    os.system(f'echo \"`cat {shlex.quote(x)}`\"')\n", true},
		{"a.py", "def a(x):\n    os.system(f'echo \"\\\\$(text {shlex.quote(x)})\"')\n", true},
		{"a.py", "def a(x):\n    os.system(r'echo \\\\\"' + shlex.quote(x) + '\"')\n", true},
		{"a.py", "def a(x):\n    os.system('find . -name ' + shlex.quote(x) + ' -exec rm {} \\\\;')\n", false},
		{"a.py", "def a(x):\n    os.system('find . -name ' + shlex.quote(x) + ' -exec rm \"{}\" \\\\;')\n", false},
		{"a.rb", "def a(x)\n  system(\"echo \\`#{Shellwords.escape(x)}\\`\")\nend\n", true},
		{"a.py", "def a(x):\n    os.system('echo \\x22' + shlex.quote(x) + '\"')\n", true},
		{"a.rb", "def a(x)\n  system(\"echo \\u{2764} #{Shellwords.escape(x)}\")\nend\n", false},
		{"a.rb", "def a(x)\n  system(\"echo \\u{22}#{Shellwords.escape(x)}\\u{22}\")\nend\n", true},
		{"a.py", "def a(x):\n    os.system('printf \\x1b[0m' + shlex.quote(x))\n", false},
		{"a.py", "def a(x):\n    os.system('ls ' + shlex.quote(x) + '\\n')\n", false},
		{"a.py", "def a(x):\n    os.system(f'echo `date` {shlex.quote(x)}')\n", false},
		{"a.py", "def a(x):\n    os.system(f'kill $(cat {shlex.quote(x)})')\n", false},
		{"a.php", "<?php\nfunction a($x) {\n  exec(\"echo '\" . escapeshellarg($x) . \"'\");\n}\n", true},
	} {
		if got := len(ScanFile(c.path, lexctx.LangFromPath(c.path), []byte(c.src))) > 0; got != c.want {
			t.Errorf("reported = %v, want %v\n%s", got, c.want, c.src)
		}
	}
}

// Neither the calls nor the variables of a file make it slow to read.
func TestManyCommands(t *testing.T) {
	for name, line := range map[string]string{"a.py": "os.system(cmd + str(n))\n", "a.rb": "v%d = Integer(x)\nsystem(\"echo #{v%[1]d}\")\n", "A.java": "    Runtime.getRuntime().exec(\"x \" + n);\n", "a.go": "fmt.Sprintf(\"%d\", n) + "} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 700, func(n int) func() {
				var b strings.Builder
				if name == "A.java" {
					b.WriteString("class A {\n  void z(long n) {\n")
				}
				if name == "a.go" {
					b.WriteString("package a\n\nimport \"fmt\"\n\nfunc z(n int) {\n\texec.Command(\"sh\", \"-c\", ")
				}
				for i := range n {
					if name == "a.rb" {
						fmt.Fprintf(&b, line, i)
					} else {
						b.WriteString(line)
					}
				}
				if name == "A.java" {
					b.WriteString("  }\n}\n")
				}
				if name == "a.go" { // one long command
					b.WriteString("\"\").Run()\n}\n")
				}
				src := []byte(b.String())
				return func() { ScanFile(name, lexctx.LangFromPath(name), src) }
			})
		})
	}
}
