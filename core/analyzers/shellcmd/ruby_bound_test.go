package shellcmd

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// A value counts as converted if the method never gives its name another one (#1422).
func TestRubyBound(t *testing.T) {
	const run = "system(\"kill #{n}\")\n"
	for src, reported := range map[string]bool{
		"def a(x)\n  n = Integer(x)\n  " + run + "end\n":                                                     false,
		"def a(x)\n  n = x.to_i\n  if n > 1 && ok(n)\n    " + run + "  end\nend\n":                           false,
		"def a(x)\n  n = nil\n  n = Integer(x) if x\n  " + run + "end\n":                                     false,
		"def a(x)\n  n = Integer(x)\n  hs.each do |h|\n    " + run + "    n = h.to_i\n  end\nend\n":          false,
		"def a(x)\n  n = Integer(x)\n  begin\n    " + run + "  rescue E\n    n = 1\n    retry\n  end\nend\n": false,
		"def a(x)\n  hs.each do |h|\n    n = Integer(h)\n    " + run + "  end\nend\n":                        false,
		"def b(n)\n  log(n)\nend\n\ndef a(x)\n  n = Integer(x)\n  " + run + "end\n":                          false,
		"def a(x)\n  n = Shellwords.escape(x)\n  " + run + "end\n":                                           true,
		"def a(x)\n  n = Integer(x)\n  m = Integer(y)\n  system(\"kill #{n} #{m}\")\nend\n":                  false,

		"def a(n)\n  " + run + "end\n":                                                                            true,
		"def a(n)\n  n = Integer(n)\n  " + run + "end\n":                                                          true,
		"def a(x)\n  n = x\n  " + run + "end\n":                                                                   true,
		"def a(x)\n  n = Integer(x)\n  n = x if y\n  " + run + "end\n":                                            true,
		"def a(x)\n  n = Integer(x)\n  hs.each do |h|\n    " + run + "    n = h\n  end\nend\n":                    true,
		"def a(x)\n  n = Integer(x)\n  begin\n    " + run + "  rescue E\n    n = x\n    retry\n  end\nend\n":      true,
		"def a(x)\n  n = Integer(x)\n  hs.each { |n| " + strings.TrimSpace(run) + " }\nend\n":                     true,
		"def a(x)\n  n = Integer(x)\n  n += x\n  " + run + "end\n":                                                true,
		"def a(x)\n  n = Integer(x)\n  n, m = x\n  " + run + "end\n":                                              true,
		"def a(x)\n  n = Integer(x)\n  n ||= x\n  " + run + "end\n":                                               true,
		"def a(x)\n  n = Integer(x)\n  for n in x\n    " + run + "  end\nend\n":                                   true,
		"def a(x)\n  n = Integer(x)\n  begin\n    b\n  rescue E => n\n    " + run + "  end\nend\n":                true,
		"def a(x)\n  n = Shellwords.escape(x)\n  n << x\n  " + run + "end\n":                                      true,
		"def a(x)\n  n = Shellwords.escape(x)\n  n.concat(x)\n  " + run + "end\n":                                 true,
		"def a(x)\n  n = Shellwords.escape(x)\n  change(n)\n  " + run + "end\n":                                   true,
		"def a(x)\n  n = Shellwords.escape(x)\n  m = n\n  m << x\n  " + run + "end\n":                             true,
		"def a(x)\n  n = Shellwords.escape(x)\n  [n].each { |m| m << x }\n  " + run + "end\n":                     true,
		"def a(x)\n  n = Shellwords.escape(x)\n  change(n:)\n  " + run + "end\n":                                  true,
		"def a(x)\n  n = Integer(x)\n  case x\n  in {n:}\n    " + run + "  end\nend\n":                            true,
		"def a(x)\n  n = Integer(x)\n  /(?<n>.*)/ =~ x\n  " + run + "end\n":                                       true,
		"def a(x)\n  n = Integer(x)\n  /(?'n'.*)/ =~ x\n  " + run + "end\n":                                       true,
		"def a(x)\n  m = n = Shellwords.escape(x)\n  m << x\n  " + run + "end\n":                                  true,
		"def a(x)\n  m = n = Integer(x)\n  use(m)\n  " + run + "end\n":                                            false,
		"def a(x)\n  n = \"#{Integer(x)}\"\n  n << x\n  " + run + "end\n":                                         true,
		"def a(x)\n  n = Integer(x).to_s\n  n << x\n  " + run + "end\n":                                           true,
		"def a(x)\n  n = Shellwords.escape(x)\n  m = \"a #{n}\"\n  m << x\n  " + run + "end\n":                    true,
		"def a(x)\n  n = Integer(x)\n  m = n\n  use(m, n:)\n  " + run + "end\n":                                   false,
		"def a(x)\n  n = Integer(x)\n  eval(x)\n  " + run + "end\n":                                               true,
		"def a(x)\n  n = Integer(x)\nend\n\ndef n\n  x\nend\n\n" + run:                                            true,
		"def a(x)\n  hs.each do |h|\n    n = Integer(h)\n  end\n  " + run + "end\n":                               true,
		"def a(x)\n  " + run + "  n = Integer(x)\nend\n":                                                          true,
		"n = x\ndef a(x)\n  n = Integer(x)\nend\n" + run:                                                          true,
		"def a(x)\n  n = Integer(x)\n  system(\"kill #{n} #{x}\")\nend\n":                                         true,
		"def a(x)\n  m = (n = Shellwords.escape(x))\n  m << x\n  " + run + "end\n":                                true,
		"def a(x)\n  n = Shellwords.escape(x)\n  system(\"echo '#{n}'\")\nend\n":                                  true,
		"def a(x)\n  n = Integer(x)\n  system(\"echo '#{n}'\")\nend\n":                                            false,
		"def a(x)\n  n = Shellwords.escape(x)\n  system(\"echo 'a' #{n}\")\nend\n":                                true,
		"def a(x)\n  n = Shellwords.escape(x) if x\n  " + run + "end\n":                                           true,
		"def a(x)\n  n = nil\n  m = [x].map { |v| n = Shellwords.escape(v) }\n  m.first << x\n  " + run + "end\n": true,
		"def a(xs)\n  n = nil\n  xs.each { |v| n = Shellwords.escape(v); log(v) }\n  " + run + "end\n":            true,
		"def a(x)\n  n = \"%c\" % Integer(x)\n  " + run + "end\n":                                                 true,
		"def a(x)\n  n = Integer(x) << 1\n  " + run + "end\n":                                                     false,
		"def a(x)\n  n = Integer(x) << 1 << 2\n  " + run + "end\n":                                                false,
		"def a(x)\n  n = \"\" << 0 + Integer(x)\n  " + run + "end\n":                                              true,
		"def a(x)\n  n = \"\" << Integer(x)\n  " + run + "end\n":                                                  true,
		"def a(x)\n  n = \"%d\" % Integer(x)\n  " + run + "end\n":                                                 false,
		"def a(x)\n  n = [Integer(x), x]\n  " + run + "end\n":                                                     true,
	} {
		if got := len(ScanFile("a.rb", lexctx.LangRuby, []byte(src))) > 0; got != reported {
			t.Errorf("reported = %v, want %v\n%s", got, reported, src)
		}
	}
}

// Whatever a method does around it, one binding to a raw value is reported, and none is not.
func TestRubyBoundRandom(t *testing.T) {
	r := rand.New(rand.NewSource(1422))
	blocks := []string{"if x", "unless x", "while x", "hs.each do |h|", "loop do", "begin", "case x\nwhen 1"}
	for i := range 3000 {
		var out strings.Builder
		raw, open := false, 0
		value := func() string {
			if r.Intn(8) == 0 {
				raw = true
				return []string{"x", "params[:n]", "h.to_s", "read(x)"}[r.Intn(4)]
			}
			return []string{"Integer(x)", "x.to_i", "1", "nil", "params[:n].to_i"}[r.Intn(5)]
		}
		fmt.Fprintf(&out, "def a(x, hs)\nn = %s\n", value())
		for range 1 + r.Intn(6) {
			switch k := r.Intn(4); {
			case k == 0 && open > 0:
				out.WriteString("end\n")
				open--
			case k < 2:
				out.WriteString(blocks[r.Intn(len(blocks))] + "\n")
				open++
			default:
				fmt.Fprintf(&out, "n = %s\n", value())
			}
		}
		out.WriteString("system(\"kill #{n}\")\n")
		if r.Intn(2) == 0 {
			fmt.Fprintf(&out, "n = %s\n", value())
		}
		out.WriteString(strings.Repeat("end\n", open+1))
		if got := len(ScanFile("a.rb", lexctx.LangRuby, []byte(out.String()))) > 0; got != raw {
			t.Fatalf("%d: reported = %v, want %v\n%s", i, got, raw, out.String())
		}
	}
}

func TestRubyBoundIsFast(t *testing.T) {
	testenv.Linear(t, 1250, func(n int) func() {
		src := []byte("def a(x)\n  n = Integer(x)\n" + strings.Repeat("  system(\"kill #{n}\")\n", n) + "end\n")
		return func() {
			if got := ScanFile("a.rb", lexctx.LangRuby, src); len(got) > 0 {
				t.Error("reported")
			}
		}
	})
}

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
		{"a.rb", "def a(x)\n  n = Integer(x)\n  system(%(kill '#{n}'))\nend\n", false},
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
		{"a.rb", "def a(x)\n  n = x.to_i\n  use(n)\n  system(\"echo #{n}\")\nend\n", false},
		{"a.rb", "def a(x)\n  n = Integer(x)\n  use(n)\n  system(\"echo #{n}\")\nend\n", false},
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
		{"a.rb", "def a(x)\n  n = \"#{Integer(x)}\"\n  system(\"echo '#{n}'\")\nend\n", false},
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

// A long command that holds one value many times, or many values, takes no longer than its length.
func TestRubyLongCommand(t *testing.T) {
	for name, one := range map[string]bool{"one value": true, "many values": false} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 400, func(n int) func() {
				var sets, uses strings.Builder
				for i := range n {
					if one {
						i = 0
					}
					fmt.Fprintf(&sets, "  v%d = Integer(x)\n", i)
					fmt.Fprintf(&uses, "#{v%d} ", i)
				}
				src := "def a(x)\n" + sets.String() + "  system(\"echo " + uses.String() + "\")\nend\n"
				c := newCode(lexctx.LangRuby, string(lexctx.MaskNonCode(lexctx.LangRuby, []byte(src))), src)
				at := strings.Index(src, "system")
				*c.ruby = *readRuby(src)
				names := nameRe.FindAllString(uses.String(), -1)
				return func() {
					if !c.rubyNeutralized(at, names) {
						t.Error("reported")
					}
				}
			})
		})
	}
}
