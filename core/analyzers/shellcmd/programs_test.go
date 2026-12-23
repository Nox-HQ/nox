package shellcmd

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// These tests check the rule instead of a list of cases. They build small
// programs in which n is converted to a number or set to the raw value x, work
// out whether the raw value can reach the command, and expect a finding if so.
//
// A program that fails is a real gap: add it to the cases in neutralized_test.go
// and fix the cause. A new way to bind a name belongs in rebinds below.

// stmtKind is what a statement does with n.
type stmtKind int

const (
	convert stmtKind = iota // n becomes a number
	rebind                  // n becomes a raw value
	read                    // n is only read
	leave                   // may leave the loop or the function
	command                 // n goes into the command
	branch
	loop
	try
)

// statement is one statement; body and other are its blocks.
type statement struct {
	kind        stmtKind
	form        int // which of the forms of its kind
	body, other []statement
}

// states is the set of values n may hold at one point.
type states int

const (
	number states = 1 << iota
	raw
)

// flow follows n through a program.
type flow struct {
	left   states // where a statement may leave the loop
	unsafe bool   // the raw value reaches the command
}

// run returns what n may hold behind the block and anywhere in it, if it holds
// one of in before.
func (f *flow) run(block []statement, in states) (out, seen states) {
	out, seen = in, in
	for _, s := range block {
		switch s.kind {
		case convert:
			out = number
		case rebind:
			out = raw
		case leave:
			f.left |= out
		case command:
			if out&raw != 0 {
				f.unsafe = true
			}
		case branch:
			a, seenA := f.run(s.body, out)
			b, seenB := f.run(s.other, out)
			out, seen = a|b, seen|seenA|seenB
		case loop:
			around := f.left
			for next := states(0); next != out; {
				next = out
				f.left = 0
				end, inside := f.run(s.body, out)
				out |= end | f.left
				seen |= inside
			}
			f.left = around
		case try: // it may stop anywhere in the body
			end, inside := f.run(s.body, out)
			b, seenB := f.run(s.other, inside)
			out, seen = end|b, seen|inside|seenB
		}
		seen |= out
	}
	return out, seen
}

// grammar is how a language writes the statements. In a form that spans several
// lines, @ stands for the indentation.
type grammar struct {
	name, path                       string
	open, end                        string // around the program
	convert, command                 string
	rebinds, reads, leaves           []string
	branch, orElse, try, catch, pass string
	loops                            []string
	word                             bool // blocks by indentation, without braces
}

var grammars = []grammar{
	{
		name: "python", path: "a.py", word: true,
		open: "def a(n, x, hs):\n", convert: "n = int(x)", command: "os.system('kill ' + str(n))",
		rebinds: []string{
			"n = x", "n, h = x", "(n, h) = x", "h, n = x", "[n, h] = x", "n, *h = x", "*n, h = x", "h, *n = x", "(*n, h) = x", "[*n, h] = x",
			"*h, (n, m) = x", "h, (*n, m) = x", "n = m = x", "m = n = x", "n: str = x", "(n) = x", "n += x", "m = 1; n, h = x",
			"for n in x: pass", "for *n, h in x: pass", "for h, n in x: pass", "with f(x) as n: pass", "with f(x) as (n, h): pass",
			"if (n := x): pass", "try: f()\n@except E as n: pass", "match x:\n@    case n: pass",
			"n \\\n@    = x", "n, \\\n@    h = x", "m = n \\\n@    = x", "m = (n, h) \\\n@    = x", "(\n@    n,\n@    h,\n@) = x",
		},
		reads: []string{
			"log(n)", "print(n)", "assert n", "m = f(n=n)", "m = n if ok else 0", "m = [k for k in n]", "m = {n: 1, 2: n}", "m = 2 * n", "m = -n",
			"if n > 1 and n: pass", "m = [\n@    n,\n@]", "m = f(\n@    1,\n@    n\n@)", "m = (1 +\n@     n)", "m = 1 + \\\n@    n", "m = 2 \\\n@    * n",
		},
		leaves: []string{"if ok: return", "if ok:\n@    return", "if ok:\n@    yield", "if ok:\n@    raise", "if ok:\n@    break", "if ok:\n@    continue"},
		branch: "if ok:", orElse: "else:", try: "try:", catch: "except E:", pass: "pass",
		loops: []string{"for h in hs:", "while ok:", "async for h in hs:", "for i, h in enumerate(hs):"},
	},
	{
		name: "javascript", path: "a.js",
		open: "function a(n, x, hs) {\n", end: "}\n", convert: "n = parseInt(x);", command: "execSync('kill ' + n);",
		rebinds: []string{
			"n = x;", "[n] = x;", "[m, n] = x;", "[n = 1] = x;", "[...n] = x;", "[m, ...n] = x;", "[[n], m] = x;", "({ n } = x);", "({ n, m } = x);",
			"({ a: n } = x);", "({ n = 1 } = x);", "({ m, ...n } = x);", "({ a: { n } } = x);", "({\n@  n,\n@} = x);", "(n) = x;", "m = n = x;", "m = 1, n = x;",
			"n ||= x;", "n &&= x;", "n ??= x;", "n += x;", "for (n of x) log();", "for (n in x) log();", "for ([n] of x) log();", "n\n@  = x;", "m = n\n@  = x;",
			"i++\n@[n, m] = x;", "i--\n@n = x;",
		},
		reads: []string{
			"log(n);", "m = ok ? n : 0;", "m = [n, 1];", "m = { n };", "if (n > 1) log();", "m = n + 1;", "i++;", "m =\n@  n;", "m = 2\n@  * n;",
			"m = ok ?\n@  n : 0;", "log(\n@  n,\n@  1\n@);",
		},
		leaves: []string{"if (ok) return;", "if (ok)\n@  return", "if (ok) throw e;", "if (ok) break;"},
		branch: "if (ok)", orElse: "else", try: "try", catch: "catch (e)",
		loops: []string{"for (const h of hs)", "while (ok)", "for (let i = 0; i < 3; i++)", "for (const h in hs)"},
	},
	{
		name: "php", path: "a.php",
		open: "<?php\nfunction a($n, $x, $hs) {\n", end: "}\n", convert: "$n = intval($x);", command: `system("kill $n");`,
		rebinds: []string{
			"$n = $x;", "[$n, $m] = $x;", "[$m, $n] = $x;", "[[$n], $m] = $x;", `["a" => $n] = $x;`, "list($n, $m) = $x;", "list(, $n) = $x;", "$m = $n = $x;",
			"$n .= $x;", "$n ??= $x;", "$n\n@  = $x;", "foreach ($x as $n) echo 1;", "foreach ($x as $k => $n) echo 1;", "foreach ($x as [$n, $m]) echo 1;",
			"preg_match($p, $x, $n);",
		},
		reads:  []string{"echo $n;", "$m = $ok ? $n : 0;", "$m = [$n, 1];", "if ($n > 1) echo 1;", "$m = 'a' .\n@  $n;", "$m =\n@  $n;", "$m = 2\n@  * $n;", "$i++;"},
		leaves: []string{"if ($ok) return;", "if ($ok) break;"},
		branch: "if ($ok)", orElse: "else", try: "try", catch: "catch (E $e)",
		loops: []string{"foreach ($hs as $h)", "while ($ok)", "for ($i = 0; $i < 3; $i++)", "foreach ($hs as $k => $h)"},
	},
	{
		name: "java", path: "A.java",
		open: "class A {\n  void a(String n, String x) {\n", end: "  }\n}\n", convert: "n = Integer.parseInt(x);", command: `Runtime.getRuntime().exec("kill " + n);`,
		rebinds: []string{"n = x;", "n += x;", "n = (x);", "n = m = x;", "m = n = x;", "m = 1; n = x;", "n\n@  = x;", "for (n = x; ok; ) log();", "if ((n = x) != null) log();"},
		reads:   []string{"log(n);", "m = ok ? n : 0;", "if (n > 1) log();", "i++;", "m =\n@  n;", "m = 2\n@  * n;", "log(\n@  n,\n@  1);"},
		leaves:  []string{"if (ok) return;", "if (ok) break;"},
		branch:  "if (ok)", orElse: "else", try: "try", catch: "catch (E e)",
		loops: []string{"for (String h : hs)", "while (ok)", "for (int i = 0; i < 3; i++)", "for (var h : hs)"},
	},
	{
		name: "csharp", path: "a.cs",
		open: "class A {\n  void B(string n, string x) {\n", end: "  }\n}\n", convert: "n = int.Parse(x);", command: `Process.Start("cmd.exe", "/c", "kill " + n);`,
		rebinds: []string{
			"n = x;", "n += x;", "n ??= x;", "@n = x;", "m = n = x;", "(n, m) = x;", "(m, n) = x;", "(n, _) = x;", "((n, m), h) = x;", "n\n@  = x;",
			"Read(out n);", "Read(ref n);", "if (F(x, out n)) Log();",
		},
		reads:  []string{"Log(n);", "m = ok ? n : 0;", "if (n > 1) Log();", "i++;", "m =\n@  n;", "m = 2\n@  * n;", "Log(\n@  n,\n@  1);"},
		leaves: []string{"if (ok) return;", "if (ok) break;"},
		branch: "if (ok)", orElse: "else", try: "try", catch: "catch (E e)",
		loops: []string{"foreach (var h in hs)", "while (ok)", "for (int i = 0; i < 3; i++)", "foreach (string h in hs)"},
	},
	{
		name: "go", path: "a.go",
		open: "package a\n\nfunc a(n, x string, hs []string) {\n", end: "}\n", convert: "n, _ = strconv.Atoi(x)", command: `exec.Command("sh", "-c", "kill "+n).Run()`,
		rebinds: []string{
			"n = x", "n += x", "n, m = x, x", "m, n = x, x", "m, n, k = x, x, x", "n, ok = x.(string)", "i++\n@n, m = x, x", "i--\n@n, m = x, x",
			"for _, n = range xs {\n@}", "for m, n = range xs {\n@}", "if n = x; ok {\n@}", "f(&n)", "fmt.Sscan(x, &n)",
		},
		reads:  []string{"log(n)", "m := f(n)", "if n > 1 {\n@  log()\n@}", "i++", "i--", "m := 1 +\n@  n", "f(\n@  n,\n@)"},
		leaves: []string{"if ok {\n@  return\n@}", "if ok {\n@  break\n@}"},
		branch: "if ok", orElse: "else",
		loops: []string{"for _, h := range hs", "for ok", "for i := 0; i < 3; i++", "for"},
	},
	{
		name: "kotlin", path: "A.kt",
		open: "fun a(n: String, x: String) {\n", end: "}\n", convert: "n = x.toInt()", command: `Runtime.getRuntime().exec("kill " + n)`,
		rebinds: []string{"n = x", "n += x", "n = m ?: x", "n = if (ok) x else m", "n\n@  = x", "i++\n@n = x"},
		reads:   []string{"log(n)", "val m = if (ok) n else 0", "if (n > 1) log()", "i++", "m =\n@  n", "m = 1 +\n@  n", "log(\n@  n,\n@  1\n@)"},
		leaves:  []string{"if (ok) return", "if (ok) break"},
		branch:  "if (ok)", orElse: "else", try: "try", catch: "catch (e: E)",
		loops: []string{"for (h in hs)", "while (ok)", "for (i in 1..3)", "for ((k, h) in hs)"},
	},
}

// layout is how a program is laid out.
type layout int

const (
	indented layout = iota
	flat            // no indentation
	braceBelow
	oneLine
)

// layouts returns those the language allows.
func (g *grammar) layouts() []layout {
	switch {
	case g.word:
		return []layout{indented}
	case g.name == "go", g.name == "kotlin":
		return []layout{indented, flat}
	}
	return []layout{indented, flat, braceBelow, oneLine}
}

// forms returns the ways to write a simple statement.
func (g *grammar) forms(k stmtKind) []string {
	switch k {
	case convert:
		return []string{g.convert}
	case command:
		return []string{g.command}
	case rebind:
		return g.rebinds
	case leave:
		return g.leaves
	default:
		return g.reads
	}
}

// program writes the block as a whole file.
func (g *grammar) program(block []statement, l layout) string {
	return g.open + g.write(block, 2, l) + g.end
}

func (g *grammar) write(block []statement, depth int, l layout) string {
	indent := strings.Repeat("  ", depth)
	if l == flat || l == oneLine {
		indent = ""
	}
	if g.word && len(block) == 0 {
		return indent + g.pass + "\n"
	}
	var out strings.Builder
	header := func(before, words string) {
		switch {
		case g.word:
			out.WriteString(indent + words + "\n")
		case l == braceBelow:
			if before != "" {
				out.WriteString(indent + before + "\n")
			}
			out.WriteString(indent + words + "\n" + indent + "{\n")
		default:
			out.WriteString(indent + strings.TrimLeft(before+" ", " ") + words + " {\n")
		}
	}
	closing := "}"
	if g.word {
		closing = ""
	}
	for _, s := range block {
		second := ""
		switch s.kind {
		case branch:
			header("", g.branch)
			second = g.orElse
		case loop:
			header("", g.loops[s.form%len(g.loops)])
		case try:
			header("", g.try)
			second = g.catch
		default:
			forms := g.forms(s.kind)
			text := strings.ReplaceAll(forms[s.form%len(forms)], "\n@", "\n"+indent)
			if l == oneLine {
				text = joined(text)
			}
			out.WriteString(indent + text + "\n")
			continue
		}
		out.WriteString(g.write(s.body, depth+1, l))
		if second != "" && (len(s.other) > 0 || s.kind == try) {
			header(closing, second)
			out.WriteString(g.write(s.other, depth+1, l))
		}
		if !g.word {
			out.WriteString(indent + "}\n")
		}
	}
	if l == oneLine {
		return strings.ReplaceAll(strings.TrimSuffix(out.String(), "\n"), "\n", " ") + "\n"
	}
	return out.String()
}

// joined writes a statement so that it can share its line with others.
func joined(text string) string {
	text = strings.NewReplacer("++\n", "++; ", "--\n", "--; ", "\n", " ").Replace(text)
	if strings.HasSuffix(text, ";") || strings.HasSuffix(text, "}") {
		return text
	}
	return text + ";"
}

// reported reports whether the rule finds the command in the program.
func (g *grammar) reported(src string) bool {
	return len(ScanFile(g.path, lexctx.LangFromPath(g.path), []byte(src))) > 0
}

// TestProgramsRebind puts every way to bind a name into every place around the
// command, behind every way to read or leave, which may join its line.
func TestProgramsRebind(t *testing.T) {
	for i := range grammars {
		g := &grammars[i]
		t.Run(g.name, func(t *testing.T) {
			for form := range g.rebinds {
				set, conv, run := statement{kind: rebind, form: form}, statement{kind: convert}, statement{kind: command}
				var before []statement
				for r := range g.reads {
					before = append(before, statement{kind: read, form: r})
				}
				for r := range g.leaves {
					before = append(before, statement{kind: leave, form: r})
				}
				for n, b := range before {
					for m, block := range [][]statement{
						{conv, b, set, run},
						{conv, {kind: branch, body: []statement{b, set}}, run},
						{conv, {kind: loop, form: form, body: []statement{run, b, set}}},
						{conv, {kind: loop, form: form, body: []statement{run, b, set, b}}},
						{conv, {kind: branch, body: []statement{{kind: loop, form: form, body: []statement{run, b, set}}}}},
					} {
						l := g.layouts()[(form+n+m)%len(g.layouts())] // all of them in turn
						if src := g.program(block, l); !g.reported(src) {
							t.Fatalf("not reported:\n%s", src)
						}
					}
				}
			}
		})
	}
}

// maker builds random programs around one command.
type maker struct {
	*rand.Rand
	noTry bool
}

func (m maker) block(depth int, withCommand bool) []statement {
	block := make([]statement, 1+m.IntN(3))
	at := -1
	if withCommand {
		at = m.IntN(len(block))
	}
	simple := []stmtKind{convert, convert, convert, rebind, rebind, read, read, read, leave, leave}
	for i := range block {
		switch {
		case depth > 0 && (i == at && m.IntN(2) == 0 || i != at && m.IntN(3) == 0):
			block[i] = m.compound(depth-1, i == at)
		case i == at:
			block[i] = statement{kind: command}
		default:
			block[i] = statement{kind: simple[m.IntN(len(simple))], form: m.IntN(1 << 16)}
		}
	}
	return block
}

func (m maker) compound(depth int, withCommand bool) statement {
	s := statement{kind: branch + stmtKind(m.IntN(3)), form: m.IntN(4)}
	if s.kind == try && m.noTry {
		s.kind = branch
	}
	inOther := s.kind != loop && withCommand && m.IntN(2) == 0
	s.body = m.block(depth, withCommand && !inOther)
	if inOther || s.kind != loop && m.IntN(2) == 0 {
		s.other = m.block(depth, inOther)
	}
	return s
}

// TestProgramsRandom compares the rule with flow on random programs.
func TestProgramsRandom(t *testing.T) {
	const programs = 1000
	for i := range grammars {
		g := &grammars[i]
		t.Run(g.name, func(t *testing.T) {
			m := maker{rand.New(rand.NewPCG(1, uint64(i))), g.try == ""} //nolint:gosec // the same programs in every run
			unsafe, safe, quiet, missed := 0, 0, 0, ""
			for range programs {
				block := m.block(m.IntN(4), true)
				l := g.layouts()[m.IntN(len(g.layouts()))]
				src := g.program(block, l)
				f := flow{}
				f.run(block, raw)
				reported := g.reported(src)
				switch {
				case !f.unsafe:
					safe++
					if !reported {
						quiet++
					}
				case reported:
					unsafe++
				case missed == "" || len(src) < len(missed):
					missed = src
				}
			}
			if missed != "" {
				t.Errorf("not reported, the shortest of them:\n%s", missed)
			}
			// The rule has to be worth something too: reporting everything would pass
			// the check above.
			if unsafe < programs/3 || quiet < safe/3 {
				t.Errorf("%d unsafe programs; %d of %d safe ones are quiet", unsafe, quiet, safe)
			}
			t.Logf("%d unsafe programs reported; %d of %d safe ones quiet", unsafe, quiet, safe)
		})
	}
}

// TestFlow checks the yardstick of the two tests above.
func TestFlow(t *testing.T) {
	conv, set, run, out := statement{kind: convert}, statement{kind: rebind}, statement{kind: command}, statement{kind: leave}
	in := func(k stmtKind, body ...statement) statement { return statement{kind: k, body: body} }
	orElse := func(k stmtKind, body, other statement) statement {
		return statement{kind: k, body: []statement{body}, other: []statement{other}}
	}
	for _, tc := range []struct {
		name   string
		block  []statement
		unsafe bool
	}{
		{"never converted", []statement{run}, true},
		{"converted", []statement{conv, run}, false},
		{"set again before", []statement{conv, set, run}, true},
		{"set again behind", []statement{conv, run, set}, false},
		{"converted in a branch", []statement{in(branch, conv), run}, true},
		{"converted in both branches", []statement{orElse(branch, conv, conv), run}, false},
		{"set in the other branch", []statement{conv, orElse(branch, set, run)}, false},
		{"set in a branch", []statement{conv, in(branch, set), run}, true},
		{"set later in the loop", []statement{conv, in(loop, run, set)}, true},
		{"set two rounds later", []statement{conv, in(loop, in(branch, run), in(loop, set))}, true},
		{"converted in every round", []statement{in(loop, conv, run, set)}, false},
		{"converted in a loop that may not run", []statement{in(loop, conv), run}, true},
		{"left the loop before the conversion", []statement{conv, in(loop, set, out, conv), run}, true},
		{"left the loop behind the conversion", []statement{conv, in(loop, set, conv, out), run}, false},
		{"left the outer loop, then an inner one", []statement{conv, in(loop, set, out, conv, in(loop, conv)), run}, true},
		{"left the outer loop, not the inner one", []statement{conv, in(loop, set, out, conv, in(loop, conv), run)}, false},
		{"conversion may fail", []statement{in(try, conv), run}, true},
		{"set before the failure", []statement{conv, orElse(try, set, conv), run}, true},
		{"converted when it fails", []statement{orElse(try, conv, conv), run}, false},
		{"set in between", []statement{conv, {kind: try, body: []statement{set, conv}, other: []statement{run}}}, true},
	} {
		f := flow{}
		f.run(tc.block, raw)
		if f.unsafe != tc.unsafe {
			t.Errorf("%s: unsafe = %v, want %v", tc.name, f.unsafe, tc.unsafe)
		}
	}
}
