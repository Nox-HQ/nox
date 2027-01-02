package ai

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/internal/workcount"
)

func promptLines(t *testing.T, src string) int {
	t.Helper()
	p := filepath.Join(t.TempDir(), "main.go")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	fs, _, err := NewAnalyzer().ScanArtifacts(context.Background(), []discovery.Artifact{{Path: "main.go", AbsPath: p, Type: discovery.Source}})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range fs.Findings() {
		if f.RuleID == "AI-006" {
			n++
		}
	}
	return n
}

const countHead = "package cli\n\nimport (\n\t\"fmt\"\n\t\"io\"\n\n\t\"shop.example/model/stats\"\n)\n\n"

// A count under %d, in the shapes real programs have: its type is of another package, and names
// and other figures stand beside it (#1657). The package is not read, so the verb in a format that
// is written out is the proof. A text there prints as an error, %!d(string=…), and go vet reports
// it; and this rule is about prompts that a program logs, not about one printed by mistake.
func TestACountUnderANumberVerbIsNoPrompt(t *testing.T) {
	for name, body := range map[string]string{
		"of another package":               "func show(w io.Writer, m stats.Metrics) {\n\tfmt.Fprintf(w, \"  %d instructions across %d sessions\\n\", m.Prompts, m.Sessions)\n}\n",
		"on the next line":                 "func show(w io.Writer, r stats.Report) {\n\tfmt.Fprintf(w, \"\\nSessions: %d instructions; `shop dx` breaks them down\\n\",\n\t\tr.DX.Metrics.Prompts)\n}\n",
		"in a table":                       "func show(w io.Writer, name string, p stats.Metrics) {\n\tfmt.Fprintf(w, \"  %-18s %8d %8.1f %9.1f%% %10s\\n\",\n\t\tname, p.Prompts, p.MedianTurnsPerPrompt, p.FirstTryRatePct, p.Cost())\n}\n",
		"on a line that is given a number": "func show(w io.Writer, m stats.Metrics) {\n//line page.go:900\n\tfmt.Fprintf(w, \"%d\\n\", m.Prompts)\n}\n",
		"in a function that is handed on":  "var run = command(\"show\",\n\tfunc(w io.Writer, m stats.Metrics) {\n\t\tfmt.Fprintf(w, \"%d\\n\", m.Prompts)\n\t})\n",
		"a number of the same file":        "type report struct{ Sessions, Prompts int64 }\n\nfunc show(w io.Writer, r report) {\n\tfmt.Fprintf(w, \"%d\\n\", r.Prompts)\n}\n",
		"with a label of its":              "func show(w io.Writer, b stats.Band) {\n\tfmt.Fprintf(w, \"  %-10s %8d %9.1f%%\\n\", b.Label, b.Prompts, b.RejectRatePct)\n}\n",
	} {
		if got := promptLines(t, countHead+body); got != 0 {
			t.Errorf("%s: %d findings", name, got)
		}
	}
}

// What may print the text of a prompt after all.
func TestAPromptBesideACountStaysReported(t *testing.T) {
	show := func(format, args string) string {
		return "func show(w io.Writer, m stats.Metrics, prompt, text string, n int) {\n\tfmt.Fprintf(w, " + format + ", " + args + ")\n}\n"
	}
	for name, body := range map[string]string{
		"the prompt beside it":             show(`"%d %s\n"`, "m.Prompts, prompt"),
		"the prompt before it":             show(`"%s %d\n"`, "prompt, m.Prompts"),
		"as it is":                         show(`"%v\n"`, "m.Prompts"),
		"in quotes":                        show(`"%q\n"`, "m.Prompts"),
		"as bytes":                         show(`"%x\n"`, "m.Prompts"),
		"the text says what a value is":    show(`"prompt: %s (%d)\n"`, "text, m.Prompts"),
		"another place by its number":      show(`"%[2]s %[1]d\n"`, "m.Prompts, prompt"),
		"a number verb at another value":   show(`"%[2]d %[1]s\n"`, "m.Prompts, n"),
		"another place before it":          show(`"%[2]s %d\n"`, "n, m.Prompts"),
		"a width before it":                show(`"%*s %d\n"`, "n, m.Prompts"),
		"another logger on the line":       "func show(w io.Writer, m stats.Metrics, prompt string) {\n\tlogger.Info(prompt); fmt.Fprintf(w, \"%d\\n\", m.Prompts)\n}\n",
		"another logger around it":         "func show(w io.Writer, m stats.Metrics, prompt string) {\n\tlogger.Info(prompt, func() { fmt.Fprintf(w, \"%d\\n\", m.Prompts) })\n}\n",
		"another logger that ends there":   "func show(w io.Writer, m stats.Metrics, prompt string) {\n\tlogger.Info(\"a\",\n\t\tprompt); fmt.Fprintf(w, \"%d\\n\", m.Prompts)\n}\n",
		"another call that ends there":     "func show(w io.Writer, m stats.Metrics, prompt string) {\n\taudit(\"a\",\n\t\tprompt); fmt.Fprintf(w, \"%d\\n\", m.Prompts)\n}\n",
		"a width from the values":          show(`"%*d %s\n"`, "n, n, m.Prompts"),
		"more values than verbs":           show(`"%d\n"`, "n, m.Prompts"),
		"a format that is not written out": show("layout", "m.Prompts"),
		"a format put together":            show(`"%d "+layout`, "m.Prompts"),
		"a text by its type":               "func show(w io.Writer, prompt string) {\n\tfmt.Fprintf(w, \"%d\\n\", prompt)\n}\n",
		"texts by their type":              "type report struct{ Prompts []string }\n\nfunc show(w io.Writer, r report) {\n\tfmt.Fprintf(w, \"%d\\n\", r.Prompts)\n}\n",
		"a text of a field":                "type report struct{ ID, Prompt string }\n\nfunc show(w io.Writer, r report) {\n\tfmt.Fprintf(w, \"%d\\n\", r.Prompt)\n}\n",
		"bytes, declared behind it":        "func show(w io.Writer, r report) {\n\tfmt.Fprintf(w, \"%d\\n\", r.Prompt)\n}\n\ntype report struct{ Prompt []byte }\n",
		"a number that prints itself":      "type count int\n\nfunc (c count) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(last)) }\n\ntype report struct{ Prompts count }\n\nfunc show(w io.Writer, r report) {\n\tfmt.Fprintf(w, \"%d\\n\", r.Prompts)\n}\n",
		"a count and a text of that name":  "type report struct{ Prompts int }\n\ntype chat struct{ Prompts []string }\n\nfunc show(w io.Writer, c chat) {\n\tfmt.Fprintf(w, \"%d\\n\", c.Prompts)\n}\n",
		"what a call gives":                show(`"%d\n"`, "show2(prompt)"),
		"a second call on the line":        "func show(w io.Writer, m stats.Metrics, prompt string) {\n\tfmt.Fprintf(w, \"%d\\n\", m.Prompts); fmt.Fprintln(w, prompt)\n}\n",
		"another package called fmt":       "func show(w io.Writer, m stats.Metrics, fmt printer) {\n\tfmt.Fprintf(w, \"%d\\n\", m.Prompts)\n}\n",
	} {
		if got := promptLines(t, countHead+body); got == 0 {
			t.Errorf("%s: not reported", name)
		}
	}
}

// What the scan was not given may hold a caller.
func TestAQuestionInAFolderThatIsNotAllGiven(t *testing.T) {
	const ask = "package cli\n\nimport \"fmt\"\n\nfunc ask(prompt string) { fmt.Print(prompt) }\n\nfunc run() { ask(\"Key: \") }\n"
	for name, want := range map[string]int{"left.go": 1, "left.s": 1, "left_test.go": 0, "left.txt": 0} {
		dir := t.TempDir()
		for file, src := range map[string]string{"main.go": ask, name: "package cli\n\nfunc left(q string) { ask(q) }\n"} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		fs, _, err := NewAnalyzer().ScanArtifacts(context.Background(), []discovery.Artifact{{Path: "main.go", AbsPath: filepath.Join(dir, "main.go"), Type: discovery.Source}})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(fs.Findings()); got != want {
			t.Errorf("%s: %d findings, want %d", name, got, want)
		}
	}
}

// A folder is read once and each of its nodes visited once, whatever stands in it, and a function
// with many questions is looked through once.
func TestGoQuestionWork(t *testing.T) {
	for name, src := range map[string]func(n int) string{
		"functions": func(n int) string {
			var b strings.Builder
			for i := range n {
				fmt.Fprintf(&b, "func ask%d(prompt string) { fmt.Print(prompt) }\n\nfunc run%d() { ask%d(\"Key: \") }\n\n", i, i, i)
			}
			return b.String()
		},
		"lines of one": func(n int) string {
			return "func ask(prompt string) {\n" + strings.Repeat("\tfmt.Print(prompt)\n", n) + "}\n\nfunc run() {\n" + strings.Repeat("\task(\"Key: \")\n", n) + "}\n"
		},
		"one with many questions": func(n int) string {
			var params, prints, args strings.Builder
			for i := range n {
				fmt.Fprintf(&params, "prompt%d string, ", i)
				fmt.Fprintf(&prints, "\tfmt.Print(prompt%d)\n", i)
				args.WriteString("\"Key: \", ")
			}
			return "func ask(" + params.String() + ") {\n" + prints.String() + "}\n\nfunc run() { ask(" + args.String() + ") }\n"
		},
		"nested calls": func(n int) string {
			return "func ask(prompt string) { fmt.Print(prompt) }\n\nfunc run() {\n\task(\"Key: \")\n\t_ = " + strings.Repeat("join(a, ", n) + "a" + strings.Repeat(")", n) + "\n}\n"
		},
	} {
		work := func(n int) int64 {
			stop := workcount.Start()
			if got := promptLines(t, "package cli\n\nimport \"fmt\"\n\n"+src(n)); got != 0 {
				t.Errorf("%s: %d findings", name, got)
			}
			return stop()[workcount.UseScan]
		}
		if small, large := work(100), work(400); small == 0 || large > 5*small {
			t.Errorf("%s: 100 cost %d, 400 cost %d", name, small, large)
		}
	}
}

// The same name declared over and over is given up at the second place, and its lines stay reported.
func TestManyGoFunctionsOfOneName(t *testing.T) {
	work := func(n int) int64 {
		stop := workcount.Start()
		if got := promptLines(t, "package cli\n\nimport \"fmt\"\n\nfunc run() { ask(\"Key: \") }\n\n"+strings.Repeat("func ask(prompt string) { fmt.Print(prompt) }\n", n)); got != n {
			t.Errorf("%d findings, want %d", got, n)
		}
		return stop()[workcount.UseScan]
	}
	if small, large := work(100), work(400); small == 0 || large > 5*small {
		t.Errorf("100 cost %d, 400 cost %d", small, large)
	}
}

// A function may have no body, and a call may stand in its parameters.
func TestAGoFunctionWithoutABody(t *testing.T) {
	for _, decl := range []string{
		"func ask(prompt [fmt.Println(prompt)]int)\n",
		"func ask(prompt string, n [fmt.Println(prompt)]int)\n\nfunc run() { ask(\"Key: \", n) }\n",
		"func (r [fmt.Println(prompt)]int) ask(prompt string)\n",
		"func ask() (prompt [fmt.Println(prompt)]int)\n",
	} {
		if got := promptLines(t, "package cli\n\nimport \"fmt\"\n\n"+decl); got != 1 {
			t.Errorf("%s: %d findings, want 1", decl, got)
		}
	}
}

// Only the real fmt is known to print %d as a number.
func TestAnotherFmtStaysReported(t *testing.T) {
	src := strings.Replace(countHead, "\"fmt\"", "fmt \"shop.example/own/fmt\"", 1) + "func show(w io.Writer, m stats.Metrics) {\n\tfmt.Fprintf(w, \"%d\\n\", m.Prompts)\n}\n"
	if promptLines(t, src) == 0 {
		t.Error("not reported")
	}
}

// A question that the program puts, written to where a command writes.
func TestAQuestionToACommandsOutputIsNoPrompt(t *testing.T) {
	const head = "package cli\n\nimport (\n\t\"fmt\"\n\n\t\"shop.example/model/cobra\"\n)\n\n"
	const ask = "func ask(cmd *cobra.Command, prompt string) { fmt.Fprint(cmd.OutOrStdout(), prompt) }\n\n"
	if got := promptLines(t, head+ask+"func run(cmd *cobra.Command) { ask(cmd, \"\\nPaste the copied request: \") }\n"); got != 0 {
		t.Errorf("constant: %d findings", got)
	}
	for name, body := range map[string]string{
		"a caller with a field":       ask + "func run(cmd *cobra.Command, s step) {\n\task(cmd, \"Key: \")\n\task(cmd, s.label+\": \")\n}\n",
		"a caller with a variable":    ask + "func run(cmd *cobra.Command, q string) { ask(cmd, q) }\n",
		"the prompt as the writer":    "func ask(prompt string) { fmt.Fprint(send(prompt), prompt) }\n\nfunc run(q string) { ask(q) }\n",
		"a writer that is given more": "func ask(prompt, typed string) { fmt.Fprint(note(typed), prompt) }\n\nfunc run(q string) { ask(\"Key: \", q) }\n",
	} {
		if got := promptLines(t, head+body); got == 0 {
			t.Errorf("%s: not reported", name)
		}
	}
}
