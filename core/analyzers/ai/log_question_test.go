package ai

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

// A number read from a field whose name holds "prompt" is a count, and a
// parameter that every caller fills with a constant is a question put to the
// user, not what a user typed to a model (#1657).
func TestACountOrAQuestionIsNoPrompt(t *testing.T) {
	const head = "package main\n\nimport (\n\t\"fmt\"\n\t\"os\"\n)\n\ntype report struct{ Prompts int }\n\n"
	const ask = "func ask(prompt string) { fmt.Fprint(os.Stdout, prompt) }\n"
	scan := func(files map[string]string) (lines []int) {
		t.Helper()
		dir := t.TempDir()
		var names []string
		for name := range files {
			names = append(names, name)
		}
		sort.Strings(names)
		var arts []discovery.Artifact
		for _, name := range names {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, []byte(files[name]), 0o600); err != nil {
				t.Fatal(err)
			}
			arts = append(arts, discovery.Artifact{Path: name, AbsPath: p, Type: discovery.Source})
		}
		fs, _, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs.Findings() {
			if f.RuleID == "AI-006" {
				lines = append(lines, f.Location.StartLine)
			}
		}
		slices.Sort(lines)
		return lines
	}
	one := func(body string) map[string]string { return map[string]string{"main.go": head + body} }
	quiet := map[string]map[string]string{
		"a count":                            one("func main() {\n\tr := report{Prompts: 3}\n\tfmt.Fprintf(os.Stdout, \"%d instructions\\n\", r.Prompts)\n}\n"),
		"a question":                         one(ask + "\nfunc main() { ask(\"Paste the key: \") }\n"),
		"a question asked from another file": {"main.go": head + ask, "use.go": "package main\n\nfunc main() {\n\task(\"Name: \")\n\task(\"Key: \")\n}\n"},
	}
	for name, files := range quiet {
		if got := scan(files); len(got) != 0 {
			t.Errorf("%s: lines %v", name, got)
		}
	}
	reported := map[string]map[string]string{
		"read from the user":      one("func main() {\n\tvar prompt string\n\t_, _ = fmt.Scanln(&prompt)\n\tfmt.Printf(\"prompt: %s\\n\", prompt)\n}\n"),
		"a caller with input":     one(ask + "\nfunc main() {\n\task(\"Key: \")\n\task(os.Args[1])\n}\n"),
		"a constant":              one(ask + "\nconst q = \"Name: \"\n\nfunc main() { ask(q) }\n"),
		"put together":            one(ask + "\nfunc main() { ask(\"Name\" + \": \") }\n"),
		"a method":                one("type cli struct{}\n\nfunc (cli) ask(prompt string) { fmt.Fprint(os.Stdout, prompt) }\n\nfunc main() { cli{}.ask(\"Key: \") }\n"),
		"its address":             one("func ask(prompt string) {\n\tfill(&prompt)\n\tfmt.Fprint(os.Stdout, prompt)\n}\n\nfunc main() { ask(\"Key: \") }\n"),
		"a type with a method":    one("type text string\n\nfunc (t *text) load() { *t = text(os.Args[1]) }\n\nfunc ask(prompt text) {\n\tprompt.load()\n\tfmt.Fprint(os.Stdout, prompt)\n}\n\nfunc main() { ask(\"Key: \") }\n"),
		"a string of its own":     one("type string []byte\n\nfunc ask(prompt string) { fmt.Fprint(os.Stdout, prompt) }\n\nfunc main() { ask(\"Key: \") }\n"),
		"given all at once":       one("func ask(key, prompt string) { fmt.Fprint(os.Stdout, prompt) }\n\nfunc main() {\n\task(\"a\", \"Key: \")\n\task(pick())\n}\n"),
		"a printer called fmt":    {"main.go": "package main\n\nimport f \"fmt\"\n\nfunc ask(prompt string) { fmt.Print(prompt) }\n\nfunc main() {\n\tf.Print()\n\task(\"Key: \")\n}\n", "fmt.go": "package main\n\nvar fmt printer\n"},
		"kept in a variable":      one(ask + "\nvar hook = ask\n\nfunc main() {\n\task(\"Key: \")\n\thook(os.Args[1])\n}\n"),
		"given to C":              one("//export ask\n" + ask + "\nfunc main() { ask(\"Key: \") }\n"),
		"given to a host":         one("//go:wasmexport question\n" + ask + "\nfunc main() { ask(\"Key: \") }\n"),
		"linked elsewhere":        one("//go:linkname ask shop.example/b.ask\n\n" + ask + "\nfunc main() { ask(\"Key: \") }\n"),
		"one for each system":     {"main.go": head + "func main() { ask(\"Key: \") }\n", "a_linux.go": head[:12] + "\n\nimport (\n\t\"fmt\"\n\t\"os\"\n)\n\n" + ask, "a_windows.go": "package main\n\nfunc ask(prompt string) {}\n"},
		"a caller under a tag":    {"main.go": head + ask, "use.go": "//go:build extra\n\npackage main\n\nfunc main() { ask(\"Key: \") }\n"},
		"a caller for one system": {"main.go": head + ask, "use_linux.go": "package main\n\nfunc main() { ask(\"Key: \") }\n"},
		"a file that is broken":   {"main.go": head + ask + "\nfunc main() { ask(\"Key: \") }\n", "b.go": "package main\n\nfunc b( {\n"},
		"no caller":               one(ask + "\nfunc main() {}\n"),
		"set again inside":        one("func ask(prompt string) {\n\tprompt = os.Args[1]\n\tfmt.Fprint(os.Stdout, prompt)\n}\n\nfunc main() { ask(\"Key: \") }\n"),
		"declared again inside":   one("func ask(prompt string) {\n\t{\n\t\tvar prompt string = os.Args[1]\n\t\tfmt.Fprint(os.Stdout, prompt)\n\t}\n}\n\nfunc main() { ask(\"Key: \") }\n"),
		"exported":                one("func Ask(prompt string) { fmt.Fprint(os.Stdout, prompt) }\n\nfunc main() { Ask(\"Key: \") }\n"),
		"logged beside the text":  one("func show(prompt string) { fmt.Printf(\"%s %s\\n\", prompt, os.Args[1]) }\n\nfunc main() { show(\"Key: \") }\n"),
		"a count beside the text": one("func main() {\n\tr := report{}\n\tprompt := os.Args[1]\n\tfmt.Printf(\"%d %s\\n\", r.Prompts, prompt)\n}\n"),
		"more values than verbs":  one("func main() {\n\tprompt := os.Args[1]\n\tfmt.Printf(\"%d\\n\", 1, prompt)\n}\n"),
	}
	for name, files := range reported {
		if got := scan(files); len(got) != 1 {
			t.Errorf("%s: lines %v", name, got)
		}
	}
}

// Shapes in which a prompt is logged after all.
func TestALoggedPromptStaysReported(t *testing.T) {
	const head = "package main\n\nimport (\n\t\"fmt\"\n\t\"os\"\n)\n\n"
	for name, src := range map[string]string{
		"a second call on the line":     "func show(prompt, asked string) { fmt.Print(prompt); fmt.Print(asked) }\n\nfunc main() { show(\"Key: \", os.Args[1]) }\n",
		"parameters on their own lines": "func show(\n\tprompt string,\n) {\n\tfmt.Print(prompt)\n}\n\nfunc main() { show(os.Args[1]) }\n",
		"an interface as the result":    "func show(prompt string) (out interface{}) {\n\tprompt = os.Args[1]\n\tfmt.Print(prompt)\n\treturn nil\n}\n\nfunc main() { show(\"Key: \") }\n",
		"a generic function":            "func show[T any](prompt string) { fmt.Print(prompt) }\n\nfunc main() {\n\tshow[int](\"Key: \")\n\tshow[int](os.Args[1])\n}\n",
		"declared again in a var block": "func show(prompt string) { fmt.Print(prompt) }\n\nconst q = \"Key: \"\n\nfunc main() {\n\tvar (\n\t\tq = os.Args[1]\n\t)\n\tshow(q)\n}\n",
		"set again beside a field":      "type s struct{ err error }\n\nfunc (x *s) show(prompt string) {\n\tprompt, x.err = pick()\n\tfmt.Print(prompt)\n}\n\nfunc main() { (&s{}).show(\"Key: \") }\n",
	} {
		dir := t.TempDir()
		p := filepath.Join(dir, "main.go")
		if err := os.WriteFile(p, []byte(head+src), 0o600); err != nil {
			t.Fatal(err)
		}
		fs, _, err := NewAnalyzer().ScanArtifacts(context.Background(), []discovery.Artifact{{Path: "main.go", AbsPath: p, Type: discovery.Source}})
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, f := range fs.Findings() {
			if f.RuleID == "AI-006" {
				found++
			}
		}
		if found == 0 {
			t.Errorf("%s: not reported", name)
		}
	}
}
