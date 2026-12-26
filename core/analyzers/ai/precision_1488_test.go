package ai

import "testing"

// TestAI006_FormattingIntoMemoryBufferIsNotALog covers AI-006 ("Prompt or LLM
// response logged without redaction", CWE-532) firing on the Fprint family
// when its first argument is an in-memory buffer:
//
//	var b strings.Builder
//	fmt.Fprintf(&b, "Original prompt:\n%s\n\n", c.UserPrompt)
//
// Nothing is logged there. The Fprint family takes its destination in the
// first argument, and `print` matches inside `Fprintf`, so the rule's logging
// anchor fires on a call that composes a prompt in memory and returns it. #497
// fixed the constant-message half of this rule; this is the in-memory writer.
//
// The `want: true` rows are the half that keeps the suppression honest. A log
// sink — a stream, a logger, a writer this file cannot identify — must keep
// reporting, because refuting drops a finding and "the destination is not
// provably a buffer" is not "there is nothing logged here".
func TestAI006_FormattingIntoMemoryBufferIsNotALog(t *testing.T) {
	cases := []struct {
		name string
		file string
		src  string
		want bool
	}{
		{
			// The reproducer from the issue: a prompt composed in memory.
			name: "prompt composed into a strings.Builder",
			file: "prompt.go",
			src: "package repro\n\nimport (\n\t\"fmt\"\n\t\"strings\"\n)\n\ntype Case struct {\n\tUserPrompt string\n}\n\n" +
				"func buildPrompt(c Case, output string) string {\n\tvar b strings.Builder\n" +
				"\tif c.UserPrompt != \"\" {\n\t\tfmt.Fprintf(&b, \"Original prompt:\\n%s\\n\\n\", c.UserPrompt)\n\t}\n" +
				"\tfmt.Fprintf(&b, \"Generated output:\\n%s\\n\", output)\n\treturn b.String()\n}\n",
			want: false,
		},
		{
			name: "prompt composed into a bytes.Buffer",
			file: "render.go",
			src: "package render\n\nimport (\n\t\"bytes\"\n\t\"fmt\"\n)\n\n" +
				"func render(prompt string) string {\n\tvar buf bytes.Buffer\n" +
				"\tfmt.Fprintf(&buf, \"prompt: %s\\n\", prompt)\n\treturn buf.String()\n}\n",
			want: false,
		},
		{
			name: "prompt composed into an inline buffer literal",
			file: "render.go",
			src: "package render\n\nimport (\n\t\"bytes\"\n\t\"fmt\"\n)\n\n" +
				"func render(prompt string) string {\n\tbuf := &bytes.Buffer{}\n" +
				"\tfmt.Fprintf(buf, \"prompt: %s\\n\", prompt)\n\treturn buf.String()\n}\n",
			want: false,
		},
		{
			name: "prompt composed into a buffer from new",
			file: "render.go",
			src: "package render\n\nimport (\n\t\"bytes\"\n\t\"fmt\"\n)\n\n" +
				"func render(prompt string) string {\n\tbuf := new(bytes.Buffer)\n" +
				"\tfmt.Fprintf(buf, \"prompt: %s\\n\", prompt)\n\treturn buf.String()\n}\n",
			want: false,
		},
		{
			name: "prompt written to a builder by Fprintln",
			file: "prompt.go",
			src: "package repro\n\nimport (\n\t\"fmt\"\n\t\"strings\"\n)\n\n" +
				"func build(prompt string) string {\n\tvar b strings.Builder\n" +
				"\tfmt.Fprintln(&b, prompt)\n\treturn b.String()\n}\n",
			want: false,
		},
		{
			name: "prompt composed into a builder parameter",
			file: "prompt.go",
			src: "package repro\n\nimport (\n\t\"fmt\"\n\t\"strings\"\n)\n\n" +
				"func build(b *strings.Builder, prompt string) {\n\tfmt.Fprintf(b, \"prompt: %s\\n\", prompt)\n}\n",
			want: false,
		},
		{
			name: "prompt formatted to stderr",
			file: "agent.go",
			src: "package agent\n\nimport (\n\t\"fmt\"\n\t\"os\"\n)\n\n" +
				"func emit(userPrompt string) {\n\tfmt.Fprintf(os.Stderr, \"prompt: %s\\n\", userPrompt)\n}\n",
			want: true,
		},
		{
			name: "prompt formatted to stdout",
			file: "agent.go",
			src: "package agent\n\nimport (\n\t\"fmt\"\n\t\"os\"\n)\n\n" +
				"func emit(userPrompt string) {\n\tfmt.Fprintf(os.Stdout, \"prompt: %s\\n\", userPrompt)\n}\n",
			want: true,
		},
		{
			name: "prompt written to a log sink",
			file: "agent.go",
			src: "package agent\n\nimport \"log\"\n\n" +
				"func emit(prompt string) {\n\tlog.Printf(\"prompt: %s\\n\", prompt)\n}\n",
			want: true,
		},
		{
			name: "prompt written through structured logging",
			file: "agent.go",
			src: "package agent\n\nimport \"log/slog\"\n\n" +
				"func emit(prompt string) {\n\tslog.Info(\"prompt\", \"value\", prompt)\n}\n",
			want: true,
		},
		{
			// A destination the scan cannot identify is kept: it may be a file,
			// a socket or a log stream.
			name: "prompt formatted to an unidentified writer",
			file: "agent.go",
			src: "package agent\n\nimport (\n\t\"fmt\"\n\t\"io\"\n)\n\n" +
				"func emit(w io.Writer, response Resp) {\n\tfmt.Fprintf(w, \"llm reply: %s\\n\", response.Content)\n}\n",
			want: true,
		},
		{
			// A buffer name declared in another file cannot be resolved from
			// this one, so the destination stays unidentified.
			name: "prompt formatted to a writer declared elsewhere",
			file: "agent.go",
			src: "package agent\n\nimport \"fmt\"\n\n" +
				"func emit(prompt string) {\n\tfmt.Fprintf(out, \"prompt: %s\\n\", prompt)\n}\n",
			want: true,
		},
		{
			name: "prompt logged by a non-Go call",
			file: "app.js",
			src:  "console.log(response.content)\n",
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := false
			for _, f := range scanOneAI(t, tc.file, tc.src) {
				if f.RuleID == "AI-006" {
					got = true
				}
			}
			if got != tc.want {
				if tc.want {
					t.Fatalf("AI-006 stopped firing on a call that messages leave the process "+
						"from — the in-memory-buffer filter must not reach a log sink:\n%s", tc.src)
				}
				t.Fatalf("AI-006 fired on a call that formats into an in-memory buffer — the text "+
					"stays in memory, so no prompt is logged:\n%s", tc.src)
			}
		})
	}
}
