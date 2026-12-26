package ai

import "testing"

// AI-007's keywords gate the file, so every fixture below names OPENAI_API_KEY
// or ANTHROPIC_API_KEY: without that the rule never runs and the fixture would
// pass whether the predicate worked or not.

// A fixed hint that tells the reader which variables to set prints no key: the
// identifiers are text inside the message. AI-007 reported the hint as a
// leaked credential (#1487) because its pattern matches the NAME of the key
// wherever it appears in a print/log line.
func TestAI007_DoesNotReportFixedHint(t *testing.T) {
	cases := []struct {
		name string
		file string
		src  string
	}{
		{
			name: "issue repro",
			file: "hint.go",
			src: "package repro\n\nimport \"fmt\"\n\n" +
				"// printHint tells the user which variables to set. It prints no value.\n" +
				"func printHint() {\n" +
				"\tfmt.Println(\"no AI provider configured. Set OPENAI_API_KEY or ANTHROPIC_API_KEY to use one.\")\n" +
				"}\n",
		},
		{
			name: "python fixed message",
			file: "hint.py",
			src:  "print(\"Set OPENAI_API_KEY in the environment before running\")",
		},
		{
			name: "python f-string naming the variable, no braces",
			file: "hint.py",
			src:  "print(f\"export OPENAI_API_KEY first, then rerun\")",
		},
		{
			name: "python message with a non-key variable",
			file: "hint.py",
			src:  "logger.warning(\"an OPENAI_API_KEY is required to call \" + provider_name)",
		},
		{
			name: "js console message",
			file: "hint.js",
			src:  "console.log('Missing ANTHROPIC_API_KEY: run the login command');",
		},
		{
			name: "js template literal naming the variable, no interpolation",
			file: "hint.js",
			src:  "console.log(`set process.env.ANTHROPIC_API_KEY before continuing`);",
		},
		{
			name: "go raw string",
			file: "hint.go",
			src: "package main\n\nimport \"fmt\"\n\n" +
				"func main() {\n\tfmt.Printf(`pass OPENAI_API_KEY to the client from a secret store`)\n}\n",
		},
		{
			name: "go escaped quote inside the message",
			file: "hint.go",
			src: "package main\n\nimport \"fmt\"\n\n" +
				"func main() {\n\tfmt.Println(\"say \\\"OPENAI_API_KEY\\\" to the user\")\n}\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if hasRuleAI(scanOneAI(t, tc.file, tc.src), "AI-007") {
				t.Fatalf("AI-007 reported %q — a fixed message naming the variable prints no key", tc.src)
			}
		})
	}
}

// The other half of the predicate: a key VALUE still reaches the print/log
// call through a variable, a field or an environment read, and those stay
// reported.
func TestAI007_StillReportsKeyValues(t *testing.T) {
	cases := []struct {
		name string
		file string
		src  string
	}{
		{
			name: "go variable",
			file: "leak.go",
			src: "package main\n\nimport \"fmt\"\n\n" +
				"func leak(openai_api_key string) {\n\tfmt.Println(\"key:\", openai_api_key)\n}\n",
		},
		{
			name: "go environment read",
			file: "leak.go",
			src: "package main\n\nimport (\n\t\"fmt\"\n\t\"os\"\n)\n\n" +
				"func leak() {\n\tfmt.Println(os.Getenv(\"OPENAI_API_KEY\"))\n}\n",
		},
		{
			name: "python concatenation",
			file: "leak.py",
			src:  "logger.debug(\"Key: \" + openai_api_key)",
		},
		{
			name: "python environ subscript",
			file: "leak.py",
			src:  "print(os.environ[\"ANTHROPIC_API_KEY\"])",
		},
		{
			name: "python f-string interpolation",
			file: "leak.py",
			src:  "print(f\"token is {openai_api_key}\")",
		},
		{
			name: "js template interpolation",
			file: "leak.js",
			src:  "console.log(`key is ${process.env.OPENAI_API_KEY}`);",
		},
		{
			name: "js field access",
			file: "leak.js",
			src:  "console.log(config.anthropic_api_key);",
		},
		{
			name: "message naming the key and printing the value",
			file: "leak.go",
			src: "package main\n\nimport (\n\t\"fmt\"\n\t\"os\"\n)\n\n" +
				"func leak() {\n\tfmt.Printf(\"OPENAI_API_KEY=%s\\n\", os.Getenv(\"OPENAI_API_KEY\"))\n}\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !hasRuleAI(scanOneAI(t, tc.file, tc.src), "AI-007") {
				t.Fatalf("AI-007 did not report %q — a key value reaches the print call", tc.src)
			}
		})
	}
}

// The predicate decides on the match text alone (the contract of
// rules.Rule.ValidateMatch), so it is pinned directly as well: the two halves
// above prove the rule is wired to it.
func TestAI007_Predicate(t *testing.T) {
	keep := []string{
		`fmt.Println(os.Getenv("OPENAI_API_KEY"`,
		`logger.debug("Key: " + openai_api_key`,
		`console.log(config.api_key`,
		`System.getenv("ANTHROPIC_API_KEY"`,
		`print(f"{bearer_token}`,
		`console.log(` + "`key is ${process.env.OPENAI_API_KEY" + "`",
	}
	for _, match := range keep {
		if !aiKeyIsLoggedValue(match) {
			t.Errorf("aiKeyIsLoggedValue(%q) = false, want true", match)
		}
	}
	drop := []string{
		`fmt.Println("no AI provider configured. Set OPENAI_API_KEY`,
		`log_error("OPENAI_API_KEY`,
		"print('api_key is required",
		`console.log("Set process.env.ANTHROPIC_API_KEY`,
		`print(f"export OPENAI_API_KEY first`,
	}
	for _, match := range drop {
		if aiKeyIsLoggedValue(match) {
			t.Errorf("aiKeyIsLoggedValue(%q) = true, want false", match)
		}
	}
}
