package ai

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

func reports(t *testing.T, rule, name, src string) bool {
	t.Helper()
	path := filepath.Join(t.TempDir(), filepath.Base(name))
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	found, _, err := NewAnalyzer().ScanArtifacts(t.Context(), []discovery.Artifact{{Path: name, AbsPath: path}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range found.Findings() {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

// What a call logs is a value, not a word in its text (#1487, #1488, #1520).
func TestWhatALogCallHolds(t *testing.T) {
	const goFile = "package a\n\nfunc other(w io.Writer) {}\n\nfunc f(p *strings.Builder, w io.Writer, c Case, n int) {\n\tvar b strings.Builder\n\tbuf := &bytes.Buffer{}\n\tBODY\n}\n"
	for _, c := range []struct {
		rule, name, line string
		want             bool
	}{
		// A hint names the variable, a value is read by its name.
		{"AI-007", "a.go", `fmt.Println("no provider. Set OPENAI_API_KEY or ANTHROPIC_API_KEY to use one.")`, false},
		{"AI-007", "a.py", `print("Set OPENAI_API_KEY to use this.")`, false},
		{"AI-007", "a.go", `fmt.Println(os.Getenv("OPENAI_API_KEY"))`, true},
		{"AI-007", "a.py", `print(os.environ["OPENAI_API_KEY"])`, true},
		{"AI-007", "a.py", `print(cfg["api_key"])  # openai_api_key`, true},
		{"AI-007", "a.py", `print(key, "is the openai_api_key")`, true},
		{"AI-007", "a.py", `print(f"openai_api_key={key}")`, true},
		{"AI-007", "a.py", `print("openai_api_key: " + key)`, true},
		{"AI-007", "a.go", `fmt.Println(openai_api_key)`, true},
		{"AI-006", "a.py", `log.info(data["prompt"])`, true},
		{"AI-006", "a.py", `log.info(data.get("prompt"))`, true},
		{"AI-006", "a.py", `log.info(red("no prompt given"))`, false},
		{"AI-006", "a.py", `log.info("no prompt given")`, false},

		{"AI-006", "a.py", `log.info(name(1), "prompt")`, false},

		// Counts.
		{"AI-006", "a.go", `fmt.Fprintf(w, "first prompt after a start: %d\n", n)`, false},
		{"AI-006", "a.go", `fmt.Printf("prompt %d of %5d, %.1f%%\n", n, n, x)`, false},
		{"AI-006", "a.go", `fmt.Printf("prompt %d: %s\n", n, c.Text)`, true},
		{"AI-006", "a.go", `fmt.Printf("%s is prompt %d\n", c.Text, n)`, true},
		{"AI-006", "a.go", `fmt.Printf("prompt %x\n", c.Text)`, true},
		{"AI-006", "a.go", `fmt.Printf("prompt %v\n", c.Text)`, true},
		{"AI-006", "a.go", `fmt.Println("prompt %d", c.Text)`, true},
		{"AI-006", "a.go", `fmt.Printf("prompt: %s\n", prompt)`, true},
		// The usual ways to log a prompt. No project of the comparison holds the ones with a
		// comment, and 1.75.1 missed them (#1534).
		{"AI-006", "a.go", `log.Printf("prompt: %s", prompt)`, true},
		{"AI-006", "a.go", `log.Println(fmt.Sprintf("the prompt is %s", prompt))`, true},
		{"AI-006", "a.go", `log.Println(c.ID, fmt.Sprintf("the prompt is %s", prompt))`, true},
		{"AI-006", "a.go", "log.Println(\n\t\tfmt.Sprintf(\"the prompt is %s\", prompt))", true},
		{"AI-006", "a.go", "log.Println(c.ID,\n\t\tfmt.Sprintf(\"the prompt is %s\", prompt))", true},
		{"AI-006", "a.go", "logger.Info(c.ID,\n\t\tfmt.Sprintf(\"prompt %s\", prompt))", true},
		{"AI-006", "a.go", `slog.Info("call", "prompt", prompt)`, true},
		{"AI-006", "a.go", `fmt.Println("prompt", prompt)`, true},
		{"AI-006", "a.go", "log.Println(c.ID,\n\t\t// a note (short)\n\t\tfmt.Sprintf(\"prompt: %s\", prompt))", true},
		{"AI-006", "a.go", "log.Println(\n\t\t/* a note */ fmt.Sprintf(\"prompt: %s\", prompt))", true},
		{"AI-006", "a.go", "// a list,\n\ts := fmt.Sprintf(\"prompt: %s\", prompt)", false},
		{"AI-006", "a.py", `print("prompt %d", text)`, true},

		// A call over several lines (#1535).
		{"AI-007", "a.py", "print(\n    openai_api_key,\n)", true},
		{"AI-006", "a.py", "log.info(\n    \"prompt: %s\",\n    prompt,\n)", true},
		{"AI-006", "a.py", "self.logger.debug(\n    \"sent\",\n    extra={\"text\": data[\"prompt\"]},\n)", true},
		{"AI-006", "a.py", "print(\n    f\"prompt: {prompt}\"\n)", true},
		{"AI-006", "a.go", "log.Printf(\n\t\t\"%s\",\n\t\tprompt,\n\t)", true},
		{"AI-006", "a.js", "console.log(\n  'answer',\n  response.content,\n);", true},
		{"AI-007", "a.js", "console.log(\n  openai_api_key,\n);", true},
		{"AI-006", "a.py", "log.info(\n    \"no prompt given\",\n)", false},
		{"AI-006", "a.py", "log.info(\n    \"no prompt for %s\",\n    user,\n)", false},
		{"AI-006", "a.py", "log.info(\n    \"used %d\",\n    usage.prompt_tokens,\n)", false},
		{"AI-006", "a.py", "log.info(\n    \"length %d\",\n    len(prompt),\n)", false},
		{"AI-006", "a.py", "log.info(\n    \"length %d\",\n    len(data[\"prompt\"]),\n)", false},
		{"AI-006", "a.js", "console.log(\n  data[\"prompt\"].length\n)", false},
		{"AI-006", "a.js", "console.log(\n  data[\"prompt\"]\n)", true},
		{"AI-007", "a.py", "print(\n    openai_api_key is not None,\n)", false},
		{"AI-007", "a.py", "print(\n    openai_api_key!=None\n)", false},
		{"AI-007", "a.py", "print(\n    openai_api_key in allowed_keys,\n)", false},
		{"AI-006", "a.py", "log.info(\n    \"sent %s\",\n    prompt.format(user=user),\n)", true},
		{"AI-006", "a.py", "log.info(\n    \"length %d\",\n    len(data[ \"prompt\"]),\n)", false},
		{"AI-006", "a.py", "log.info(\n    \"length %d\",\n    len(data.get(\"prompt\")),\n)", false},
		{"AI-006", "a.py", "log.info(\n    x,  # the prompt\n    y,\n)", false},
		{"AI-006", "a.py", "log.info(\n    x,\n)\nsend(prompt)", false},
		{"AI-006", "a.py", "catalog.create(\n    prompt,\n)", false},
		{"AI-006", "a.go", "fmt.Fprintf(\n\t\t&b,\n\t\t\"%s\",\n\t\tprompt)", false},
		{"AI-007", "a.py", "print(\n    \"set\" if openai_api_key else \"missing\",\n)", false},

		{"AI-006", "a.py", "log.info(\n    \"%d in\",\n    prompt_tokens_used,\n)", false},
		{"AI-006", "a.py", "log.info(\n    \"%d prompts\",\n    len(by_name[expert.name].prompts),\n)", false},
		{"AI-006", "a.py", "log.info(\n    \"%s\",\n    PROMPT_CACHE_TTL_ENV,\n)", false},
		{"AI-006", "a.py", "log.info(\n    \"%s\",\n    completion_kwargs.get(\"model\", \"\"),\n)", false},
		{"AI-006", "a.py", "log.info(\n    \"%s\",\n    completion_kwargs.get(\"messages\"),\n)", true},
		{"AI-006", "a.py", "log.info(\n    \"blocked: %s\",\n    prompt_feedback.get(\"blockReason\"),\n)", false},
		{"AI-006", "a.py", "log.info(\n    \"%s: %s\",\n    prompt_spec.prompt_id,\n    prompt_sync_error,\n)", false},
		{"AI-006", "a.py", "log.info(\n    f\"({prompt_template_config.template_format}) \"\n    \"given\"\n)", false},
		{"AI-006", "a.py", "log.info(\n    f\"({prompt_template_config.template}) \"\n    \"given\"\n)", true},
		{"AI-006", "a.py", "log.info(\n    \"body %s\",\n    response.text[:500],\n)", true},
		{"AI-007", "a.py", "log.info(\n    \"%s\",\n    user_api_key_dict.user_id,\n    list(user_api_key_dict.models),\n)", false},
		{"AI-007", "a.py", "log.debug(\n    \"Base: %s, Api Key:%s\", api_base, _api_key\n)\nopenai_api_key = 1", true},

		// The prompt of a terminal is a question to a person, and not every answer is a model's.
		{"AI-006", "a.py", "interactive = True\nlogger.debug('rejected \"%s\" when prompting for \"%s\"', raw, message)", false},
		{"AI-006", "a.py", "logger.debug('rejected \"%s\" when prompting for \"%s\"', raw, message)", true},
		{"AI-006", "a.py", "import requests\nlogger.debug('got %s', response.content)", false},
		{"AI-006", "a.py", "import requests\nlogger.debug(\n    'got %s',\n    response.text)", false},
		{"AI-006", "a.js", "const response = await fetch(url);\nconsole.log(response.text)", false},
		{"AI-006", "a.py", "logger.debug('got %s', response.content)", true},
		{"AI-006", "a.py", "import requests\nrequests.post(url, json={'prompt': p})\nlogger.debug('got %s', response.content)", true},
		{"AI-006", "a.py", "import requests\nrequests.post(url, json={'model': m})\nlogger.debug('got %s', response.content)", true},
		{"AI-006", "a.py", "import requests\nprompt = 'Share it?'\nif yesno(prompt):\n    logger.debug('got %s', response.content)", false},
		{"AI-006", "a.py", "import requests\nprompt = input('> ')\nrequests.post(url, json={'prompt': prompt})\nlogger.debug('sent %s', prompt)", true},
		{"AI-006", "a.py", "import requests\nprompt = input('> ')\nresponse = requests.post(url, json={'prompt': prompt})\nprint(response.text)", true},
		{"AI-006", "a.py", "import requests\nresponse = requests.post(url + '/v1/completions', json=body)\nprint(input('> '), response.text)", true},
		{"AI-006", "a.py", "import requests\nprompt = input('> ')\nrequests.post(url, json=dict(prompt=prompt))\nlogger.debug('sent %s', prompt)", true},
		{"AI-006", "a.py", "import requests\nprompt = 'Say hello'\nresponse = requests.post(url, json=dict(prompt=prompt))\nlogger.debug('got %s', response.content)", true},
		{"AI-006", "a.js", "rl.question(prompt); // readline\nconst response = await fetch(url, { body: { prompt } });\nconsole.log(prompt)", true},
		{"AI-006", "a.py", "import requests\nresponse = requests.post(url, json=dict(prompt='Say hello'))\nlogger.debug('got %s', response.content)", true},
		{"AI-006", "a.py", "import requests\nyesno(prompt)\nresponse = requests.post(url, json=dict(prompt='Say hello'))\nlogger.debug('got %s', response.content)", true},
		{"AI-006", "a.py", "def ask(prompt):\n    logger.debug('asked %s', prompt)\n    return yesno(prompt)", false},
		{"AI-006", "a.py", "import requests\nanswer = input(prompt)\nlogger.debug('asked %s', prompt)", true},
		{"AI-006", "llm/a.py", "import requests\nlogger.debug('got %s', response.content)", true},
		{"AI-006", "a.py", "import requests\nHEADERS = {'User-Agent': 'x'}\nlogger.debug('got %s', response.content)", false},
		{"AI-006", "a.py", "answer = input(prompt)\nlogger.debug(\n    \"default %s for:\\n%s\",\n    default, prompt)", false},
		{"AI-006", "a.py", "def ask(prompt, force_interactive):\n    logger.debug(\n        \"asked %s\",\n        prompt)", false},
		{"AI-006", "a.py", "from openai import OpenAI\nprompt = input('> ')\nlogger.debug(\n    \"asked %s\",\n    prompt)", true},
		{"AI-006", "chatbot.py", "prompt = input('> ')\nlogger.debug(\n    \"asked %s\",\n    prompt)", true},
		{"AI-007", "a.py", "key = input('> ')\nprint(\n    openai_api_key,\n)", true},

		// A text put together in memory.
		{"AI-006", "a.go", `fmt.Fprintf(&b, "prompt %s", c.Text)`, false},
		{"AI-006", "a.go", `fmt.Fprintln(buf, "prompt", c.Text)`, false},
		{"AI-006", "a.go", `fmt.Fprintf(p, "prompt %s", c.Text)`, false},
		{"AI-006", "a.go", `s := fmt.Sprintf("prompt %s", c.Text)`, false},
		{"AI-006", "a.go", `fmt.Fprintf(w, "prompt %s", c.Text)`, true},
		{"AI-006", "a.go", `fmt.Fprintf(os.Stdout, "prompt %s", c.Text)`, true},
		{"AI-006", "a.go", "b := os.Stdout\n\tfmt.Fprintf(b, \"prompt %s\", c.Text)", true},
		{"AI-006", "a.go", "}\n\nfunc g(b io.Writer) {\n\tfmt.Fprintf(b, \"prompt %s\", c.Text)", true},
		{"AI-006", "a.go", `log.Println(p, "prompt", c.Text)`, true},
		{"AI-006", "a.go", "}\n\nfunc g() {\n\tfmt.Fprintf(b, \"prompt %s\", c.Text)", true},
		{"AI-006", "a.go", "xw := &strings.Builder{}\n\tfmt.Fprintf(w, \"prompt %s\", c.Text)", true},
		{"AI-006", "a.go", `log.Print(fmt.Sprintf("prompt %s", c.Text))`, true},
		{"AI-006", "a.go", "slog.Info(\n\t\tfmt.Sprintf(\"prompt %s\", c.Text))", true},
		{"AI-006", "a.go", "slog.Info(\"x\",\n\t\tfmt.Sprintf(\"prompt %s\", c.Text))", true},
	} {
		src := c.line + "\n"
		if strings.HasSuffix(c.name, ".go") {
			src = strings.Replace(goFile, "BODY", c.line, 1)
		}
		if got := reports(t, c.rule, c.name, src); got != c.want {
			t.Errorf("%s: %s: reported %v, want %v", c.rule, c.line, got, c.want)
		}
	}
}

// A sentence in a document is no code (#1469).
func TestASentenceInADocument(t *testing.T) {
	const (
		trace   = "The stacktrace is written into the HTTP response."
		vectors = "Embedding leakage: a secret or api_key lands in a vector store."
		modify  = "The agent can self-modify its rules."
		output  = "Never eval(prompt) in a tool."
	)
	for _, c := range []struct {
		rule, path, src string
		want            bool
	}{
		{"AI-013", "README.md", trace, false},
		{"AI-013", "docs/a.rst", trace, false},
		{"AI-013", "docs/a.adoc", trace, false},
		{"AI-013", "README.md", "```python\nstacktrace = f(); return stacktrace\n```\n", false},
		{"AI-013", "app.py", "return_value = traceback.format_exc(); send(return_value)\n", true},
		{"AI-013", "app_test.py", "x = traceback.format_exc(); send(x)\n", true},
		{"AI-038", "README.md", vectors, false},
		{"AI-038", "app.py", "embedding = {'api_key': k, 'vector': v}\n", true},
		{"AI-007", "README.md", "Run print(openai_api_key) to see it.", false},
		{"AI-049", "README.md", output, false},
		{"AI-049", "app.py", "eval(prompt)\n", true},
		{"AI-049", "docs/usage.md", output, false},
		{"AI-049", "skills/run/SKILL.md", output, true},
		{"AI-049", ".claude/commands/x.md", output, true},
		{"AI-045", "README.md", modify, false},
		{"AI-045", "docs/PROMPTS/x.md", modify, true},
		{"AI-045", "CLAUDE.md", modify, true},
		{"AI-045", "sub/AGENTS.md", modify, true},
		{"AI-045", ".claude/rules/x.md", modify, true},
		{"AI-045", "review.prompt.md", modify, true},
		{"AI-045", "agent.yaml", "agent: self-update\n", true},
	} {
		if got := reports(t, c.rule, c.path, c.src); got != c.want {
			t.Errorf("%s in %s: %q: reported %v, want %v", c.rule, c.path, c.src, got, c.want)
		}
	}
}

// Nox's own README explains these weaknesses and has none of them.
func TestNoxReadmeIsNoAIFinding(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"AI-007", "AI-013", "AI-038", "AI-045", "AI-049"} {
		if reports(t, rule, "README.md", string(src)) {
			t.Errorf("%s reports nox's own README", rule)
		}
	}
}

// The finding stands where the call and its value stand, once.
func TestALogCallOverLinesIsReportedOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.py")
	src := "import x\n\nlog.info(\n    \"sent %s\",\n    prompt,\n)\nlog.info(\"prompt\", prompt,\n    prompt)\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	found, _, err := NewAnalyzer().ScanArtifacts(t.Context(), []discovery.Artifact{{Path: "a.py", AbsPath: path}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range found.Findings() {
		if f.RuleID == "AI-006" {
			got = append(got, fmt.Sprintf("%d:%d-%d", f.Location.StartLine, f.Location.StartColumn, f.Location.EndLine))
		}
	}
	slices.Sort(got)
	if want := "[3:1-5 7:1-7]"; fmt.Sprint(got) != want {
		t.Errorf("AI-006 at %v, want %s", got, want)
	}
}

// Many calls that never close cost no more than the text is long.
func TestUnclosedLogCallsAreNotReadAgainAndAgain(t *testing.T) {
	src := []byte("prompt = 1\n" + strings.Repeat("print(\n", 150_000))
	stop := workcount.Start()
	_, err := NewAnalyzer().logCallsOverLines("a.py", lexctx.LangPython, src)
	if work := stop()[workcount.Rescan]; err != nil || work > 2*int64(len(src)) {
		t.Errorf("read %d bytes of a text of %d, %v", work, len(src), err)
	}
}

// Many findings read their file once.
func TestManyLoggedAnswersStayCheap(t *testing.T) {
	testenv.Linear(t, 100, func(n int) func() {
		path := filepath.Join(t.TempDir(), "a.py")
		if err := os.WriteFile(path, []byte("import requests\n"+strings.Repeat("logger.debug('got %s', response.content)\n", n)), 0o600); err != nil {
			t.Fatal(err)
		}
		return func() {
			found, _, err := NewAnalyzer().ScanArtifacts(t.Context(), []discovery.Artifact{{Path: "a.py", AbsPath: path}})
			if err != nil {
				t.Fatal(err)
			}
			if got := len(found.Findings()); got != 0 {
				t.Errorf("%d findings, want none", got)
			}
		}
	})
}
