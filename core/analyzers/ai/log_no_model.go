package ai

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// AI-006 finds the words of a model's prompt and answer in a log call. Programs without a
// model have both as well (#1574): a terminal program prompts a person, and every HTTP
// client has a response with a text. A finding goes only if the file says which of the two it
// is, and nothing in it or in its path has to do with a model.

var (
	personRe = regexp.MustCompile(`(?i)\b(?:stdin|isatty|getpass|readline|raw_input|inquirer|questionary|prompt_toolkit|terminal|tty)\b|interactive|\binput\(|\byes_?no\(`)
	httpRe   = regexp.MustCompile(`\b(?:requests|httpx|aiohttp|urllib3?|axios|superagent|http\.Client|fetch)\b`)
	// sentRe is a prompt that is sent as such: {"prompt": text}.
	sentRe = regexp.MustCompile(`(?i)["'](?:prompts?|completions?|messages)["']|/completions?\b`)
)

// logsNoModel says why an AI-006 finding is about no model, or "".
func logsNoModel(path string, content []byte, f *findings.Finding) string {
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if end < 0 || end > len(content) {
		return ""
	}
	value := strings.ToLower(string(content[max(0, end-24):end]))
	ends := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(value, w) {
				return true
			}
		}
		return false
	}
	code := userAgentRe.ReplaceAll(content, nil)
	if modelWordRe.MatchString(path) || modelWordRe.Match(code) || sentRe.Match(code) {
		return ""
	}
	asksPerson := personRe.Match(code)
	switch {
	case ends("system_message", "chat_response"):
	case ends("response.text", "response.content"):
		if httpRe.Match(code) && (asksPerson || !fileNamesAgent(path, content)) {
			return "the answer of an HTTP request in a file that has nothing to do with a model"
		}
	case ends("prompt", "completion"):
		if asksPerson {
			return "the prompt of a program that asks a person at a terminal, in a file that has nothing to do with a model"
		}
	}
	return ""
}
