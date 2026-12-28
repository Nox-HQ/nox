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
	// yesNoRe is a prompt that is a question to a person, yesno(prompt), and promptTextRe the
	// line that sets its text.
	yesNoRe      = regexp.MustCompile(`(?i)\byes_?no\(\s*prompt\b`)
	promptTextRe = regexp.MustCompile(`(?m)^[ \t]*(?:(?:const|let|var) )?prompt = \(?\s*["']`)
	// sentRe is a prompt that is sent as such: {"prompt": text}.
	sentRe = regexp.MustCompile(`(?i)["'](?:prompts?|completions?|messages)["']|/completions?\b`)
)

// noModel is what a file says about whose prompt and answer it logs.
type noModel struct {
	person bool // it asks a person at a terminal, and sends nothing
	http   bool // it reads answers of HTTP requests, and has no prompt but yes/no questions
}

func readNoModel(path string, content []byte) (is noModel) {
	code := userAgentRe.ReplaceAll(content, nil)
	if modelWordRe.MatchString(path) || modelWordRe.Match(code) || sentRe.Match(code) {
		return is
	}
	if httpRe.Match(code) {
		if yesNoRe.Match(code) {
			code = promptTextRe.ReplaceAll(yesNoRe.ReplaceAll(code, nil), nil)
		}
		is.http = !fileNamesAgent(path, code)
	} else {
		is.person = personRe.Match(code)
	}
	return is
}

// logsNoModel says why an AI-006 finding is about no model, or "".
func logsNoModel(is noModel, content []byte, f *findings.Finding) string {
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if end < 0 || end > len(content) {
		return ""
	}
	value := strings.ToLower(string(content[max(0, end-24):end]))
	switch {
	case strings.Contains(value, "system_message") || strings.Contains(value, "chat_response"):
	case strings.Contains(value, "response.text") || strings.Contains(value, "response.content"):
		if is.http {
			return "the answer of an HTTP request in a file that has nothing to do with a model"
		}
	case is.person:
		return "the prompt of a program that asks a person at a terminal, in a file that has nothing to do with a model"
	}
	return ""
}
