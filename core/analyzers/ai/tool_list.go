package ai

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// AI-031's pattern finds a list assigned to a name that ends in "tools" or
// "functions" and one of its words somewhere on the line, also as the end of
// another word: "dryrun" ends in "run" (#1530). Two things make such a list an
// agent's tools:
//
//   - a word stands by itself or is a whole part of a name: run_command,
//     runShell, BashTool;
//   - a list of nothing but strings needs an agent, a model or a tool schema
//     somewhere in the file, or a path that says so. A list that names
//     functions or classes, or holds definitions ({"name": "bash"}), needs none.

// maxToolList bounds how far the end of the list is looked for.
const maxToolList = 4096

var (
	// shellWordRe is one of the words as a whole part of a name. The second
	// half reads the parts of a camel-case name, whose capital begins the part.
	shellWordRe = regexp.MustCompile(`(?:^|[^A-Za-z])(?i:exec(?:ut(?:e|or|ion))?|(?:power)?shell|bash|commands?|commandline|run)(?:[^a-z]|$)|` +
		`[A-Za-z0-9](?:Exec(?:ut(?:e|or|ion))?|Shell|Bash|Commands?|CommandLine|Run)(?:[^a-z]|$)`)
	// agentWordRe is what a file says that has to do with a model: general words, for no
	// list of products is ever complete. One too many only keeps a finding.
	agentWordRe = regexp.MustCompile(`(?i)prompt|completion|` + modelWords)
	modelWordRe = regexp.MustCompile(`(?i)` + modelWords)
	// userAgentRe is the HTTP header, no agent.
	userAgentRe = regexp.MustCompile(`(?i)user[-_ ]agent`)
	stringRe    = regexp.MustCompile("\"(?:[^\"\\\\\\n]|\\\\.)*\"|'(?:[^'\\\\\\n]|\\\\.)*'|`[^`]*`")
)

// modelWords are those of agentWordRe that never mean a question to a person.
const modelWords = `agent|model|llm|gpt|llama|assistant|chat|claude|gemini|openai|anthropic|mistral|bedrock|langchain|langgraph|crewai|autogen|` +
	`semantic_kernel|dspy|mcp|tool_(?:choice|use|call)|toolChoice|function_call|input_?schema|structuredtool|basetool|bind_tools|with_tools|["'](?:function|parameters)\\?["']\s*:`

// fileNamesAgent reports whether the file, or its path, names an agent, a model
// or a tool schema.
func fileNamesAgent(path string, content []byte) bool {
	return agentWordRe.MatchString(path) || agentWordRe.Match(userAgentRe.ReplaceAll(content, nil))
}

// notAShellToolList says why an AI-031 match is no agent's tool list, or "".
// regions and namesAgent, which is fileNamesAgent, read the file when first asked.
func notAShellToolList(regions func() []lexctx.Region, content []byte, f *findings.Finding, namesAgent func() bool) string {
	start := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	list, ok := listAfter(regions, content, start)
	if !ok || len(bytes.TrimSpace(list)) == 0 { // the brackets of a type, written in a way nox doesn't read
		return ""
	}
	if !shellWordRe.Match(list) {
		return "none of the list's names runs a command: the word is only the end or the beginning of another one"
	}
	if rest := stringRe.ReplaceAll(list, nil); !hasLetter(rest) && !bytes.ContainsAny(rest, "{(") && !namesAgent() {
		return "a list of plain strings in a file that names no agent, model or tool schema"
	}
	return ""
}

// listAfter returns what stands, its comments blanked, between the brackets of the first list at or
// after from: `[…]`, or the braces of a Go `[]string{…}`. ok is false when it
// does not end within maxToolList.
func listAfter(readRegions func() []lexctx.Region, content []byte, from int) (list []byte, ok bool) {
	limit := min(len(content), from+maxToolList)
	open := bytes.IndexByte(content[from:limit], '[')
	if open < 0 {
		return nil, false
	}
	open += from
	regions := readRegions()
	if m := goSliceRe.FindIndex(content[open:limit]); m != nil {
		open = elementsOf(regions, content, open, open+m[1]-1, limit)
	}
	depth := 0
	for i := open; i < limit; i++ {
		if lexctx.KindAt(regions, i) != lexctx.KindCode {
			continue
		}
		switch content[i] {
		case '[', '{', '(':
			depth++
		case ']', '}', ')':
			depth--
			if depth == 0 {
				list = bytes.Clone(content[open+1 : i])
				for k := range list {
					if lexctx.KindAt(regions, open+1+k) == lexctx.KindComment {
						list[k] = ' '
					}
				}
				return list, true
			}
		}
	}
	return nil, false
}

// elementsOf returns where the elements of a Go slice begin whose element type
// begins at from: at the first brace of its own that is no part of the type, as
// those of interface{} and struct{…} are. Without one it returns open.
func elementsOf(regions []lexctx.Region, content []byte, open, from, limit int) int {
	depth := 0
	for i := from; i < limit; i++ {
		if lexctx.KindAt(regions, i) != lexctx.KindCode {
			continue
		}
		switch content[i] {
		case '(', '[':
			depth++
		case ')', ']', '}':
			depth--
		case '{':
			if depth == 0 && !goTypeBraceRe.Match(content[from:i]) {
				return i
			}
			depth++
		case '\n':
			if depth == 0 {
				return open
			}
		}
	}
	return open
}

var goTypeBraceRe = regexp.MustCompile(`\b(?:interface|struct)\s*$`)

// goSliceRe is the bracket a Go slice or array type begins with.
var goSliceRe = regexp.MustCompile(`^\[(?:\.{3}|\d+)?\][ \t]*[\w*(\[]`)

func hasLetter(b []byte) bool {
	return bytes.ContainsFunc(b, func(r rune) bool { return r == '_' || strings.ContainsRune(letters, r) })
}

const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
