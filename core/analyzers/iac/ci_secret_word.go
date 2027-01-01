package iac

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

// IAC-351 reads the name of a CI variable and no more than the start of its
// value. A token variable is often given a plain word because a template needs
// some value (#1654). That is still reported, as low: nothing shows that the word
// is no secret.
//
// Only TOKEN names. A password can be any word.

var (
	// tokenWord is a token variable whose whole value is lowercase words.
	tokenWord = regexp.MustCompile(`(?i)^[ \t]*(?:[A-Z0-9_]*_)?TOKEN[ \t]*:[ \t]*(.*)$`)
	wordValue = regexp.MustCompile(`^(?:[a-z]+(?:[-_][a-z]+)*|"[a-z]+(?:[-_][a-z]+)*"|'[a-z]+(?:[-_][a-z]+)*')(?:[ \t]+#.*)?$`)
	// weakStems mark the passwords that are built around one of these.
	weakStems = []string{"pass", "secret", "admin", "root", "qwert", "asdf", "zxcv", "letmein", "love", "changeme"}
)

// longestWord is what a value may hold and still count as a plain word.
const longestWord = 24

// weakPasswords are common passwords that are made of letters alone.
var weakPasswords = wordSet(`abc abcd abcdef access andrew angel apple arsenal azerty banana baseball batman buster charlie
	cheese chelsea chocolate computer cookie daniel default docker dragon flower football freedom george ginger golden
	google guest harley hello hockey hunter internet jennifer jessica jordan killer kubernetes liverpool login lovely
	master matrix michael michelle monkey mongo mustang mysql naruto ninja oracle orange pepper pokemon postgres princess
	purple rabbitmq ranger raspberry redis robert samsung shadow silver soccer spring starwars summer sunshine superman
	test testing thomas toor trustno ubuntu vagrant welcome whatever winter yellow autumn jesus ashley nicole
	amanda joshua matthew maggie tigger pussy fuckyou biteme qazwsx zaq`)

func wordSet(words string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(words) {
		out[w] = true
	}
	return out
}

// plainWordValue reports a value that reads as a word and as none of the
// passwords people use.
func plainWordValue(value string) bool {
	if !wordValue.MatchString(value) {
		return false
	}
	value, _, _ = strings.Cut(value, "#")
	word := strings.Trim(strings.TrimSpace(value), `"'`)
	if len(word) > longestWord || weakPasswords[word] || strings.Count(word, word[:1]) == len(word) {
		return false
	}
	for _, stem := range weakStems {
		if strings.Contains(word, stem) {
			return false
		}
	}
	return true
}

// lowerPlainWordTokens reports as low an IAC-351 whose value is a plain word.
func lowerPlainWordTokens(in []findings.Finding, content []byte) {
	var lines []string
	for i := range in {
		f := &in[i]
		if f.RuleID != "IAC-351" {
			continue
		}
		if lines == nil {
			lines = strings.Split(string(content), "\n")
		}
		n := f.Location.StartLine - 1
		if n < 0 || n >= len(lines) {
			continue
		}
		if m := tokenWord.FindStringSubmatch(strings.TrimRight(lines[n], " \t\r")); len(m) == 2 && plainWordValue(m[1]) {
			f.Severity = findings.SeverityLow
			f.Message += " (the value reads as a plain word, not as a token or password)"
		}
	}
}
