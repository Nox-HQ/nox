package ai

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
)

// AI-006 (a logged prompt) and AI-007 (a logged key) are patterns, and a
// pattern reads one line. A log call written over several lines hid its value
// from them (#1535):
//
//	log.info(
//	    "prompt: %s",
//	    prompt,
//	)
//
// So the two rules read such a call a second time with its lines joined. They
// are the same rules, with their files, words and exceptions; the place of a
// finding is that in the file.
//
// On a later line the value itself has to stand, as a name or as the key it is
// read by. The word in a text is not enough there: a long call is mostly text.

// logCallRe is the head of a call that writes a log or prints, up to its
// bracket. It is narrower than the rules' own heads, in which any name that ends
// in log or print counts, as in catalog.create( and login(.
var logCallRe = regexp.MustCompile(`(?:^|[^\w.])(?:` +
	`(?:\w+\.)*(?:(?i:log|logger|logging|slog|console)|\w*(?:_log|_logger|Log|Logger))\.(?i:debug|info|warn|warning|error|critical|exception|trace|notice|verbose|log|print|fatal|panic)(?:f|ln|w|Context)?` +
	`|(?:fmt\.)?(?:[Pp]rint(?:f|ln)?|Fprint(?:f|ln)?)` +
	`)\(`)

// loggedValueRe finds the values each rule is about; the group is the rest of the
// name and the field read of it.
var loggedValueRe = map[string]*regexp.Regexp{
	"AI-006": regexp.MustCompile(`(?i)\b(?:prompt|system_message|completion|response\.(?:text|content)|chat_response)(\w*(?:\.\w+)?)`),
	"AI-007": regexp.MustCompile(`(?i)(?:openai_api_key|anthropic_api_key|api_key|bearer_token)(\w*(?:\.\w+)?)`),
}

var (
	// aboutValueRe is a name or field that tells something about the value and
	// does not hold it: prompt_tokens, prompt.length, api_key_id.
	aboutValueRe = regexp.MustCompile(`(?i:(?:^|[_.])(?:` + aboutWords + `))$|(?:Count|Tokens?|Len|Length|Size|Ids?|IDs?|Names?|Version|Hash|Type|File|Path|Usage|Models?|Index|Total|Used|Format|Error|Reason|Status|Limit|Feedback)$`)
	// measuresRe is what stands before a value that is only measured or tested.
	measuresRe = regexp.MustCompile(`(?:\b(?:len|bool|type|id|hash|count|isinstance)\(\s*|\b(?:if|not)\s+|!)(?:[\w.]|\[[\w."']*\])*(?:(?:\[|\.get\()\s*["'])?$`)
	// measuredRe is the same behind it: prompt.length, data["prompt"].length, key is not None.
	measuredRe = regexp.MustCompile(`^["'\])]*\s*(?:\.(?:length|size|count)\b|is\s+(?:not\s+)?None\b|[!=]==?|(?:not\s+)?in\s)`)
	// keyReadRe is a key read from what the name holds: .get("model"), ["model"].
	keyReadRe = regexp.MustCompile(`^(?:\(|\[)\s*["']([\w-]+)["']`)
)

const aboutWords = `count|tokens?|len|length|size|ids?|uuid|names?|version|hash|type|file|path|usage|models?|index|total|cost|used|format|error|exc|reason|status|env|ttl|seconds|limit|feedback`

// personRe is a program that asks a person at a terminal: its prompt is no model's.
var personRe = regexp.MustCompile(`(?i)\b(?:stdin|isatty|getpass|readline|raw_input|inquirer|questionary|prompt_toolkit|terminal|tty)\b|interactive|\binput\(`)

func newLogCallEngine(all []*rules.Rule) *rules.Engine {
	set := rules.NewRuleSet()
	for _, r := range all {
		if loggedValueRe[r.ID] != nil {
			set.Add(r)
		}
	}
	return rules.NewEngine(set)
}

// logCallsOverLines returns what AI-006 and AI-007 find in log calls that go over
// several lines, where the finding ends on a later line than it begins.
func (a *Analyzer) logCallsOverLines(path string, lang lexctx.Lang, content []byte) ([]findings.Finding, error) {
	if lang == lexctx.LangUnknown || !loggedValueRe["AI-006"].Match(content) && !loggedValueRe["AI-007"].Match(content) {
		return nil, nil
	}
	regions := lexctx.Classify(lang, content)
	joined, calls := joinLogCalls(regions, content)
	if len(calls) == 0 {
		return nil, nil
	}
	found, err := a.logCalls.ScanFile(path, joined)
	if err != nil {
		return nil, fmt.Errorf("log calls over several lines: %w", err)
	}
	was, is := lineStarts(joined), lineStarts(content)
	var out []findings.Finding
	asksPerson := personRe.Match(content) && !modelWordRe.MatchString(path) && !modelWordRe.Match(userAgentRe.ReplaceAll(content, nil))
	for _, f := range found {
		if f.RuleID == "AI-006" && asksPerson {
			continue // the prompt of a terminal
		}
		l := &f.Location
		from, to := was[l.StartLine-1]+l.StartColumn-1, was[l.EndLine-1]+l.EndColumn-1
		c := sort.Search(len(calls), func(i int) bool { return calls[i].close > from })
		if c == len(calls) || calls[c].open > to || !holdsValue(regions, content, calls[c], loggedValueRe[f.RuleID]) {
			continue
		}
		l.StartLine, l.StartColumn = lineAndColumn(is, from)
		l.EndLine, l.EndColumn = lineAndColumn(is, to)
		if l.EndLine > l.StartLine {
			out = append(out, f)
		}
	}
	return out, nil
}

// span is a call's brackets.
type span struct{ open, close int }

// joinLogCalls returns content with every line break inside a log call replaced by
// a blank, so that each byte keeps its place, and those calls.
func joinLogCalls(regions []lexctx.Region, content []byte) ([]byte, []span) {
	var joined []byte
	var calls []span
	past := 0
	for _, m := range logCallRe.FindAllIndex(content, -1) {
		open := m[1] - 1
		if open < past || lexctx.KindAt(regions, open) != lexctx.KindCode {
			continue
		}
		closing := matchingCloseParen(regions, content, open)
		if closing < 0 {
			workcount.Add(workcount.Rescan, min(maxLogCallScan, len(content)-open))
			past = open + maxLogCallScan // a call too long to read, or none
			continue
		}
		workcount.Add(workcount.Rescan, closing-open)
		past = closing
		if bytes.IndexByte(content[open:closing], '\n') < 0 {
			continue
		}
		if joined == nil {
			joined = bytes.Clone(content)
		}
		for i := open; i < closing; i++ {
			if joined[i] == '\n' || joined[i] == '\r' {
				joined[i] = ' '
			}
		}
		calls = append(calls, span{open, closing})
	}
	return joined, calls
}

// holdsValue reports whether the call is given the value: by its name, or by a text
// that is the key it is read by.
func holdsValue(regions []lexctx.Region, content []byte, call span, value *regexp.Regexp) bool {
	args := content[call.open+1 : call.close]
	for _, m := range value.FindAllSubmatchIndex(args, -1) {
		if tellsAbout(args[m[2]:m[3]], args[m[3]:]) || measuresRe.Match(args[max(0, m[0]-64):m[0]]) || measuredRe.Match(args[m[3]:]) {
			continue
		}
		end := call.open + 1 + m[2]
		if lexctx.KindAt(regions, end-1) == lexctx.KindCode || lexctx.KindAt(regions, end-1) == lexctx.KindString && readsByKey(regions, content, call.open, end) {
			return true
		}
	}
	return false
}

// tellsAbout reports whether the name, by its end, or the key read of it is about the
// value. after is what follows the name.
func tellsAbout(rest, after []byte) bool {
	if bytes.HasSuffix(rest, []byte(".format")) && bytes.HasPrefix(after, []byte("(")) {
		return false // prompt.format(user=user) is the prompt, filled in
	}
	name, isGet := bytes.CutSuffix(rest, []byte(".get"))
	if key := keyReadRe.FindSubmatch(after); key != nil && (isGet || after[0] == '[') {
		return aboutValueRe.Match(name) || aboutValueRe.Match(key[1])
	}
	return aboutValueRe.Match(rest)
}

func lineStarts(content []byte) []int {
	starts := []int{0}
	for i, b := range content {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

func lineAndColumn(starts []int, at int) (line, column int) {
	line = sort.SearchInts(starts, at+1)
	return line, at - starts[line-1] + 1
}
