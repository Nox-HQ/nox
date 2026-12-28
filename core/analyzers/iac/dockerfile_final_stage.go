package iac

import (
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/rules"
)

// IAC-121 (HEALTHCHECK), IAC-122 (USER) and IAC-124 (LABEL with the authors)
// ask what an image lacks. A build with several stages makes its image from the
// last one, so an instruction in a build stage says nothing about it, and a
// change to a build stage changes nothing about it (#1557).
//
// The rules therefore read the file as the image sees it: the final stage and
// the stages of the same file it is built FROM, whose USER, HEALTHCHECK and
// LABEL it inherits. The other lines are blanked rather than removed, so a
// finding keeps its line, and only the final stage's FROM is left to anchor it.

// finalStageRules are the rules judged on the image rather than on the file.
var finalStageRules = []string{"IAC-121", "IAC-122", "IAC-124"}

// finalStageRuleSet returns the rules of finalStageRules in defs.
func finalStageRuleSet(defs []rules.Rule) *rules.RuleSet {
	rs := rules.NewRuleSet()
	for i := range defs {
		if slices.Contains(finalStageRules, defs[i].ID) {
			rs.Add(&defs[i])
		}
	}
	return rs
}

// judgeFinalStage replaces the findings of finalStageRules, which the engine
// read from the whole file, with those of the final stage. A finding the whole
// file gave before keeps that fingerprint as an alias, so a baseline or VEX
// entry written for it still counts.
func (a *Analyzer) judgeFinalStage(path string, in []findings.Finding, content []byte) ([]findings.Finding, error) {
	if !isDockerfilePath(strings.ToLower(filepath.Base(path))) {
		return in, nil
	}
	images := finalImageTexts(content)
	if len(images) == 0 {
		return in, nil
	}
	var judged []findings.Finding
	seen := map[string]bool{}
	for _, image := range images {
		found, err := a.finalStage.ScanFile(path, image)
		if err != nil {
			return nil, err
		}
		for i := range found {
			if !seen[found[i].RuleID] {
				seen[found[i].RuleID] = true
				judged = append(judged, found[i])
			}
		}
	}
	before := map[string]string{}
	out := make([]findings.Finding, 0, len(in)+len(judged))
	for i := range in {
		if slices.Contains(finalStageRules, in[i].RuleID) {
			before[in[i].RuleID] = in[i].Fingerprint
			continue
		}
		out = append(out, in[i])
	}
	for i := range judged {
		if fp := before[judged[i].RuleID]; fp != "" && fp != judged[i].Fingerprint {
			judged[i].AliasFingerprints = append(judged[i].AliasFingerprints, fp)
		}
		out = append(out, judged[i])
	}
	return out, nil
}

// finalImageTexts returns what the final image is made of: content with every
// other line blanked. That is every other stage, what stands before the first
// FROM, the FROM of a stage the final one is built on, and the text of a
// heredoc, which holds no instruction. There is more than one text where the
// build decides which stage the final one is built on, and none when the file
// has no FROM.
func finalImageTexts(content []byte) [][]byte {
	lines := logicalLines(string(content))
	stages := parseDockerStages(lines)
	if len(stages) == 0 {
		return nil
	}
	final := len(stages) - 1
	var texts [][]byte
	args, ungiven := globalArgs(lines, stages[0].line, escapeOf(string(content)))
	for _, chain := range finalStageChains(args, ungiven, stages) {
		in := make([]bool, len(stages))
		for _, i := range chain {
			in[i] = true
		}
		raw := strings.Split(string(content), "\n")
		kept, at := 0, -1 // the lines before kept are done; the stage read
		blank := func(to int) {
			for ; kept < min(to, len(raw)); kept++ {
				raw[kept] = ""
			}
		}
		for _, l := range lines {
			from := at+1 < len(stages) && stages[at+1].line == l.line
			if from {
				at++
			}
			if at < 0 || !in[at] || from && at != final {
				continue
			}
			blank(l.line - 1)
			if from && !fromRe.MatchString(raw[l.line-1]) { // the word goes over two lines
				raw[l.line-1] = l.text
			}
			kept = l.end
		}
		blank(len(raw))
		texts = append(texts, []byte(strings.Join(raw, "\n")))
	}
	return texts
}

// maxImages bounds the images told apart when the build chooses the base, and
// maxGuesses how often all names are searched for one that fits.
const (
	maxImages  = 16
	maxGuesses = 64
)

// finalStageChains returns, for each image the last stage can become, the
// stages it is made of: the last one and those it is built FROM.
//
// `FROM ${BASE}` is read with the default of the file's own ARG. Without one,
// as in `FROM base-${TARGETARCH}`, the build decides which stage it is, and
// every earlier stage whose name fits makes an image of its own. A stage that
// lacks an instruction is then found also when the others have it. Where nothing of the
// name is written, or what is written names no stage, it can be an image from elsewhere
// as well.
func finalStageChains(args, ungiven map[string]string, stages []*dockerStage) [][]int {
	named := map[string][]int{} // the stages of each name, in order
	for i, s := range stages {
		if s.alias != "" {
			named[strings.ToLower(s.alias)] = append(named[strings.ToLower(s.alias)], i)
		}
	}
	guesses := 0
	var done [][]int
	open := [][]int{{len(stages) - 1}}
	for len(open) > 0 {
		chain := open[0]
		open = open[1:]
		last := chain[len(chain)-1]
		bases, guessed := earlierStages(named, last, stages[last].base, args)
		if guessed {
			guesses++
		}
		images := len(bases)
		// The build can name an image too, or be given nothing: FROM alpine${SUFFIX}.
		plain := strings.ToLower(expandUngiven(stages[last].base, ungiven))
		elsewhere := guessed && (expandArgs(stages[last].base, args) == unknown || imageNameRe.MatchString(plain) && len(named[plain]) == 0)
		if elsewhere {
			images++
		}
		switch {
		case len(bases) == 0 || len(done)+len(open)+images > maxImages || guesses > maxGuesses:
			// Too many to tell apart: what they set is not taken for granted.
			done = append(done, chain)
		case len(bases) == 1 && !elsewhere:
			open = append(open, append(chain, bases[0]))
		default:
			if elsewhere {
				done = append(done, slices.Clone(chain))
			}
			for _, b := range bases {
				open = append(open, append(slices.Clone(chain), b))
			}
		}
	}
	return done
}

// earlierStages returns the stages before stage number before that a FROM can
// mean, none for an image. guessed is true where the build decides which.
func earlierStages(named map[string][]int, before int, base string, args map[string]string) (found []int, guessed bool) {
	latest := func(of []int) (int, bool) {
		i := sort.SearchInts(of, before)
		return i - 1, i > 0
	}
	name := expandArgs(base, args)
	if !strings.Contains(name, unknown) {
		of := named[strings.ToLower(name)]
		if i, ok := latest(of); ok {
			return of[i : i+1], false
		}
		return nil, false
	}
	fits := namePattern(name)
	for alias, of := range named {
		if i, ok := latest(of); ok && fits.MatchString(alias) {
			found = append(found, of[i])
		}
	}
	slices.Sort(found)
	return found, true
}

var (
	dockerArgRe  = regexp.MustCompile(`(?i)^ARG\s+(.*)$`)
	fromRe       = regexp.MustCompile(`(?i)^\s*FROM\b`)
	imageNameRe  = regexp.MustCompile(`^\w(?:[\w./:@-]*\w)?$`)
	dockerNameRe = regexp.MustCompile(`^[A-Za-z_]\w*`)
	// platformArgRe are the ARGs the build itself sets. A VARIANT can be empty.
	platformArgRe = regexp.MustCompile(`^(?:BUILD|TARGET)(?:PLATFORM|OS|ARCH|VARIANT)$`)
)

// quotedFields splits at blanks outside quotes.
func quotedFields(s, escape string) []string {
	var quote rune
	escaped := false
	return strings.FieldsFunc(s, func(r rune) bool {
		switch {
		case escaped:
			escaped = false
		case string(r) == escape && quote != '\'':
			escaped = true
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'':
			quote = r
		default:
			return r == ' ' || r == '\t'
		}
		return false
	})
}

// globalArgs returns the defaults of the ARGs before the first FROM, the only
// ones a FROM can use, and the values when the build is given none: an ARG without a
// default is empty then.
func globalArgs(lines []logicalLine, firstFrom int, escape string) (args, ungiven map[string]string) {
	args = map[string]string{}
	ungiven = map[string]string{"BUILDVARIANT": "", "TARGETVARIANT": ""} // most platforms have none
	for _, l := range lines {
		if l.line >= firstFrom {
			break
		}
		m := dockerArgRe.FindStringSubmatch(strings.TrimSpace(l.text))
		if m == nil {
			continue
		}
		for _, f := range quotedFields(m[1], escape) {
			name, value, ok := strings.Cut(f, "=")
			if ok {
				value = strings.Trim(value, `"'`)
				args[name] = expandArgs(value, args)
				ungiven[name] = expandUngiven(value, ungiven)
			} else if !platformArgRe.MatchString(name) {
				ungiven[name] = ""
			}
		}
	}
	return args, ungiven
}

var usedArgRe = regexp.MustCompile(`\$\{?([A-Za-z_]\w*)`)

// expandUngiven is expandArgs for a build that is given no values: what the file
// declares nowhere is empty then.
func expandUngiven(s string, ungiven map[string]string) string {
	for _, m := range usedArgRe.FindAllStringSubmatch(s, -1) {
		if _, declared := ungiven[m[1]]; !declared && !platformArgRe.MatchString(m[1]) {
			ungiven[m[1]] = ""
		}
	}
	return expandArgs(s, ungiven)
}

const (
	// maxArgText bounds what is read of a name, and what it grows to: ARGs can each
	// hold the one before twice.
	maxArgText = 1024
	// unknown stands in an expanded text for what only the build knows.
	unknown = "\x00"
)

// expandArgs puts the defaults into s, as the build does when it is given no other
// value: $NAME, ${NAME}, and a word for a variable that is unset (${NAME:-word}) or
// set (${NAME:+word}), which can hold variables itself. A variable without a default,
// and an operator nox does not read, become unknown.
func expandArgs(s string, args map[string]string) string {
	if len(s) > maxArgText {
		return unknown
	}
	var out strings.Builder
	for i := 0; i < len(s) && out.Len() <= maxArgText; {
		if s[i] != '$' {
			out.WriteByte(s[i])
			i++
			continue
		}
		i++
		if i < len(s) && s[i] == '{' {
			end := closingBrace(s, i)
			if end < 0 {
				return out.String() + unknown
			}
			out.WriteString(expandBraces(s[i+1:end], args))
			i = end + 1
			continue
		}
		name := dockerNameRe.FindString(s[i:])
		out.WriteString(argValue(name, args))
		i += len(name)
	}
	if out.Len() > maxArgText {
		return unknown
	}
	return out.String()
}

// expandBraces is the value of ${inner}.
func expandBraces(inner string, args map[string]string) string {
	name := dockerNameRe.FindString(inner)
	op := inner[len(name):]
	word, colon := strings.CutPrefix(op, ":")
	value, set := args[name]
	if !set && platformArgRe.MatchString(name) {
		if strings.HasPrefix(word, "+") && !strings.HasSuffix(name, "VARIANT") {
			return expandArgs(word[1:], args)
		}
		return unknown
	}
	if colon && value != "" && strings.Trim(value, unknown) == "" {
		return unknown // it can be empty
	}
	set = set && (value != "" || !colon) // with a colon, empty is unset
	switch {
	case name == "" || op != "" && word == "":
		return unknown
	case op == "":
		return argValue(name, args)
	case word[0] == '-' && set:
		return value
	case word[0] == '-', word[0] == '+' && set:
		return expandArgs(word[1:], args)
	case word[0] == '+':
		return ""
	}
	return unknown
}

func argValue(name string, args map[string]string) string {
	if value, ok := args[name]; ok {
		return value
	}
	return unknown
}

// closingBrace is where the brace at open is closed, or -1.
func closingBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// namePattern matches the stage names an expanded text can stand for, what is unknown
// being any text.
func namePattern(s string) *regexp.Regexp {
	parts := strings.Split(strings.ToValidUTF8(s, ""), unknown)
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	return regexp.MustCompile("(?i)^" + strings.Join(parts, ".*") + "$")
}
