package iac

import (
	"path/filepath"
	"regexp"
	"slices"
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
	for _, chain := range finalStageChains(lines, stages) {
		raw := strings.Split(string(content), "\n")
		keep := make([]bool, len(raw))
		for _, l := range lines {
			at := stageAt(stages, l.line)
			if at < 0 || !slices.Contains(chain, at) || (at != final && l.line == stages[at].line) {
				continue
			}
			for n := l.line; n <= l.end && n <= len(raw); n++ {
				keep[n-1] = true
			}
		}
		for i := range raw {
			if !keep[i] {
				raw[i] = ""
			}
		}
		texts = append(texts, []byte(strings.Join(raw, "\n")))
	}
	return texts
}

// maxImages bounds the images told apart when the build chooses the base.
const maxImages = 16

// finalStageChains returns, for each image the last stage can become, the
// stages it is made of: the last one and those it is built FROM.
//
// `FROM ${BASE}` is read with the default of the file's own ARG. Without one,
// as in `FROM base-${TARGETARCH}`, the build decides which stage it is, and
// every earlier stage whose name fits makes an image of its own. A stage that
// lacks an instruction is then found also when the others have it.
func finalStageChains(lines []logicalLine, stages []*dockerStage) [][]int {
	args := globalArgs(lines, stages[0].line)
	var done [][]int
	open := [][]int{{len(stages) - 1}}
	for len(open) > 0 {
		chain := open[0]
		open = open[1:]
		last := chain[len(chain)-1]
		bases := earlierStages(stages[:last], stages[last].base, args)
		if len(bases) == 0 || len(done)+len(open)+len(bases) > maxImages {
			// Too many to tell apart: what they set is not taken for granted.
			done = append(done, chain)
			continue
		}
		for _, b := range bases {
			open = append(open, append(slices.Clone(chain), b))
		}
	}
	return done
}

// earlierStages returns the stages a FROM can mean, none for an image.
func earlierStages(earlier []*dockerStage, base string, args map[string]string) []int {
	name, known := expandArgs(base, args)
	if known {
		if j := stageRef(earlier, name); j >= 0 {
			return []int{j}
		}
		return nil
	}
	var out []int
	fits := namePattern(name)
	for j, s := range earlier {
		if s.alias != "" && fits.MatchString(s.alias) {
			out = append(out, j)
		}
	}
	return out
}

var (
	dockerArgRe = regexp.MustCompile(`(?i)^ARG\s+(.*)$`)
	// dockerVarRe: $NAME, ${NAME} and ${NAME:-default}.
	dockerVarRe = regexp.MustCompile(`\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)(?::-([^{}]*))?[^{}]*\})`)
)

// globalArgs returns the defaults of the ARGs before the first FROM, the only
// ones a FROM can use.
func globalArgs(lines []logicalLine, firstFrom int) map[string]string {
	args := map[string]string{}
	for _, l := range lines {
		if l.line >= firstFrom {
			break
		}
		m := dockerArgRe.FindStringSubmatch(strings.TrimSpace(l.text))
		if m == nil {
			continue
		}
		for _, f := range strings.Fields(m[1]) {
			if name, value, ok := strings.Cut(f, "="); ok {
				args[name], _ = expandArgs(strings.Trim(value, `"'`), args)
			}
		}
	}
	return args
}

const maxArgText = 1024

// expandArgs puts the defaults into s. known is false when a variable without
// one is left; it stays in s as it was written.
//
// A name is short. Text that grows beyond maxArgText, as ARGs can make it that
// each hold the one before twice, is no name, and stays unknown.
func expandArgs(s string, args map[string]string) (out string, known bool) {
	known = true
	size := len(s)
	out = dockerVarRe.ReplaceAllStringFunc(s, func(v string) string {
		m := dockerVarRe.FindStringSubmatch(v)
		if value := args[m[1]+m[2]]; value != "" && size+len(value) <= maxArgText {
			size += len(value)
			return value // with a $ left, it stays unknown
		}
		if m[3] != "" {
			return m[3]
		}
		known = false
		return v
	})
	return out, known && !strings.Contains(out, "$")
}

// namePattern matches the stage names s can stand for, a variable being any text.
func namePattern(s string) *regexp.Regexp {
	var b strings.Builder
	last := 0
	for _, loc := range dockerVarRe.FindAllStringIndex(s, -1) {
		b.WriteString(regexp.QuoteMeta(s[last:loc[0]]) + ".*")
		last = loc[1]
	}
	b.WriteString(regexp.QuoteMeta(s[last:]))
	return regexp.MustCompile("(?i)^" + b.String() + "$")
}
