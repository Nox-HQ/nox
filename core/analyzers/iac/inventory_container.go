package iac

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nox-hq/nox/core/infra"
	"github.com/nox-hq/nox/core/rules/structural"
)

// ---- Dockerfile ---------------------------------------------------------------

var (
	dockerFromRe = regexp.MustCompile(`(?i)^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?`)
	dockerUserRe = regexp.MustCompile(`(?i)^USER\s+(\S+)`)
	// dockerCopyFromRe: COPY --from=<stage> (or ADD), the stage a file is taken from.
	dockerCopyFromRe = regexp.MustCompile(`(?i)^(?:COPY|ADD)\s+(?:--\S+\s+)*?--from=(\S+)`)
	dockerEnvRe      = regexp.MustCompile(`(?i)^ENV\s+(.*)$`)
)

type dockerStage struct {
	base    string
	alias   string
	user    string
	line    int
	env     map[string]string
	hasFrom bool
	// copyFrom names the stages this one copies files from.
	copyFrom []string
}

// dockerfileResources describes the image a Dockerfile builds: the final stage,
// which is what ships. An earlier stage's USER or base does not reach it.
func dockerfileResources(path string, content []byte) []infra.Resource {
	lines := logicalLines(string(content))
	stages := parseDockerStages(lines)
	if len(stages) == 0 {
		return nil
	}
	final := stages[len(stages)-1]
	r := infra.Resource{
		Kind: "Dockerfile", Name: filepath.Base(path), File: path, Class: infra.ClassImage,
		Line: final.line, EndLine: lines[len(lines)-1].line, Properties: map[string]string{},
	}
	r.Properties["image_pin"] = pinOf(resolveStageBase(stages, final))
	r.Properties["user"] = dockerUser(stages, final)
	for name, v := range final.env {
		if isCredentialName(name) {
			setEnv(&r, name, literalSource(v))
		}
	}
	return []infra.Resource{r}
}

// parseDockerStages reads the stages of a Dockerfile, each with the line of its
// FROM and the USER and ENV it sets. One reader for every caller: the image
// inventory and the per-stage refinement of findings (dockerfile_stages.go).
func parseDockerStages(lines []logicalLine) []*dockerStage {
	var stages []*dockerStage
	var cur *dockerStage
	for _, l := range lines {
		text := strings.TrimSpace(l.text)
		if m := dockerFromRe.FindStringSubmatch(text); m != nil {
			cur = &dockerStage{base: m[1], alias: m[2], line: l.line, env: map[string]string{}, hasFrom: true}
			stages = append(stages, cur)
			continue
		}
		if cur == nil {
			continue
		}
		if m := dockerUserRe.FindStringSubmatch(text); m != nil {
			cur.user = m[1]
		}
		if m := dockerCopyFromRe.FindStringSubmatch(text); m != nil {
			cur.copyFrom = append(cur.copyFrom, m[1])
		}
		if m := dockerEnvRe.FindStringSubmatch(text); m != nil {
			for k, v := range dockerEnvPairs(m[1]) {
				cur.env[k] = v
			}
		}
	}
	return stages
}

// resolveStageBase follows `FROM build AS final` back to the image it names.
func resolveStageBase(stages []*dockerStage, s *dockerStage) string {
	base := s.base
	for i := len(stages) - 1; i >= 0; i-- {
		if stages[i] != s && stages[i].alias != "" && strings.EqualFold(stages[i].alias, base) {
			return resolveStageBase(stages[:i+1], stages[i])
		}
	}
	return base
}

// dockerUser is the user the final image runs as. A stage that starts FROM
// another stage inherits its USER.
func dockerUser(stages []*dockerStage, s *dockerStage) string {
	if s.user != "" {
		return userValue(s.user)
	}
	for i := len(stages) - 1; i >= 0; i-- {
		if stages[i] != s && stages[i].alias != "" && strings.EqualFold(stages[i].alias, s.base) {
			return dockerUser(stages[:i+1], stages[i])
		}
	}
	return "root (no USER)"
}

func userValue(u string) string {
	switch {
	case strings.ContainsAny(u, "$"):
		return infra.Dynamic
	case u == "root" || u == "0" || strings.HasPrefix(u, "root:") || strings.HasPrefix(u, "0:"):
		return "root"
	}
	return u
}

type logicalLine struct {
	text string
	line int
	// end is the instruction's last line, without the text of a heredoc.
	end int
}

// heredocRe matches the opening of a heredoc in a RUN, COPY or ADD, whose lines
// are text and hold no instruction.
var heredocRe = regexp.MustCompile(`^\d*<<(-?)((?:"[^"]*"|'[^']*'|\\.|[^\s"'\\<>|&;()])+)`)

// quotedPartRe is a part of a shell word in quotes, or one escaped character. The word
// that closes a heredoc is written without them: <<'END'FILE ends at ENDFILE.
var quotedPartRe = regexp.MustCompile(`"([^"]*)"|'([^']*)'|\\(.)`)

// heredocs is the words that close the heredocs an instruction opens, in order;
// a tab in front of one means that tabs before it do not count. A `<<` inside
// quotes opens none.
func heredocs(text string) []string {
	text = strings.TrimSpace(text)
	at := strings.IndexAny(text, " \t")
	if at < 0 {
		return nil
	}
	args := text[at+1:]
	word := text[:at]
	if strings.EqualFold(word, "ONBUILD") { // the instruction stands behind it
		args = strings.TrimSpace(args)
		end := strings.IndexAny(args, " \t")
		if end < 0 {
			return nil
		}
		word, args = args[:end], args[end+1:]
	}
	switch strings.ToUpper(word) {
	case "RUN", "COPY", "ADD":
	default:
		return nil
	}
	var out []string
	quote := byte(0)
	for i := 0; i < len(args); i++ {
		c := args[i]
		switch {
		case c == '\\' && quote != '\'':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case i == 0 || args[i-1] == ' ' || args[i-1] == '\t':
			if m := heredocRe.FindStringSubmatch(args[i:]); m != nil {
				closing := quotedPartRe.ReplaceAllString(m[2], "$1$2$3")
				if m[1] == "-" {
					closing = "\t" + closing
				}
				out = append(out, closing)
				i += len(m[0]) - 1
				continue
			}
			fallthrough
		default:
			if c == '\'' || c == '"' {
				quote = c
			}
		}
	}
	return out
}

// heredocLines finds the end of heredocs. It holds the lines by their text, so
// an opening that is never closed costs no reading of the rest of the file.
type heredocLines struct {
	raw   []string
	at    map[string][]int // the lines that are this word
	atTab map[string][]int // and with tabs before it
}

func (h *heredocLines) index() {
	h.at, h.atTab = map[string][]int{}, map[string][]int{}
	for i, l := range h.raw {
		l = strings.TrimRight(l, "\r")
		h.at[l] = append(h.at[l], i)
		h.atTab[strings.TrimLeft(l, "\t")] = append(h.atTab[strings.TrimLeft(l, "\t")], i)
	}
}

// end returns the index of the line that closes the heredocs text opens, or
// after when it opens none or one of them is never closed.
func (h *heredocLines) end(text string, after int) int {
	end := after
	for _, word := range heredocs(text) {
		if h.at == nil {
			h.index()
		}
		lines := h.at[word]
		if bare, tabs := strings.CutPrefix(word, "\t"); tabs {
			lines = h.atTab[bare]
		}
		i := sort.SearchInts(lines, end+1)
		if i == len(lines) {
			return after
		}
		end = lines[i]
	}
	return end
}

// escapeRe is the parser directive that sets what continues a line. Only the other two
// directives may stand before it; after anything else it is a comment.
var escapeRe = regexp.MustCompile("(?i)^(?:[ \\t]*#[ \\t]*(?:syntax|check)[ \\t]*=[^\\n]*\\n)*[ \\t]*#[ \\t]*escape[ \\t]*=[ \\t]*([`\\\\])[ \\t\\r]*(?:\\n|$)")

// escapeOf is the character that escapes another in the Dockerfile src, and continues a line.
func escapeOf(src string) string {
	if m := escapeRe.FindStringSubmatch(src); m != nil {
		return m[1]
	}
	return "\\"
}

// logicalLines joins backslash continuations and drops comments, blank lines
// and the text of heredocs, keeping the line each statement starts on.
func logicalLines(src string) []logicalLine {
	var out []logicalLine
	var buf strings.Builder
	start := 0
	raw := strings.Split(src, "\n")
	bodies := heredocLines{raw: raw}
	escape := escapeOf(src)
	for i := 0; i < len(raw); i++ {
		trimmed := strings.TrimSpace(raw[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") { // neither ends an instruction
			continue
		}
		leading := ""
		if buf.Len() == 0 {
			start = i + 1
		} else if raw[i] != "" && (raw[i][0] == ' ' || raw[i][0] == '\t') {
			leading = " " // what stood before the text keeps the words apart
		}
		if strings.HasSuffix(trimmed, escape) && !strings.HasSuffix(trimmed, escape+escape) { // two are one written out
			buf.WriteString(strings.TrimSuffix(leading+trimmed, escape)) // joined as the build does
			continue
		}
		buf.WriteString(leading + trimmed)
		out = append(out, logicalLine{text: buf.String(), line: start, end: i + 1})
		i = bodies.end(buf.String(), i)
		buf.Reset()
	}
	if buf.Len() > 0 {
		out = append(out, logicalLine{text: buf.String(), line: start, end: len(raw)})
	}
	if len(out) == 0 {
		out = append(out, logicalLine{line: 1, end: 1})
	}
	return out
}

// dockerEnvPairs reads `ENV A=1 B=2` and `ENV A 1`.
func dockerEnvPairs(s string) map[string]string {
	out := map[string]string{}
	s = strings.TrimSpace(s)
	if !strings.Contains(strings.Fields(s + " x")[0], "=") {
		name, value, _ := strings.Cut(s, " ")
		out[name] = strings.Trim(strings.TrimSpace(value), `"'`)
		return out
	}
	for _, f := range strings.Fields(s) {
		if k, v, ok := strings.Cut(f, "="); ok {
			out[k] = strings.Trim(v, `"'`)
		}
	}
	return out
}

// ---- Compose ------------------------------------------------------------------

func composeResources(path string, content []byte) []infra.Resource {
	docs, err := structural.Parse(content)
	if err != nil {
		return nil
	}
	var out []infra.Resource
	for _, doc := range docs {
		services := mappingValue(doc, "services")
		if services == nil || services.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(services.Content); i += 2 {
			name, spec := services.Content[i], services.Content[i+1]
			if spec.Kind != yaml.MappingNode {
				continue
			}
			r := infra.Resource{
				Kind: "compose_service", Name: name.Value, File: path, Class: infra.ClassWorkload,
				Line: name.Line, EndLine: maxLine(spec), Properties: map[string]string{},
			}
			composeProperties(&r, spec)
			out = append(out, r)
		}
	}
	return out
}

func composeProperties(r *infra.Resource, spec *yaml.Node) {
	if image := mapChild(spec, "image"); image != nil {
		r.Properties["image_pin"] = pinOf(scalar(image))
	}
	r.Properties["privileged"] = boolProp(mapChild(spec, "privileged"), "false")
	hostNet := "false"
	if scalar(mapChild(spec, "network_mode")) == "host" {
		hostNet = "true"
	}
	r.Properties["host_network"] = hostNet
	hostPID := "false"
	if scalar(mapChild(spec, "pid")) == "host" {
		hostPID = "true"
	}
	r.Properties["host_pid"] = hostPID
	if u := scalar(mapChild(spec, "user")); u != "" {
		r.Properties["user"] = userValue(u)
	} else {
		r.Properties["user"] = "root (no user)"
	}
	r.Properties["capabilities_added"] = capabilitySummary(seqItems(mapChild(spec, "cap_add")))
	composeEnv(r, mapChild(spec, "environment"))
}

// composeEnv reads the map and the list form of `environment`.
func composeEnv(r *infra.Resource, env *yaml.Node) {
	if env == nil {
		return
	}
	switch env.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(env.Content); i += 2 {
			if name := env.Content[i].Value; isCredentialName(name) {
				setEnv(r, name, literalSource(scalar(env.Content[i+1])))
			}
		}
	case yaml.SequenceNode:
		for _, item := range env.Content {
			name, value, ok := strings.Cut(scalar(item), "=")
			if ok && isCredentialName(name) {
				setEnv(r, name, literalSource(value))
			}
		}
	}
}
