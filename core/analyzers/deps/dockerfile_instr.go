package deps

import (
	"regexp"
	"slices"
	"strings"
)

// A Dockerfile is read as instructions, not lines. Every walk over one —
// ParseDockerfile's images, dockerfileFromLines' FROM lines, buildOnlyStages'
// stages, packageSteps' RUN steps — reads it through dockerInstructions, so
// they skip exactly the same lines and stay index-aligned. Each walk once
// read lines itself, and only packageSteps skipped heredoc bodies: a SQL
// heredoc's `FROM users` became a base image called "users" in the SBOM,
// with a CONT-002 finding, and opened a stage in the build-stage walk
// (#1326).

// dockerInstruction is one instruction of a Dockerfile, with its
// continuation lines and the bodies of the heredocs it opens.
type dockerInstruction struct {
	// keyword is the instruction, upper-cased: FROM, RUN, COPY, ….
	keyword string
	// line is the 1-based line the instruction starts on.
	line int
	// text is the whole instruction, keyword included, its continuation
	// lines joined by a space.
	text string
	// segs are its physical lines after the keyword, without the trailing
	// backslash.
	segs []shellSeg
	// bodies are the heredoc bodies it opens, in order, without their
	// delimiter lines. A body line starts a new command.
	bodies [][]shellSeg
}

// dockerInstructions reads content as instructions; see readDockerfileInstructions.
func dockerInstructions(content []byte) []dockerInstruction {
	instrs, _ := readDockerfileInstructions(content)
	return instrs
}

// unterminatedHeredoc is a heredoc whose delimiter line never comes.
type unterminatedHeredoc struct {
	line      int
	delimiter string
}

// readDockerfileInstructions reads content as instructions. Blank and comment
// lines are dropped, inside a continued instruction too, as Docker drops
// them. A line continues when it ends in the escape character: a backslash,
// or the one an `# escape=` parser directive names. A heredoc runs from the
// line after the instruction that opens it to the line that holds only its
// delimiter; a body line is never an instruction. A heredoc with no
// delimiter line consumes nothing: its lines are read as instructions
// again, and it is returned, so the scan can say where it could not tell
// what the Dockerfile builds (#1355 review).
func readDockerfileInstructions(content []byte) ([]dockerInstruction, []unterminatedHeredoc) {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	esc := parserEscape(lines)
	var out []dockerInstruction
	var open []unterminatedHeredoc
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		keyword := strings.Fields(trimmed)[0]
		ins := dockerInstruction{keyword: strings.ToUpper(keyword), line: i + 1}
		first, cont := cutContinuation(strings.TrimSpace(trimmed[len(keyword):]), esc)
		whole, _ := cutContinuation(trimmed, esc)
		text, segs := joinedLines{}, joinedLines{}
		text.add(whole, i+1)
		segs.add(first, i+1)
		last := first
		for cont && i+1 < len(lines) {
			i++
			next := strings.TrimSpace(lines[i])
			if next == "" || strings.HasPrefix(next, "#") {
				continue
			}
			var t string
			t, cont = cutContinuation(next, esc)
			if goesOnAsWord(last, lines[i]) { // Docker puts nothing in between
				word := t
				if blank := strings.IndexAny(t, " \t"); blank >= 0 {
					word = t[:blank]
				}
				segs.extend(word)
				text.extend(word)
				t = t[len(word):]
				if t == "" {
					continue
				}
			}
			last = t
			segs.add(t, i+1)
			text.add(t, i+1)
		}
		ins.segs = segs.done()
		ins.text = strings.TrimSuffix(joinSegs(text.done()), " ")
		for _, hd := range heredocDelimiters(ins) {
			end := -1
			for k := i + 1; k < len(lines); k++ {
				if strings.TrimSpace(lines[k]) == hd {
					end = k
					break
				}
			}
			if end < 0 {
				open = append(open, unterminatedHeredoc{line: ins.line, delimiter: hd})
				break
			}
			var body []shellSeg
			for k := i + 1; k < end; k++ {
				body = append(body, shellSeg{line: k + 1, text: lines[k], newCommand: true})
			}
			ins.bodies = append(ins.bodies, body)
			i = end
		}
		out = append(out, ins)
	}
	return out, open
}

// cutContinuation returns line without the escape character that continues it. Two of
// them at the end are one written out, and the line ends there.
func cutContinuation(line, esc string) (string, bool) {
	if strings.HasSuffix(line, esc+esc) {
		return line, false
	}
	return strings.CutSuffix(line, esc)
}

// joinedLines are the lines of one instruction, each put together once from the pieces of
// a word that goes over several.
type joinedLines struct {
	segs   []shellSeg
	pieces [][]string
}

func (j *joinedLines) add(text string, line int) {
	j.segs = append(j.segs, shellSeg{line: line})
	j.pieces = append(j.pieces, []string{text})
}

func (j *joinedLines) extend(word string) {
	last := len(j.pieces) - 1
	j.pieces[last] = append(j.pieces[last], word)
}

func (j *joinedLines) done() []shellSeg {
	for i := range j.segs {
		j.segs[i].text = strings.Join(j.pieces[i], "")
	}
	return j.segs
}

// goesOnAsWord reports whether no blank stands between a line that is continued and the
// next, so that a word can go over both.
func goesOnAsWord(before, next string) bool {
	return before != "" && strings.TrimRight(before, " \t") == before && strings.TrimLeft(next, " \t") == next
}

// reParserDirective is a parser directive line: # name=value.
var reParserDirective = regexp.MustCompile(`^#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(.*?)\s*$`)

// parserEscape returns the escape character: a backslash, or the backtick an
// `# escape=` directive names. Directives are read only at the top of the
// file: the first line that is not one (a blank line, a comment, an
// instruction) ends them.
func parserEscape(lines []string) string {
	for _, l := range lines {
		m := reParserDirective.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			break
		}
		if strings.EqualFold(m[1], "escape") && m[2] == "`" {
			return "`"
		}
	}
	return `\`
}

// heredocDelimiters lists the delimiters of the heredocs an instruction
// opens, in order. A heredoc is a shell word that starts with << (after an
// optional file descriptor), outside quotes, and names a delimiter
// directly: <<EOF, <<-EOF, <<"EOF", <<'a.txt'. Not a here-string
// (<<< "x"), not a shift inside a quoted script or $((1<<x)), not a bare <<.
// Only RUN, COPY and ADD open one, also behind ONBUILD. The instruction is read as a
// whole, for a quote can go over its lines.
func heredocDelimiters(ins dockerInstruction) []string {
	words := shellWords(ins.text)
	if ins.keyword == "ONBUILD" && len(words) > 0 {
		words = words[1:]
	}
	if len(words) == 0 || !slices.Contains([]string{"RUN", "COPY", "ADD"}, strings.ToUpper(words[0])) {
		return nil
	}
	var out []string
	for _, w := range words[1:] {
		if d, ok := heredocWord(w); ok {
			out = append(out, d)
		}
	}
	return out
}

// reHeredocWord is a heredoc word, its quotes still on.
var reHeredocWord = regexp.MustCompile(`^\d*<<-?((?:"[^\s<>"']*"|'[^\s<>"']*'|[^\s<>"'])+)$`)

// heredocWord is the line that closes the heredoc: the word without its quotes, also
// where only a part of it stands in some.
func heredocWord(w string) (string, bool) {
	m := reHeredocWord.FindStringSubmatch(w)
	if m == nil {
		return "", false
	}
	word := strings.NewReplacer(`"`, "", `'`, "").Replace(m[1])
	return word, word != ""
}

// shellWords splits a line into words at unquoted blanks, keeping quotes and
// backslash escapes in the words.
func shellWords(line string) []string {
	var words []string
	var b strings.Builder
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			b.WriteByte(c)
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(line) {
				i++
				b.WriteByte(line[i])
			}
		case c == '\'' || c == '"':
			quote = c
			b.WriteByte(c)
		case c == '\\' && i+1 < len(line):
			b.WriteByte(c)
			i++
			b.WriteByte(line[i])
		case c == ' ' || c == '\t':
			if b.Len() > 0 {
				words = append(words, b.String())
				b.Reset()
			}
		default:
			b.WriteByte(c)
		}
	}
	if b.Len() > 0 {
		words = append(words, b.String())
	}
	return words
}

// dockerFrom is one FROM instruction, as every walk reads it.
type dockerFrom struct {
	line  int
	ref   string
	alias string // lower-cased, or ""
	// image: the FROM names a published image, which ParseDockerfile
	// reports; not scratch, a variable, or an earlier stage.
	image         bool
	name, version string
}

// dockerFroms reads the FROM instructions of a Dockerfile. A stage's alias
// is registered before its own reference is judged, and stage names are
// case-insensitive, as Docker reads them.
func dockerFroms(instrs []dockerInstruction) []dockerFrom {
	stages := map[string]bool{}
	var out []dockerFrom
	for _, ins := range instrs {
		m := reFromInstruction.FindStringSubmatch(ins.text)
		if m == nil {
			continue
		}
		f := dockerFrom{line: ins.line, ref: m[1], alias: strings.ToLower(m[2])}
		if f.alias != "" {
			stages[f.alias] = true
		}
		if !skipImageRef(f.ref, stages) {
			f.name, f.version = parseImageRef(f.ref)
			f.image = f.name != ""
		}
		out = append(out, f)
	}
	return out
}
