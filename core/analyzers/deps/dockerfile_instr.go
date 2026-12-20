package deps

import "strings"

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

// dockerInstructions reads content as instructions. Blank and comment lines
// are dropped, inside a continued instruction too, as Docker drops them. A
// heredoc (<<EOF, <<-EOF, <<"EOF", <<'EOF') runs from the line after the
// instruction that opens it to the line that holds only its delimiter, or
// to the end of the file; a body line is never an instruction.
func dockerInstructions(content []byte) []dockerInstruction {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	var out []dockerInstruction
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		keyword := strings.Fields(trimmed)[0]
		ins := dockerInstruction{keyword: strings.ToUpper(keyword), line: i + 1}
		first := strings.TrimSpace(trimmed[len(keyword):])
		cont := strings.HasSuffix(first, `\`)
		ins.segs = append(ins.segs, shellSeg{line: i + 1, text: strings.TrimSuffix(first, `\`)})
		parts := []string{strings.TrimSuffix(trimmed, `\`)}
		for cont && i+1 < len(lines) {
			i++
			next := strings.TrimSpace(lines[i])
			if next == "" || strings.HasPrefix(next, "#") {
				continue
			}
			cont = strings.HasSuffix(next, `\`)
			t := strings.TrimSuffix(next, `\`)
			ins.segs = append(ins.segs, shellSeg{line: i + 1, text: t})
			parts = append(parts, t)
		}
		ins.text = strings.Join(parts, " ")
		for _, hd := range heredocs(ins.segs) {
			var body []shellSeg
			for i+1 < len(lines) {
				i++
				if strings.TrimSpace(lines[i]) == hd {
					break
				}
				body = append(body, shellSeg{line: i + 1, text: lines[i], newCommand: true})
			}
			ins.bodies = append(ins.bodies, body)
		}
		out = append(out, ins)
	}
	return out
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
