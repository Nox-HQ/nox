package deps

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// A digest-pinned base image is read for what it has installed (image.go), but
// what ships is the image the Dockerfile BUILDS, and its RUN steps can change
// those packages (nox-hq/nox#1305). warden's linux-test image is built
//
//	FROM golang:1.26.12-bookworm@sha256:…
//	RUN apt-get update && apt-get upgrade -y \
//	    && apt-get install -y --only-upgrade libexpat1=2.5.0-1+deb12u6 \
//	    && apt-get install -y python3 nodejs jq libnss-wrapper
//
// and nox reported the deb12u5 expat advisories of the base image against it.
//
// A pinned install names the version the built image has: apt installs exactly
// that version or fails the build (a downgrade too, without
// --allow-downgrades). So `name=version` replaces the base image's version of
// that binary package (image.Contents.WithDebVersions).
//
// Nothing else in a RUN step names a version. What `apt-get upgrade` or an
// unpinned `apt-get install` leaves depends on the archive on the day of the
// build: the same Dockerfile built a week apart holds different packages, and
// nox answers the same for the same inputs. Resolving it against today's
// archive would make the answer depend on when the scan ran, and assuming it
// fixed what it could would be a silent all-clear for whatever the archive did
// not have yet. Those steps are reported as what they are: changes nox cannot
// see. Each finding they may affect says so, and the scan records an advisory
// degradation naming them.

// aptPin is one `name=version` a package-manager install names.
type aptPin struct {
	binary, version string
	line            int
	// onlyUpgrade is apt's --only-upgrade: a package that is not installed
	// stays not installed.
	onlyUpgrade bool
	seq         int // order among the stage's package steps
}

// aptBlind is a step that changes packages without naming their versions.
type aptBlind struct {
	line int
	what string // the command, shortened: "apt-get upgrade"
	// manager is the package database it changes: "dpkg", "apk" or "rpm".
	// It can change only the packages read from that database: an apt-get
	// upgrade does not touch the Go toolchain in /usr/local/go.
	manager string
	// all: it can change any installed package (an upgrade of everything, a
	// .deb from a file). Otherwise binaries names the ones it can change; what
	// it also installs or upgrades as their dependencies is not known.
	all      bool
	binaries []string
	seq      int
}

// stageSteps is what one build stage's RUN steps do to its packages.
type stageSteps struct {
	pins  []aptPin
	blind []aptBlind
}

// packageSteps returns, index-aligned with ParseDockerfile's packages, the
// package-manager steps of the stage each image starts. A stage built FROM
// another stage is not followed: its steps change a copy of the image, and
// the stage it is built on may ship as it was.
//
// The alignment is by the FROM's line (dockerfileFromLines), not by counting:
// this walk skips heredoc bodies and ParseDockerfile does not, so a SQL
// heredoc's "FROM users" line would otherwise move every later stage's steps
// onto the wrong image.
func packageSteps(content []byte) []stageSteps {
	byLine := map[int]*stageSteps{}
	stages := map[string]bool{}
	var cur *stageSteps // the stage being read, or nil
	seq := 0

	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := reFromInstruction.FindStringSubmatch(trimmed); m != nil {
			// The same skips as ParseDockerfile, so the two stay aligned.
			if alias := m[2]; alias != "" {
				stages[strings.ToLower(alias)] = true
			}
			cur = nil
			if !skipImageRef(m[1], stages) {
				if name, _ := parseImageRef(m[1]); name != "" {
					cur = &stageSteps{}
					byLine[i+1] = cur
				}
			}
			continue
		}
		fields := strings.Fields(trimmed)
		isRun := strings.EqualFold(fields[0], "RUN")
		// Gather the instruction: continuation lines, and the bodies of any
		// heredocs it opens, which are shell script too.
		var segs []shellSeg
		first := strings.TrimSpace(trimmed[len(fields[0]):])
		cont := strings.HasSuffix(first, `\`)
		segs = append(segs, shellSeg{line: i + 1, text: strings.TrimSuffix(first, `\`)})
		for cont && i+1 < len(lines) {
			i++
			next := strings.TrimSpace(lines[i])
			if next == "" || strings.HasPrefix(next, "#") {
				// Docker drops comment and empty lines inside a continued
				// instruction, and the continuation goes on past them.
				continue
			}
			cont = strings.HasSuffix(next, `\`)
			segs = append(segs, shellSeg{line: i + 1, text: strings.TrimSuffix(next, `\`)})
		}
		// A heredoc body is shell script when the shell is what reads it:
		// RUN <<EOF, or RUN bash <<EOF. RUN python3 <<EOF is not.
		bodyIsShell := isRun && reShellHeredoc.MatchString(segs[0].text)
		for _, hd := range heredocs(segs) {
			for i+1 < len(lines) {
				i++
				body := lines[i]
				if strings.TrimSpace(body) == hd {
					break
				}
				if bodyIsShell {
					segs = append(segs, shellSeg{line: i + 1, text: body, newCommand: true})
				}
			}
		}
		if !isRun || cur == nil {
			continue
		}
		for _, cmd := range shellCommands(segs) {
			seq++
			addPackageStep(cur, cmd, seq)
		}
	}
	fromLines := dockerfileFromLines(content)
	out := make([]stageSteps, len(fromLines))
	for k, l := range fromLines {
		if st := byLine[l]; st != nil {
			out[k] = *st
		}
	}
	return out
}

var reShellHeredoc = regexp.MustCompile(`^(?:(?:/bin/|/usr/bin/)?(?:ba|da)?sh(?:\s+-\S+)*\s+)?<<`)

// shellSeg is one physical line of an instruction.
type shellSeg struct {
	line int
	text string
	// newCommand: the line starts a new command (a heredoc body line), where
	// a continuation line carries the one before it on.
	newCommand bool
}

var reHeredoc = regexp.MustCompile(`<<-?\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?`)

// heredocs lists the delimiters of the heredocs an instruction opens, in order.
func heredocs(segs []shellSeg) []string {
	var out []string
	for _, s := range segs {
		for _, m := range reHeredoc.FindAllStringSubmatch(s.text, -1) {
			out = append(out, m[1])
		}
	}
	return out
}

type shellWord struct {
	text string
	line int
}

// shellCommands splits an instruction into simple commands, each a list of
// words with the line it was written on. It reads the shell well enough to
// find package-manager commands: quotes, &&, ||, ;, | and & between commands.
// The exec form (RUN ["apt-get", …]) is one command.
func shellCommands(segs []shellSeg) [][]shellWord {
	if len(segs) > 0 && strings.HasPrefix(strings.TrimSpace(segs[0].text), "[") {
		var argv []string
		joined := ""
		for _, s := range segs {
			joined += s.text + " "
		}
		if json.Unmarshal([]byte(joined), &argv) == nil {
			cmd := make([]shellWord, 0, len(argv))
			for _, a := range argv {
				cmd = append(cmd, shellWord{text: a, line: segs[0].line})
			}
			return [][]shellWord{cmd}
		}
	}
	var cmds [][]shellWord
	var cmd []shellWord
	var word strings.Builder
	inWord, wordLine := false, 0
	endWord := func() {
		if inWord {
			cmd = append(cmd, shellWord{text: word.String(), line: wordLine})
		}
		word.Reset()
		inWord = false
	}
	endCmd := func() {
		endWord()
		if len(cmd) > 0 {
			cmds = append(cmds, cmd)
		}
		cmd = nil
	}
	for _, s := range segs {
		if s.newCommand {
			endCmd()
		}
		text := s.text
		var quote byte
		for j := 0; j < len(text); j++ {
			c := text[j]
			switch {
			case quote != 0:
				if c == quote {
					quote = 0
				} else {
					word.WriteByte(c)
				}
			case c == '\'' || c == '"':
				if !inWord {
					inWord, wordLine = true, s.line
				}
				quote = c
			case c == '\\' && j+1 < len(text):
				j++
				if !inWord {
					inWord, wordLine = true, s.line
				}
				word.WriteByte(text[j])
			case c == '#' && !inWord:
				j = len(text) // a shell comment runs to the end of the line
			case c == '&' || c == '|' || c == ';' || c == '(' || c == ')':
				endCmd()
			case c == ' ' || c == '\t':
				endWord()
			default:
				if !inWord {
					inWord, wordLine = true, s.line
				}
				word.WriteByte(c)
			}
		}
		endWord()
	}
	endCmd()
	return cmds
}

var reEnvAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// addPackageStep records cmd in st if it changes installed packages.
func addPackageStep(st *stageSteps, cmd []shellWord, seq int) {
	// Leading VAR=value assignments and wrappers that run the rest.
	for len(cmd) > 0 && (reEnvAssignment.MatchString(cmd[0].text) ||
		cmd[0].text == "sudo" || cmd[0].text == "env" || cmd[0].text == "command" || cmd[0].text == "nice") {
		cmd = cmd[1:]
	}
	if len(cmd) == 0 {
		return
	}
	line := cmd[0].line
	switch tool := path.Base(cmd[0].text); tool {
	case "apt-get", "apt":
		addApt(st, tool, cmd[1:], line, seq)
	case "dpkg":
		for _, w := range cmd[1:] {
			if w.text == "-i" || w.text == "--install" {
				st.blind = append(st.blind, aptBlind{line: line, what: "dpkg --install", manager: "dpkg", all: true, seq: seq})
				return
			}
		}
	case "apk", "dnf", "yum", "microdnf", "zypper", "tdnf":
		manager := "rpm"
		if tool == "apk" {
			manager = "apk"
		}
		// Not modelled beyond this: an upgrade or install changes packages
		// whose versions the Dockerfile does not name.
		args := nonOptions(cmd[1:], nil)
		if len(args) == 0 {
			return
		}
		switch args[0].text {
		case "upgrade", "update", "dist-upgrade", "add", "install", "up", "dup", "in":
			if tool == "apk" && args[0].text == "update" {
				return // refreshes the index, changes nothing installed
			}
			st.blind = append(st.blind, aptBlind{line: line, what: tool + " " + args[0].text, manager: manager, all: true, seq: seq})
		}
	}
}

// aptValueOptions take the next word as their value.
var aptValueOptions = map[string]bool{
	"-o": true, "--option": true, "-c": true, "--config-file": true,
	"-t": true, "--target-release": true, "--default-release": true,
}

// nonOptions drops options, and the values of those in valued.
func nonOptions(args []shellWord, valued map[string]bool) []shellWord {
	var out []shellWord
	for i := 0; i < len(args); i++ {
		a := args[i].text
		if strings.HasPrefix(a, "-") {
			if valued[a] {
				i++
			}
			continue
		}
		out = append(out, args[i])
	}
	return out
}

func addApt(st *stageSteps, tool string, args []shellWord, line, seq int) {
	words := nonOptions(args, aptValueOptions)
	if len(words) == 0 {
		return
	}
	sub, specs := words[0].text, words[1:]
	switch sub {
	case "upgrade", "dist-upgrade", "full-upgrade":
		st.blind = append(st.blind, aptBlind{line: line, what: tool + " " + sub, manager: "dpkg", all: true, seq: seq})
	case "install", "reinstall":
		onlyUpgrade := false
		for _, a := range args {
			if a.text == "--only-upgrade" {
				onlyUpgrade = true
			}
		}
		var unpinned []string
		for _, s := range specs {
			name, version, pinned := strings.Cut(s.text, "=")
			switch {
			case strings.HasSuffix(s.text, ".deb") || strings.HasPrefix(s.text, "/") || strings.HasPrefix(s.text, "./"):
				st.blind = append(st.blind, aptBlind{line: s.line, what: tool + " " + sub + " " + s.text, manager: "dpkg", all: true, seq: seq})
				continue
			case pinned && version != "" && !strings.ContainsAny(version, "$*?[`"):
				name, _, _ = strings.Cut(name, ":") // libexpat1:amd64
				st.pins = append(st.pins, aptPin{binary: name, version: version, line: s.line, onlyUpgrade: onlyUpgrade, seq: seq})
				continue
			}
			// A bare name, a variable or glob version, a /release: the
			// version installed is the archive's on the day.
			name, _, _ = strings.Cut(name, "/")
			name, _, _ = strings.Cut(name, ":")
			unpinned = append(unpinned, strings.TrimRight(name, "+-"))
		}
		if len(unpinned) > 0 {
			st.blind = append(st.blind, aptBlind{line: line, what: tool + " " + sub + " " + strings.Join(unpinned, " "), manager: "dpkg", binaries: unpinned, seq: seq})
		}
	case "remove", "purge", "autoremove":
		// Removing a package can only make a base-image finding moot, never
		// hide one; it is noted, not modelled.
		st.blind = append(st.blind, aptBlind{line: line, what: strings.TrimSpace(tool + " " + sub + " " + joinWords(specs)), manager: "dpkg", all: sub == "autoremove", binaries: wordTexts(specs), seq: seq})
	}
}

func wordTexts(ws []shellWord) []string {
	out := make([]string, 0, len(ws))
	for _, w := range ws {
		out = append(out, w.text)
	}
	return out
}

func joinWords(ws []shellWord) string { return strings.Join(wordTexts(ws), " ") }

// pinVersions is the version each pinned binary ends at: the last pin wins.
func (st stageSteps) pinVersions() map[string]string {
	if len(st.pins) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, p := range st.pins {
		out[p.binary] = p.version
	}
	return out
}

// lastPin is the last pin of binary, or nil.
func (st stageSteps) lastPin(binary string) *aptPin {
	var last *aptPin
	for i := range st.pins {
		if st.pins[i].binary == binary {
			last = &st.pins[i]
		}
	}
	return last
}

// blindAfter lists the steps after seq that can change a package read from
// manager's database: any such package, or one of binaries.
func (st stageSteps) blindAfter(seq int, manager string, binaries []string) []aptBlind {
	var out []aptBlind
	for _, b := range st.blind {
		if b.seq <= seq || b.manager != manager {
			continue
		}
		if b.all || overlaps(b.binaries, binaries) {
			out = append(out, b)
		}
	}
	return out
}

func overlaps(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}
