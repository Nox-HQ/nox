package deps

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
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
// A pinned install names the version the built image has, but only when the
// install cannot fail without failing the build: apt installs exactly that
// version or exits non-zero, and a RUN step whose shell exits non-zero stops
// the build. Whether apt's exit decides the shell's is a question about the
// shell around it. `apt-get install x=v || true`, `…; rm -rf …` under a plain
// `sh -c`, `(…; exit 0)`, `… &` and a heredoc that ends in `echo done` all
// build an image that may have the old version, and reading their pins as
// installs is a silent all-clear. So a pin is trusted only where its failure
// fails the RUN (shellScript says where), and anywhere else it is a step nox
// cannot see, like an unpinned upgrade. An apt-get that installs nothing
// (--simulate, --download-only, --print-uris, --assume-no) is not a step at all.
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

// aptPin is one `name=version` a package-manager install names, in a command
// whose failure fails the build.
type aptPin struct {
	binary, version string
	line            int
	// onlyUpgrade is apt's --only-upgrade: a package that is not installed
	// stays not installed.
	onlyUpgrade bool
	seq         int // order among the stage's package steps
}

// aptBlind is a step that changes packages without nox knowing to what.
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

// apkFloor is a `name>=version` (or `name~version`, or `name=version`) an apk
// add names, in a command whose failure fails the build: the lowest version
// the stage can hold (nox-hq/nox#1477).
//
// Because an Alpine repository keeps one release of a package, an exact pin
// breaks on the next -rN; the floor is the form that works, and it is what a
// Dockerfile writes. apk installs that version or newer, or fails and fails
// the build, so an advisory whose fixed version is at or below the floor is
// not one the built image can have.
type apkFloor struct {
	// binary is the package as the Dockerfile names it, version the lowest
	// version the constraint allows.
	binary, version string
	// spec is the constraint as written, for the note on the finding.
	spec string
	line int
	seq  int // order among the stage's package steps
}

// stageSteps is what one build stage's RUN steps do to its packages.
type stageSteps struct {
	pins   []aptPin
	floors []apkFloor
	blind  []aptBlind
}

// packageSteps returns, index-aligned with ParseDockerfile's packages, the
// package-manager steps of the stage each image starts. A stage built FROM
// another stage is not followed: its steps change a copy of the image, and
// the stage it is built on may ship as it was.
//
// The alignment is by the FROM's line (dockerfileFromLines). Both walks read
// the same instructions (dockerInstructions) and the same FROMs
// (dockerFroms), so a heredoc's "FROM users" line is neither's (#1326).
//
// ctxDir is the directory of the Dockerfile, read as the build context, or ""
// when it is not known.
func packageSteps(content []byte, ctxDir string) []stageSteps {
	byLine := map[int]*stageSteps{}
	var cur *stageSteps // the stage being read, or nil
	shellErrexit := false
	seq := 0
	// writes: the base image's working directory is not known.
	writes := stageWrites{}

	instrs := dockerInstructions(content)
	fromAt := map[int]dockerFrom{}
	for _, f := range dockerFroms(instrs) {
		fromAt[f.line] = f
	}
	for _, ins := range instrs {
		if f, ok := fromAt[ins.line]; ok {
			cur, shellErrexit = nil, false
			writes = stageWrites{}
			if f.image {
				cur = &stageSteps{}
				byLine[ins.line] = cur
			}
			continue
		}
		instr := ins.keyword
		isRun := instr == "RUN"
		segs := slices.Clone(ins.segs)
		switch instr {
		case "SHELL":
			shellErrexit = shellFlagsErrexit(joinSegs(segs))
			writes.bash = shellIsBash(joinSegs(segs))
			writes.shell = shellArgv(joinSegs(segs))
			continue
		case "ENV":
			if v, ok := envPathValue(joinSegs(segs)); ok {
				dirs, unknown := pathValue(v)
				writes.pathDirs = append(dirs, writes.pathDirs...)
				writes.pathUnknown = writes.pathUnknown || unknown
			}
		case "WORKDIR":
			writes.workdir = resolveDir(writes.workdir, strings.Trim(joinSegs(segs), `" `))
		case "COPY", "ADD":
			dest := copyWrites(instr, segs[0].text, ctxDir)
			if writes.releaseWriter == "" && coversRelease(dest, writes.workdir) {
				writes.releaseWriter = fmt.Sprintf("%#q at line %d", instr, segs[0].line)
			}
			writes.written = append(writes.written, pathRef{p: dest, cwd: writes.workdir})
		}
		if isRun {
			// RUN --mount=type=cache,target=/var/cache/apt … and the other
			// RUN flags come before the command.
			segs[0].text = reRunFlags.ReplaceAllString(segs[0].text, "")
		}
		// A heredoc body is shell script when the shell is what reads it:
		// RUN <<EOF, or RUN bash <<EOF. RUN python3 <<EOF is not. The line
		// that opens it is then not a command of its own.
		hm := reShellHeredoc.FindStringSubmatch(segs[0].text)
		bodyIsShell := isRun && hm != nil
		errexit := false
		if bodyIsShell {
			// A heredoc's script runs under the flags its shell is given
			// (bash -e <<EOF) and its own `set -e`, nothing else.
			errexit = shellFlagsErrexit(`["sh"` + quoteWords(strings.Fields(hm[1])) + `]`)
		} else if isRun {
			errexit = shellErrexit
		}
		if bodyIsShell {
			for _, body := range ins.bodies {
				segs = append(segs, body...)
			}
		}
		if !isRun || cur == nil {
			continue
		}
		if bodyIsShell {
			segs[0].text = ""
		}
		// The RUN shell runs the whole step. (An exec-form step does not
		// use it, but cannot source os-release either.)
		if writes.releaseWriter == "" {
			writes.releaseWriter = writes.runShellUnread(segs[0].line)
		}
		for _, cmd := range shellScript(segs, errexit, &writes) {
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

var (
	reRunFlags = regexp.MustCompile(`^(?:--[A-Za-z][A-Za-z-]*(?:=\S*)?\s+)+`)
	// reShellHeredoc matches RUN <<EOF and RUN [ba|da]sh [flags] <<EOF, and
	// captures the shell's flags.
	reShellHeredoc = regexp.MustCompile(`^(?:(?:/bin/|/usr/bin/)?(?:ba|da)?sh((?:\s+-\S+)*)\s+)?<<`)
)

func joinSegs(segs []shellSeg) string {
	var b strings.Builder
	for _, s := range segs {
		b.WriteString(s.text)
		b.WriteByte(' ')
	}
	return b.String()
}

func quoteWords(ws []string) string {
	var b strings.Builder
	for _, w := range ws {
		q, _ := json.Marshal(w)
		b.WriteByte(',')
		b.Write(q)
	}
	return b.String()
}

// shellFlagsErrexit reads a SHELL instruction's JSON argv and reports whether
// the shell it names runs with errexit (-e, -ec, -o errexit).
func shellFlagsErrexit(argvJSON string) bool {
	var argv []string
	if json.Unmarshal([]byte(strings.TrimSpace(argvJSON)), &argv) != nil || len(argv) == 0 {
		return false
	}
	on := false
	for j := 1; j < len(argv); j++ {
		on = setFlag(on, argv, &j)
	}
	return on
}

// setFlag applies one argument of `set` (or of a shell's command line) to
// errexit, advancing j past an -o/+o value.
func setFlag(on bool, args []string, j *int) bool {
	a := args[*j]
	switch {
	case (a == "-o" || a == "+o") && *j+1 < len(args):
		*j++
		if args[*j] == "errexit" {
			return a == "-o"
		}
	case reShortFlags.MatchString(a) && strings.Contains(a[1:], "e"):
		return a[0] == '-'
	}
	return on
}

var reShortFlags = regexp.MustCompile(`^[-+][A-Za-z]+$`)

// shellSeg is one physical line of an instruction.
type shellSeg struct {
	line int
	text string
	// newCommand: the line starts a new command (a heredoc body line), where
	// a continuation line carries the one before it on.
	newCommand bool
}

type shellWord struct {
	text string
	line int
	// subst are the bodies of the command substitutions in the word
	// ($(…) and `…`): they run in a subshell, so they cannot end the step,
	// but a kill there still can.
	subst []string
}

// shellCmd is one simple command of a RUN step.
type shellCmd struct {
	words []shellWord
	// raw: the words with their redirections, for what the command writes.
	raw []shellWord
	// trusted: the command runs, and its failing fails the RUN step, so the
	// build. why says otherwise why not, for a pin's note.
	trusted bool
	why     string
}

// stepEnders can end a RUN step before a later command runs, or hand the
// step to something else: `exit 0; apt-get install x=v` builds without the
// install (nox-hq/nox#1324). eval and source run code nox does not read; trap
// sets a handler that runs at exit and can choose the status; exec replaces
// the shell. Counted wherever they appear, in a branch or a function too:
// `if [ "$TARGETARCH" = arm64 ]; then exit 0; fi` skips the pin on arm64.
var stepEnders = map[string]bool{
	"exit": true, "exec": true, "eval": true, "trap": true, "return": true,
	"source": true, ".": true, "kill": true, "logout": true,
}

// commandName is what a command runs, past VAR=value assignments and the
// builtin/command wrappers.
func commandName(ws []shellWord) (name string, line int) {
	for _, w := range ws {
		if reEnvAssignment.MatchString(w.text) || w.text == "builtin" || w.text == "command" {
			continue
		}
		return w.text, w.line
	}
	return "", 0
}

// firstCommandWord is the first word of a command after its VAR=value
// assignments, without reading through builtin or command.
func firstCommandWord(ws []shellWord) string {
	for _, w := range ws {
		if !reEnvAssignment.MatchString(w.text) {
			return w.text
		}
	}
	return ""
}

// pkgManagers are the commands a pin is read from. A function or an alias by
// one of these names runs instead of it.
var pkgManagers = map[string]bool{"apt-get": true, "apt": true, "dpkg": true}

// releasePaths are the os-release files, which hold VAR=value lines:
// sourcing one (`. /etc/os-release`, the usual way to read VERSION_CODENAME)
// sets variables and ends nothing, as long as it is the image's own. Other
// *-release files are not exempt: nothing says what they hold.
var releasePaths = []string{"/etc/os-release", "/usr/lib/os-release"}

func isReleasePath(p string) bool {
	p = path.Clean(p)
	return p == releasePaths[0] || p == releasePaths[1]
}

// stageWrites is what the stage read so far could have written: its working
// directory ("" when not known), and the first instruction or command that
// could write an os-release file, which then stops being exempt.
type stageWrites struct {
	workdir       string
	releaseWriter string
	// written is every path an earlier instruction or command could have
	// written, with the directory it was given in: what decides whether a
	// system binary run later is still the image's own (#1337).
	written []pathRef
	// pathDirs are directories an ENV PATH= in the stage puts on PATH;
	// pathUnknown, that an ENV PATH= named one nox cannot resolve.
	pathDirs    []string
	pathUnknown bool
	// runPathDirs and runPathUnknown are the same for the RUN step being
	// read: export PATH=... or a bare PATH=... assignment.
	runPathDirs    []string
	runPathUnknown bool
	// bash is whether a SHELL instruction made bash the RUN shell.
	bash bool
	// shell is a SHELL instruction's argv, or nil for /bin/sh -c.
	shell []string
	// links are system binaries an ln made a link to another system
	// binary, by link path: ln -sf /bin/bash /bin/sh leaves /bin/sh the
	// image's own as long as /bin/bash is (#1349).
	links map[string]string
}

// clone is an independent copy, for reading a script that runs inside a
// command (sh -c '…') without its PATH changes leaking out.
func (sw *stageWrites) clone() *stageWrites {
	if sw == nil {
		return &stageWrites{}
	}
	c := *sw
	c.written = slices.Clone(sw.written)
	c.pathDirs = slices.Clone(sw.pathDirs)
	c.runPathDirs = slices.Clone(sw.runPathDirs)
	c.shell = slices.Clone(sw.shell)
	c.links = maps.Clone(sw.links)
	return &c
}

// defaultShell is the RUN shell without a SHELL instruction, and dash, which
// it links to on Debian and Ubuntu.
var defaultShell = []string{"/bin/sh", "-c"}

// runShellUnread says why the shell that runs a shell-form RUN step at line
// may not be the image's own, or "": it is outside the system directories,
// or something earlier in the stage could have replaced it. The shell runs
// the whole step, the pin's own included (#1345 review).
func (sw *stageWrites) runShellUnread(line int) string {
	argv := sw.shell
	if len(argv) == 0 {
		argv = defaultShell
	}
	ws := make([]shellWord, len(argv))
	for i, a := range argv {
		ws[i] = shellWord{text: a, line: line}
	}
	prog := argv[0]
	if path.Base(prog) == "env" {
		rest := envCommand(ws, prog)
		if len(rest) == 0 {
			return ""
		}
		if !strings.Contains(rest[0].text, "/") {
			dirs, unknown, _ := commandPath(ws)
			if why := sw.replacedOnPath(rest[0].text, dirs, unknown); why != "" {
				return fmt.Sprintf("the RUN shell %#q (%s)", rest[0].text, why)
			}
			return ""
		}
		prog = rest[0].text
	}
	if !strings.Contains(prog, "/") {
		if why := sw.replacedOnPath(prog, nil, false); why != "" {
			return fmt.Sprintf("the RUN shell %#q (%s)", prog, why)
		}
		return ""
	}
	prog = path.Clean(prog)
	if !systemBinary.MatchString(prog) {
		return fmt.Sprintf("the RUN shell %#q (a program nox does not read)", prog)
	}
	candidates := []string{prog}
	if prog == "/bin/sh" || prog == "/usr/bin/sh" {
		candidates = append(candidates, "/bin/dash")
	}
	for _, c := range candidates {
		if sw.mayHaveWritten(c) {
			return fmt.Sprintf("the RUN shell %#q (the stage may have replaced %s)", argv[0], c)
		}
	}
	return ""
}

// defaultPathDirs are the directories on a Debian image's default PATH.
var defaultPathDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// pathValue reads a PATH value: its literal directories, and whether any
// entry is one nox cannot resolve (another variable, a relative or empty
// entry). $PATH and ${PATH} keep the directories already on it.
func pathValue(v string) (dirs []string, unknown bool) {
	v = strings.Trim(v, `"'`)
	for _, e := range strings.Split(v, ":") {
		switch {
		case e == "$PATH" || e == "${PATH}":
		case e == "" || strings.ContainsAny(e, "$`~") || !strings.HasPrefix(e, "/"):
			unknown = true
		default:
			dirs = append(dirs, path.Clean(e))
		}
	}
	return dirs, unknown
}

// envPathValue is the PATH an ENV instruction sets, if it sets one: ENV
// PATH=/x:$PATH (among other KEY=value pairs) or the legacy ENV PATH /x.
func envPathValue(args string) (string, bool) {
	args = strings.TrimSpace(args)
	if v, ok := strings.CutPrefix(args, "PATH "); ok {
		return strings.TrimSpace(v), true
	}
	for _, f := range strings.Fields(args) {
		if v, ok := strings.CutPrefix(f, "PATH="); ok {
			return v, true
		}
	}
	return "", false
}

// shellBuiltins run in the shell and are not looked up on PATH: the ones
// dash, Debian's /bin/sh and the default RUN shell, has.
var shellBuiltins = map[string]bool{
	"echo": true, "printf": true, "cd": true, "test": true, "[": true, "true": true, "false": true,
	"set": true, "unset": true, "export": true, "read": true, "shift": true, "exit": true, "return": true,
	"eval": true, "exec": true, "trap": true, ".": true, ":": true, "alias": true,
	"unalias": true, "local": true, "readonly": true, "wait": true,
	"command": true, "type": true, "hash": true, "umask": true, "ulimit": true, "getopts": true,
	"pwd": true, "times": true, "kill": true,
}

// bashBuiltins are builtins only bash has. Under dash they are looked up on
// PATH like any program (#1339 review), so they count as builtins only when
// a SHELL instruction names bash.
var bashBuiltins = map[string]bool{
	"declare": true, "typeset": true, "let": true, "source": true, "builtin": true,
}

// isBuiltin reports whether name runs inside the stage's shell.
func (sw *stageWrites) isBuiltin(name string) bool {
	return shellBuiltins[name] || sw != nil && sw.bash && bashBuiltins[name]
}

// shellIsBash reads a SHELL instruction's JSON argv and reports whether it
// names bash.
func shellIsBash(argvJSON string) bool {
	var argv []string
	if json.Unmarshal([]byte(strings.TrimSpace(argvJSON)), &argv) != nil || len(argv) == 0 {
		return false
	}
	prog := argv[0]
	if path.Base(prog) == "env" {
		ws := make([]shellWord, len(argv))
		for i, a := range argv {
			ws[i] = shellWord{text: a}
		}
		rest := envCommand(ws, prog)
		if len(rest) == 0 {
			return false
		}
		prog = rest[0].text
	}
	return path.Base(prog) == "bash"
}

// shellArgv is a SHELL instruction's JSON argv, or nil.
func shellArgv(argvJSON string) []string {
	var argv []string
	if json.Unmarshal([]byte(strings.TrimSpace(argvJSON)), &argv) != nil || len(argv) == 0 {
		return nil
	}
	return argv
}

// replacedOnPath says why a command run by its bare name may not be the
// image's own program, or "": PATH was set to something nox cannot
// resolve, or the stage wrote a file of that name, or wrote into a
// directory on PATH where that name would be found (#1339 review).
func (sw *stageWrites) replacedOnPath(name string, cmdDirs []string, cmdUnknown bool) string {
	if sw == nil || sw.isBuiltin(name) {
		return ""
	}
	if cmdUnknown || sw.pathUnknown || sw.runPathUnknown {
		return "PATH is set to something nox cannot resolve"
	}
	for _, r := range sw.written {
		if r.p != "" && path.Base(path.Clean(r.p)) == name {
			return "a file of that name was written earlier in the stage"
		}
	}
	dirs := slices.Concat(cmdDirs, sw.runPathDirs, sw.pathDirs, defaultPathDirs)
	for _, d := range dirs {
		if sw.mayHaveWritten(path.Join(d, name)) {
			return "the stage may have replaced " + path.Join(d, name)
		}
	}
	return ""
}

// commandPath is the PATH a command's own assignments set: PATH=/x cmd, or
// env PATH=/x cmd.
func commandPath(ws []shellWord) (dirs []string, unknown, set bool) {
	for _, w := range ws {
		v, ok := strings.CutPrefix(w.text, "PATH=")
		switch {
		case ok:
			d, u := pathValue(v)
			dirs, unknown, set = append(dirs, d...), unknown || u, true
		case reEnvAssignment.MatchString(w.text) || w.text == "env" || strings.HasSuffix(w.text, "/env") || strings.HasPrefix(w.text, "-"):
		default:
			return dirs, unknown, set
		}
	}
	return dirs, unknown, set
}

// pathRef is a path as written, and the directory it resolves against.
type pathRef struct {
	p, cwd string
	// removed: an rm or unlink of the path, which a later command can
	// recreate; that command is then judged on its own (#1356).
	removed bool
}

// mayHaveWritten reports whether something earlier in the stage could have
// replaced target.
func (sw *stageWrites) mayHaveWritten(target string) bool {
	return sw.mayHaveWrittenVia(target, 0)
}

// maxLinkDepth bounds following links, which may form a cycle.
const maxLinkDepth = 8

func (sw *stageWrites) mayHaveWrittenVia(target string, depth int) bool {
	targets := usrMergeAliases(target)
	for _, r := range sw.written {
		if coversPath(r.p, r.cwd, targets) {
			return true
		}
	}
	// A link is replaced when what it points at is, before or after the
	// link was made.
	for _, t := range targets {
		if src, ok := sw.links[t]; ok {
			if depth >= maxLinkDepth || sw.mayHaveWrittenVia(src, depth+1) {
				return true
			}
		}
	}
	return false
}

// lnFlags are the ln options that take no value and leave the last operand
// the link's own path: -s, -f, -n, -T, -v, -r, -L, -P, -b, -i.
var (
	lnShortFlags = regexp.MustCompile(`^-[sfnTvrLPbi]+$`)
	lnLongFlags  = map[string]bool{
		"--symbolic": true, "--force": true, "--no-dereference": true,
		"--no-target-directory": true, "--verbose": true, "--relative": true,
		"--logical": true, "--physical": true, "--backup": true, "--interactive": true,
	}
)

// systemLink reads ws as `ln [options] SOURCE LINK` where both are system
// binaries, and returns them, or ok=false for any other ln (a target
// directory, a computed or quoted name, a source outside the system
// directories), which is then read as a write of every argument. A
// relative symbolic source resolves against the link's directory; a
// relative hard-link source against cwd.
func systemLink(ws []shellWord, cwd string) (link, src string, ok bool) {
	cmd, viaXargs := unwrapAll(ws)
	if viaXargs || len(cmd) == 0 || path.Base(cmd[0].text) != "ln" {
		return "", "", false
	}
	var operands []string
	symbolic, opts := false, true
	for _, w := range cmd[1:] {
		t := w.text
		switch {
		case opts && t == "--":
			opts = false
		case opts && lnShortFlags.MatchString(t):
			symbolic = symbolic || strings.Contains(t, "s")
		case opts && lnLongFlags[t]:
			symbolic = symbolic || t == "--symbolic"
		case opts && strings.HasPrefix(t, "-"):
			return "", "", false
		default:
			if strings.ContainsAny(t, "$`~*?[\"'") {
				return "", "", false
			}
			operands = append(operands, t)
		}
	}
	if len(operands) != 2 {
		return "", "", false
	}
	src, link = operands[0], path.Clean(operands[1])
	if !strings.HasPrefix(src, "/") {
		switch {
		case symbolic:
			src = path.Join(path.Dir(link), src)
		case cwd != "":
			src = path.Join(cwd, src)
		default:
			return "", "", false
		}
	}
	src = path.Clean(src)
	if !systemBinary.MatchString(src) || !systemBinary.MatchString(link) {
		return "", "", false
	}
	return link, src, true
}

// usrMergeAliases are the names a path has on a merged-/usr image (Debian
// since bookworm, Ubuntu since 23.04), where /bin, /sbin and /lib link into
// /usr: a COPY to /usr/bin/sh replaces /bin/sh. On an image that is not
// merged, the alias only ends the exemption, never clears a pin (#1345).
func usrMergeAliases(p string) []string {
	out := []string{p}
	for _, d := range []string{"bin", "sbin", "lib"} {
		if rest, ok := strings.CutPrefix(p, "/"+d+"/"); ok {
			out = append(out, "/usr/"+d+"/"+rest)
		} else if rest, ok := strings.CutPrefix(p, "/usr/"+d+"/"); ok {
			out = append(out, "/"+d+"/"+rest)
		}
	}
	return out
}

// recordWrites notes every path ws could write: redirection targets and
// every argument's path candidates, as the os-release rule reads them.
func (sw *stageWrites) recordWrites(ws []shellWord, cwd string) {
	// apt-get install curl names a package, not a file; the distribution's
	// own binaries are the image's as much as the base image's are.
	if cmd, _ := unwrapAll(ws); len(cmd) > 0 && pkgManagers[path.Base(cmd[0].text)] {
		return
	}
	// ln -sf /bin/bash /bin/sh links one of the image's binaries to
	// another: the link is replaced only when its source is (#1349).
	if link, src, ok := systemLink(ws, cwd); ok {
		// ln -s /usr/bin/env /bin/env names one file twice where /usr is
		// merged, and adds the image's own env where it is not: either way
		// nothing is replaced (#1362).
		if slices.Contains(usrMergeAliases(link), path.Clean(src)) {
			return
		}
		if sw.links == nil {
			sw.links = map[string]string{}
		}
		for _, a := range usrMergeAliases(link) {
			delete(sw.links, a)
		}
		sw.forgetRemoval(link)
		sw.links[link] = src
		return
	}
	// The programs a command runs (nohup /usr/bin/true) are run, not
	// written.
	runs := commandPositions(ws)
	removal := isRemoval(ws)
	for i, w := range ws {
		if runs[i] {
			continue
		}
		if m := reRedirection.FindStringSubmatch(w.text); m != nil {
			t := m[1]
			if t == "" && i+1 < len(ws) {
				t = ws[i+1].text
			}
			sw.written = append(sw.written, pathRef{p: t, cwd: cwd})
			continue
		}
		for _, c := range pathCandidates(w.text) {
			sw.written = append(sw.written, pathRef{p: c, cwd: cwd, removed: removal})
		}
	}
}

// packageManagerUnread says why the package manager a command runs, or a
// wrapper that runs it, may not be the image's own, or "": a write earlier
// in the stage named it, or a directory on PATH ahead of the image's own
// copy, or it runs from outside the system directories. A pin is only as
// good as the program that installs it (#1352).
//
// Unlike the os-release exemption, which ends on any write nox cannot place,
// this asks for evidence: a write that names the program or a directory
// above it. A computed path or a PATH nox cannot resolve would otherwise
// distrust every pin that follows.
func packageManagerUnread(ws []shellWord, sw *stageWrites) string {
	cmd, _ := unwrapAll(ws)
	if sw == nil || len(cmd) == 0 || !pkgManagers[path.Base(cmd[0].text)] {
		return ""
	}
	dirs, _, _ := commandPath(ws)
	// Every program on the way runs the next: the wrappers, env (which
	// unwrapOne steps over) and the package manager itself (#1359 review).
	runs := commandPositions(ws)
	for i, w := range ws {
		if !runs[i] {
			continue
		}
		if why := sw.programReplaced(w.text, dirs); why != "" {
			return fmt.Sprintf("%#q at line %d (%s)", w.text, w.line, why)
		}
	}
	return ""
}

// programReplaced says how the stage replaced the program prog, named by
// its path or found on PATH, or "". Only writes nox can resolve count.
func (sw *stageWrites) programReplaced(prog string, cmdDirs []string) string {
	if strings.Contains(prog, "/") {
		prog = path.Clean(prog)
		switch {
		case !systemBinary.MatchString(prog):
			return "a program nox does not read"
		case sw.resolvedWrite(prog):
			return "the stage may have replaced it"
		}
		return ""
	}
	// Any directory on PATH that the stage wrote the name into may be
	// searched first.
	for _, d := range slices.Concat(cmdDirs, sw.runPathDirs, sw.pathDirs, defaultPathDirs) {
		if sw.resolvedWrite(path.Join(d, prog)) {
			return "the stage may have replaced " + path.Join(d, prog)
		}
	}
	return ""
}

// resolvedWrite reports whether a write earlier in the stage covers target:
// target or a directory above it, or, for a link between system binaries,
// what the link points at (ln -sf /usr/bin/x /usr/bin/apt-get after COPY evil
// /usr/bin/x; #1359 review). A computed path ($OUT, a command's output) is
// not counted: it would distrust every pin after > "$LOG".
func (sw *stageWrites) resolvedWrite(target string) bool {
	return sw.resolvedWriteVia(target, 0)
}

func (sw *stageWrites) resolvedWriteVia(target string, depth int) bool {
	targets := usrMergeAliases(target)
	for _, r := range sw.written {
		if strings.ContainsAny(r.p, "$`~") {
			continue
		}
		if coversPath(r.p, r.cwd, targets) {
			return true
		}
	}
	for _, t := range targets {
		if src, ok := sw.links[t]; ok {
			// A cycle runs nothing the image installed.
			if depth >= maxLinkDepth || sw.resolvedWriteVia(src, depth+1) {
				return true
			}
		}
	}
	return false
}

// isRemoval reports whether ws removes the paths it names: rm or unlink,
// read through the wrappers that run it.
func isRemoval(ws []shellWord) bool {
	cmd, viaXargs := unwrapAll(ws)
	if viaXargs || len(cmd) == 0 {
		return false
	}
	switch path.Base(cmd[0].text) {
	case "rm", "unlink":
		return true
	}
	return false
}

// forgetRemoval drops the removals of link, under any of its merged-/usr
// names, that a link to a system binary now recreates: rm /bin/sh && ln -s
// /bin/bash /bin/sh leaves /bin/sh the image's own (#1356). Only a removal
// of that exact path is forgotten: rm -rf /bin also removed what the link
// does not recreate.
func (sw *stageWrites) forgetRemoval(link string) {
	names := usrMergeAliases(link)
	sw.written = slices.DeleteFunc(sw.written, func(r pathRef) bool {
		if !r.removed || strings.ContainsAny(r.p, "$`~*?[") {
			return false
		}
		p := r.p
		if !strings.HasPrefix(p, "/") {
			if r.cwd == "" {
				return false
			}
			p = path.Join(r.cwd, p)
		}
		return slices.Contains(names, path.Clean(p))
	})
}

// coversRelease reports whether writing to p, resolved against cwd ("" when
// not known), could change an os-release file: one of them, a directory
// above them, or a path nox cannot resolve (computed, a glob, relative to an
// unknown directory). /etc/os-release is usually a link to
// /usr/lib/os-release, so a write to either counts for both.
func coversRelease(p, cwd string) bool { return coversPath(p, cwd, releasePaths) }

// coversPath is coversRelease for any set of target paths.
func coversPath(p, cwd string, targets []string) bool {
	if p == "" {
		return false
	}
	if strings.ContainsAny(p, "$`~") {
		return true
	}
	if i := strings.IndexAny(p, "*?["); i >= 0 {
		// A glob covers what its fixed directory holds: /etc/* does,
		// /var/lib/apt/lists/* does not.
		p = p[:i]
		if j := strings.LastIndexByte(p, '/'); j >= 0 {
			p = p[:j+1]
		} else {
			p = "."
		}
	}
	if !strings.HasPrefix(p, "/") {
		if cwd == "" {
			return relativeCouldCover(p, targets)
		}
		p = path.Join(cwd, p)
	}
	p = path.Clean(p)
	for _, r := range targets {
		if p == r || p == "/" || strings.HasPrefix(r, p+"/") {
			return true
		}
	}
	return false
}

// relativeCouldCover reports whether a relative path, from a directory nox
// does not know, could name an os-release file or a directory above it:
// os-release, etc, lib/os-release, ".", or anything climbing with "..".
// Other words (install, a package name) cannot.
func relativeCouldCover(p string, targets []string) bool {
	p = path.Clean(p)
	if p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return true
	}
	ps := strings.Split(p, "/")
	for _, r := range targets {
		rs := strings.Split(strings.TrimPrefix(r, "/"), "/")
		for i := 0; i+len(ps) <= len(rs); i++ {
			if slices.Equal(rs[i:i+len(ps)], ps) {
				return true
			}
		}
	}
	return false
}

// resolveDir is cwd after changing to dir, or "" when it cannot be told.
func resolveDir(cwd, dir string) string {
	switch {
	case dir == "" || strings.ContainsAny(dir, "$`*?[~"):
		return ""
	case strings.HasPrefix(dir, "/"):
		return path.Clean(dir)
	case cwd == "":
		return ""
	}
	return path.Join(cwd, dir)
}

// copyArgs splits a COPY or ADD into its --flags, sources and destination,
// the last argument, in the exec (JSON) form or past the --flags.
func copyArgs(args string) (flags, srcs []string, dest string) {
	args = strings.TrimSpace(args)
	var fs []string
	if strings.HasPrefix(args, "[") {
		if json.Unmarshal([]byte(args), &fs) != nil || len(fs) == 0 {
			return nil, nil, ""
		}
		return nil, fs[:len(fs)-1], fs[len(fs)-1]
	}
	fs = strings.Fields(args)
	for len(fs) > 0 && strings.HasPrefix(fs[0], "--") {
		flags = append(flags, fs[0])
		fs = fs[1:]
	}
	if len(fs) < 2 {
		return flags, nil, ""
	}
	return flags, fs[:len(fs)-1], fs[len(fs)-1]
}

// copyWrites is the path a COPY or ADD writes. COPY of one file into a
// directory (COPY docker-entrypoint.sh /usr/local/bin/, as the official
// postgres and redis images do) writes that file, not the directory (#1362).
// The source counts as one file only when it is a regular file in the build
// context, read beside the Dockerfile (ctxDir): a directory's contents are
// copied, not the directory, whatever its name (tools.d, rootfs.v2), and a
// missing source or a link may be either (#1375 review). --from= names a
// stage nox does not see, ADD unpacks an archive and --parents keeps the
// source's path, so all three stay the directory.
func copyWrites(instr, args, ctxDir string) string {
	flags, srcs, dest := copyArgs(args)
	if instr != "COPY" || len(srcs) != 1 || !strings.HasSuffix(dest, "/") || ctxDir == "" {
		return dest
	}
	for _, f := range flags {
		if f == "--parents" || strings.HasPrefix(f, "--parents=") || strings.HasPrefix(f, "--from") {
			return dest
		}
	}
	src := srcs[0]
	base := path.Base(src)
	if strings.HasSuffix(src, "/") || strings.ContainsAny(src, "$`*?[~") || strings.HasPrefix(base, ".") ||
		!contextFile(ctxDir, src) {
		return dest
	}
	return dest + base
}

// contextFile reports whether src names a regular file inside the build
// context at ctxDir.
func contextFile(ctxDir, src string) bool {
	rel := path.Clean(strings.TrimPrefix(src, "/"))
	if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return false
	}
	fi, err := os.Lstat(filepath.Join(ctxDir, filepath.FromSlash(rel)))
	return err == nil && fi.Mode().IsRegular()
}

// absPath is an absolute path anywhere in a word: of=/etc/os-release,
// --output=/etc/os-release, -o/etc/os-release, or inside an interpreter's
// code, open('/etc/os-release','w').
var absPath = regexp.MustCompile(`(?:^|[^\w.~/-])(/[\w.@+%,:/*?\[\]-]*)`)

// pathCandidates are the paths a word could name: every absolute path in it,
// the word itself, and the value of a key=value word (of=x, --output=x).
func pathCandidates(word string) []string {
	var out []string
	for _, m := range absPath.FindAllStringSubmatch(word, -1) {
		out = append(out, m[1])
	}
	if !strings.HasPrefix(word, "/") && !strings.HasPrefix(word, "-") && !strings.Contains(word, "=") {
		out = append(out, word)
	}
	if _, v, ok := strings.Cut(word, "="); ok && v != "" && !strings.HasPrefix(v, "/") {
		out = append(out, v)
	}
	// A short option with its value attached: -O/etc/os-release, -C/,
	// -t/etc. The value is what follows the option letters, and anything
	// from the first slash on.
	if m := attachedOpt.FindStringSubmatch(word); m != nil {
		if m[1] != "" {
			out = append(out, m[1])
		}
		if i := strings.IndexByte(word, '/'); i >= 0 {
			out = append(out, word[i:])
		}
	}
	return out
}

var attachedOpt = regexp.MustCompile(`^-[A-Za-z]+(.*)$`)

// interpreters run code from a file, a module or stdin that nox does not
// read; inlineCode is the flag that hands them the code on the command line
// instead, where nox reads it as a word.
var (
	interpreter = regexp.MustCompile(`^(?:sh|bash|dash|ash|zsh|ksh|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*)$`)
	// inlineCode is each interpreter's flag for code on the command line:
	// sh -c (or -ec), python -c, perl -e/-ne, ruby -e, node -e/-p, php -r.
	inlineCode = map[string]*regexp.Regexp{
		"sh":     regexp.MustCompile(`^-[a-z]*c[a-z]*$`),
		"python": regexp.MustCompile(`^-[a-zA-Z]*c$`),
		"perl":   regexp.MustCompile(`^-[a-zA-Z]*[eE]$`),
		"ruby":   regexp.MustCompile(`^-[a-zA-Z]*e$`),
		"node":   regexp.MustCompile(`^(?:-[ep]|--eval|--print)$`),
		"php":    regexp.MustCompile(`^-r$`),
	}
)

// interpreterFamily is the inlineCode key for an interpreter's name.
func interpreterFamily(base string) string {
	switch {
	case strings.HasPrefix(base, "python"):
		return "python"
	case strings.HasPrefix(base, "perl"):
		return "perl"
	case strings.HasPrefix(base, "ruby"):
		return "ruby"
	case strings.HasPrefix(base, "node"):
		return "node"
	case strings.HasPrefix(base, "php"):
		return "php"
	}
	return "sh"
}

// runsUnreadCode says why a command runs code nox cannot read, or "": an
// interpreter given a script, a module or stdin instead of -c/-e code, or a
// program named by its path (./install.sh, /tmp/x). That code can write an
// os-release file, so it ends the exemption like a write does.
//
// A system binary (/bin, /sbin, /usr/bin, /usr/sbin; not /usr/local) is the
// image's own unless something earlier in the stage could have replaced it
// (#1337); env runs what follows it. A bare name is checked against what the
// stage wrote and against PATH (replacedOnPath).
//
// Limits: the rule errs toward ending the exemption, which only makes a pin
// whose own step sources os-release a step nox cannot see, never a false
// clear. pip install and npm/pnpm/yarn end it although many packages run
// nothing; cargo, mvn, gradle, go generate and bundle are not recognised;
// writes made outside the stage, other than COPY --from into it, are not
// seen. Build tools that run the project's own
// code are read like an interpreter given a script: make (Makefile recipes),
// pip install (a source distribution's setup.py), npm, yarn and pnpm
// (package scripts), npx (a package's binary).
func runsUnreadCode(ws []shellWord, sw *stageWrites) string {
	name, line := commandName(ws)
	if name == "" {
		return ""
	}
	base := path.Base(name)
	if base == "env" {
		if rest := envCommand(ws, name); len(rest) > 0 {
			dirs, unknown, set := commandPath(ws)
			if set && !strings.Contains(rest[0].text, "/") {
				if why := sw.replacedOnPath(rest[0].text, dirs, unknown); why != "" {
					return fmt.Sprintf("%#q at line %d (%s)", rest[0].text, rest[0].line, why)
				}
			}
			return runsUnreadCode(rest, sw)
		}
	}
	if assigns, w, rest, ok := unwrapOne(ws); ok {
		// The wrapper is a program too, and may have been replaced.
		if why := programUnread(assigns, w, sw); why != "" {
			return why
		}
		if len(rest) == 0 {
			return ""
		}
		return runsUnreadCode(append(slices.Clone(assigns), rest...), sw)
	}
	// commandName reads through `builtin`, which only bash has: under dash
	// the word is itself a program looked up on PATH (#1339 review).
	if first := firstCommandWord(ws); first == "builtin" && !sw.isBuiltin(first) {
		if why := sw.replacedOnPath(first, nil, false); why != "" {
			return fmt.Sprintf("%#q at line %d (%s)", first, line, why)
		}
	}
	if !strings.Contains(name, "/") {
		dirs, unknown, _ := commandPath(ws)
		if why := sw.replacedOnPath(name, dirs, unknown); why != "" {
			return fmt.Sprintf("%#q at line %d (%s)", name, line, why)
		}
	}
	if why := buildToolRuns(base, wordsAfter(ws, name)); why != "" {
		return fmt.Sprintf("%#q at line %d (%s)", name, line, why)
	}
	// A shell's or su's -c script is read like a RUN step (#1345).
	if base == "su" || interpreter.MatchString(base) && interpreterFamily(base) == "sh" {
		if script, ok := shellCScript(ws, name); ok {
			if why := readsCScript(script, sw); why != "" {
				return fmt.Sprintf("%#q at line %d (its -c script runs %s)", name, line, why)
			}
			return ""
		}
		if base == "su" {
			return fmt.Sprintf("%#q at line %d (a shell nox does not read)", name, line)
		}
	}
	switch {
	case interpreter.MatchString(base):
		inline := inlineCode[interpreterFamily(base)]
		for _, a := range wordsAfter(ws, name) {
			if inline.MatchString(a) {
				return ""
			}
		}
		return fmt.Sprintf("%#q at line %d (code nox does not read)", name, line)
	case strings.Contains(name, "/") && !pkgManagers[base]:
		if systemBinary.MatchString(path.Clean(name)) && (sw == nil || !sw.mayHaveWritten(path.Clean(name))) {
			return ""
		}
		return fmt.Sprintf("%#q at line %d (a program nox does not read)", name, line)
	}
	return ""
}

var systemBinary = regexp.MustCompile(`^/(?:usr/)?s?bin/[^/]+$`)

// envCommand is the command env runs: the words after env's options and
// VAR=value assignments, or nil when env only prints the environment.
func envCommand(ws []shellWord, name string) []shellWord {
	i := 0
	for i < len(ws) && ws[i].text != name {
		i++
	}
	for i++; i < len(ws); i++ {
		t := ws[i].text
		switch {
		case t == "-u" || t == "--unset" || t == "-C" || t == "--chdir" || t == "-S":
			i++
		case strings.HasPrefix(t, "-") || reEnvAssignment.MatchString(t):
		default:
			return ws[i:]
		}
	}
	return nil
}

// wrapper is a command that runs the rest of its words as a command.
type wrapper struct {
	// valueOpts take the next word as their value unless it is attached
	// (-n5, --signal=KILL).
	valueOpts map[string]bool
	// operands are the words after the options before the command:
	// timeout's duration.
	operands int
}

func optSet(opts ...string) map[string]bool {
	m := make(map[string]bool, len(opts))
	for _, o := range opts {
		m[o] = true
	}
	return m
}

// wrappers run the command they are given (#1345): read through them for a
// package manager's pin and for code nox does not read. env, command and
// builtin are read by envCommand and commandName.
var wrappers = map[string]wrapper{
	"sudo": {valueOpts: optSet("-u", "-g", "-h", "-p", "-C", "-r", "-t", "-U", "-D", "-R", "-T",
		"--user", "--group", "--host", "--prompt", "--close-from", "--role", "--type", "--other-user", "--chdir", "--chroot", "--command-timeout")},
	"nice":    {valueOpts: optSet("-n", "--adjustment")},
	"nohup":   {},
	"timeout": {valueOpts: optSet("-s", "-k", "--signal", "--kill-after"), operands: 1},
	"stdbuf":  {valueOpts: optSet("-i", "-o", "-e", "--input", "--output", "--error")},
	"xargs": {valueOpts: optSet("-n", "-L", "-l", "-s", "-P", "-I", "-d", "-E", "-a",
		"--max-args", "--max-lines", "--max-chars", "--max-procs", "--replace", "--delimiter", "--eof", "--arg-file", "--process-slot-var")},
	"exec":   {valueOpts: optSet("-a")},
	"time":   {},
	"setsid": {},
	"ionice": {valueOpts: optSet("-c", "-n", "-p", "-P", "-u", "--class", "--classdata", "--pid", "--pgid", "--uid")},
}

// unwrapOne splits a command run through a wrapper into its leading VAR=value
// assignments, the wrapper's word, and the command it runs (nil when it runs
// none: xargs alone runs echo). ok is false when ws is not a wrapper.
func unwrapOne(ws []shellWord) (assigns []shellWord, wrapperWord shellWord, rest []shellWord, ok bool) {
	i := 0
	for i < len(ws) && reEnvAssignment.MatchString(ws[i].text) {
		i++
	}
	if i == len(ws) {
		return nil, shellWord{}, nil, false
	}
	wr, isWrapper := wrappers[path.Base(ws[i].text)]
	if !isWrapper {
		return nil, shellWord{}, nil, false
	}
	j := i + 1
	for j < len(ws) && strings.HasPrefix(ws[j].text, "-") {
		t := ws[j].text
		j++
		if t == "--" {
			break
		}
		if wr.valueOpts[t] {
			j++
		}
	}
	j += wr.operands
	if j < len(ws) {
		rest = ws[j:]
	}
	return ws[:i], ws[i], rest, true
}

// programUnread says why the program w, run after the assignments assigns,
// may not be the image's own, or "": a bare name found where the stage
// wrote, or a path outside the system directories or replaced.
func programUnread(assigns []shellWord, w shellWord, sw *stageWrites) string {
	name := w.text
	if !strings.Contains(name, "/") {
		if sw != nil && sw.isBuiltin(name) {
			return ""
		}
		dirs, unknown, _ := commandPath(assigns)
		if why := sw.replacedOnPath(name, dirs, unknown); why != "" {
			return fmt.Sprintf("%#q at line %d (%s)", name, w.line, why)
		}
		return ""
	}
	p := path.Clean(name)
	if systemBinary.MatchString(p) && (sw == nil || !sw.mayHaveWritten(p)) {
		return ""
	}
	return fmt.Sprintf("%#q at line %d (a program nox does not read)", name, w.line)
}

// shellCScript is the script a shell or su runs from -c, if it is given one.
func shellCScript(ws []shellWord, name string) (shellWord, bool) {
	args := wordsAfter(ws, name)
	at := 0
	for at < len(ws) && ws[at].text != name {
		at++
	}
	base := path.Base(name)
	for k, a := range args {
		idx := at + 1 + k
		switch {
		case base == "su" && strings.HasPrefix(a, "--command="):
			return shellWord{text: strings.TrimPrefix(a, "--command="), line: ws[idx].line}, true
		case base == "su" && (a == "-c" || a == "--command"),
			base != "su" && inlineCode["sh"].MatchString(a):
			if idx+1 < len(ws) {
				return ws[idx+1], true
			}
			return shellWord{}, false
		}
	}
	return shellWord{}, false
}

// readsCScript says what in a -c script could end the os-release exemption,
// reading it as a RUN step is read, or "".
func readsCScript(script shellWord, sw *stageWrites) string {
	inner := sw.clone()
	inner.releaseWriter = ""
	shellScript([]shellSeg{{line: script.line, text: script.text}}, false, inner)
	return inner.releaseWriter
}

// buildToolRuns says what project code a build tool runs, or "".
func buildToolRuns(base string, args []string) string {
	sub := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			sub = a
			break
		}
	}
	switch base {
	case "make", "gmake":
		return "Makefile recipes nox does not read"
	case "pip", "pip3", "pipx":
		if sub == "install" {
			return "package build code nox does not read"
		}
	case "npm", "pnpm":
		if npmRuns[sub] {
			return "package scripts nox does not read"
		}
	case "yarn":
		if sub == "" || npmRuns[sub] || sub == "build" || sub == "dev" {
			return "package scripts nox does not read"
		}
	case "npx", "pnpx":
		return "a package's code nox does not read"
	}
	return ""
}

// npmRuns are npm/pnpm/yarn subcommands that run package scripts or code.
var npmRuns = map[string]bool{
	"install": true, "i": true, "ci": true, "add": true, "run": true, "run-script": true,
	"exec": true, "x": true, "test": true, "t": true, "start": true, "restart": true,
	"rebuild": true, "dlx": true,
}

// writesRelease says what in a command could write an os-release file, or
// "". cwd is the directory it runs in ("" when not known).
func writesRelease(ws []shellWord, cwd string, sw *stageWrites) string {
	for i, w := range ws {
		m := reRedirection.FindStringSubmatch(w.text)
		if m == nil {
			continue
		}
		op := w.text[:len(w.text)-len(m[1])]
		if !strings.Contains(op, ">") {
			continue
		}
		target := m[1]
		if target == "" && i+1 < len(ws) {
			target = ws[i+1].text
		}
		if strings.HasSuffix(op, ">&") && (target == "-" || strings.Trim(target, "0123456789") == "") {
			continue // 2>&1: a descriptor, not a file
		}
		if coversRelease(target, cwd) {
			return fmt.Sprintf("a redirection to %s at line %d", target, w.line)
		}
	}
	// Any command can write a file it is given, under any option: cp, dd
	// of=, curl -o, wget -O, tar -C /, unzip -d /, rsync, an interpreter's
	// open(). No list of writers is complete, so every argument that could
	// name an os-release file, or a directory above one, ends the exemption.
	// Over-reaching costs only the exemption, never a false clear.
	if why := runsUnreadCode(ws, sw); why != "" {
		return why
	}
	// A package file installed directly can carry any file, /etc/os-release
	// included: dpkg -i x.deb, apt-get install ./x.deb.
	if pm, _ := commandName(ws); pkgManagers[path.Base(pm)] {
		for _, w := range ws {
			if strings.HasSuffix(w.text, ".deb") {
				return fmt.Sprintf("%#q at line %d (installs %s, which can hold any file)", pm, w.line, w.text)
			}
		}
	}
	name, _ := commandName(ws)
	for _, w := range ws {
		if reRedirection.MatchString(w.text) {
			continue
		}
		for _, c := range pathCandidates(w.text) {
			if coversRelease(c, cwd) {
				return fmt.Sprintf("%#q at line %d (%s)", name, w.line, w.text)
			}
		}
	}
	return ""
}

// substCmds are the commands of a word's command substitutions.
func substCmds(w shellWord) []shellCmd {
	var out []shellCmd
	for _, sub := range w.subst {
		out = append(out, shellScript([]shellSeg{{line: w.line, text: sub}}, false, &stageWrites{})...)
	}
	return out
}

var reKill = regexp.MustCompile(`(?:^|[^\w-])kill(?:\s|$)`)

// ender says why a command can keep a later command in the same RUN step
// from running, or from being what nox reads, or "" when it cannot. The
// rules (nox-hq/nox#1324, review of #1325):
//
//   - exit, exec, trap, return and logout end the step unless they run in a
//     subshell (( … ), $( … ), `…`), whose end is its own.
//   - eval and source/. run code nox does not read, which can kill the
//     step's shell from a subshell too, so they count everywhere, and so
//     does kill: kill $$ ends the step from any subshell.
//   - source/. of /etc/os-release or /usr/lib/os-release only sets
//     variables, unless something earlier in the stage could have written
//     it (writer): a COPY or ADD over it, a redirection, cp, mv, tee, ln,
//     install or sed -i aimed at it. Any other sourced file, a *-release
//     file included, is code nox does not read.
//   - a command whose name is computed ($x, ${CMD}, $(echo exit)) could be
//     any of these.
//   - a function or alias named apt-get, apt or dpkg replaces the package
//     manager: what a later pin runs is not apt.
func ender(words []shellWord, subshell bool, defines string, defLine int, writer string) string {
	at := func(what string, line int) string { return fmt.Sprintf("%s at line %d", what, line) }
	for _, w := range words {
		for _, sub := range w.subst {
			if reKill.MatchString(sub) {
				return at("`kill` in a command substitution", w.line)
			}
		}
		for _, c := range substCmds(w) {
			if why := ender(c.words, true, "", 0, writer); why != "" {
				return why + " (in a command substitution)"
			}
		}
	}
	if defines != "" {
		if pkgManagers[defines] {
			return at(fmt.Sprintf("a function named %#q", defines), defLine)
		}
		return ""
	}
	name, nline := commandName(words)
	switch {
	case name == "":
		return ""
	case strings.HasPrefix(name, "$") || strings.Contains(name, "`"):
		return at(fmt.Sprintf("a command whose name is computed (%s)", name), nline)
	case name == "alias":
		for _, w := range words {
			if a, _, ok := strings.Cut(w.text, "="); ok && pkgManagers[a] {
				return at(fmt.Sprintf("an alias for %#q", a), w.line)
			}
		}
		return ""
	case name == "kill" || name == "eval":
		return at(fmt.Sprintf("%#q", name), nline)
	case name == "." || name == "source":
		if args := wordsAfter(words, name); len(args) > 0 && isReleasePath(args[0]) {
			if writer == "" {
				return ""
			}
			return at(fmt.Sprintf("%#q of %s, which %s could have written,", name, args[0], writer), nline)
		}
	case !stepEnders[name] || subshell:
		return ""
	}
	return at(fmt.Sprintf("%#q", name), nline)
}

// wordsAfter is the words following the command name.
func wordsAfter(words []shellWord, name string) []string {
	for i, w := range words {
		if w.text == name {
			return wordTexts(words[i+1:])
		}
	}
	return nil
}

const whyNotFailing = "in a command whose failure does not fail the build"

// shellTok is a word or an operator (&&, ||, |, ;, &, (, )).
type shellTok struct {
	word shellWord
	op   string
}

// shellTokens splits an instruction into words and operators. It reads the
// shell well enough to find package-manager commands and what joins them:
// quotes, backslashes, comments, and redirections (2>&1, &>, >|) kept as words.
// A heredoc body line ends a command, as a newline does.
func shellTokens(segs []shellSeg) []shellTok {
	var toks []shellTok
	var word strings.Builder
	inWord, wordLine := false, 0
	var substs []string
	endWord := func() {
		if inWord {
			toks = append(toks, shellTok{word: shellWord{text: word.String(), line: wordLine, subst: substs}})
		}
		word.Reset()
		inWord = false
		substs = nil
	}
	add := func(c byte, line int) {
		if !inWord {
			inWord, wordLine = true, line
		}
		word.WriteByte(c)
	}
	// substitution consumes $(…), $((…)), ${…} or `…` starting at text[j]
	// into the word, and returns the index of its last byte.
	substitution := func(text string, j, line int) int {
		end := substEnd(text, j)
		for k := j; k < end; k++ {
			add(text[k], line)
		}
		switch {
		case strings.HasPrefix(text[j:], "$(") && end-1 > j+2:
			substs = append(substs, text[j+2:end-1])
		case text[j] == '`' && end-1 > j+1:
			substs = append(substs, text[j+1:end-1])
		}
		return end - 1
	}
	op := func(o string) {
		endWord()
		toks = append(toks, shellTok{op: o})
	}
	for _, s := range segs {
		if s.newCommand {
			op(";")
		}
		text := s.text
		var quote byte
		for j := 0; j < len(text); j++ {
			c := text[j]
			var next byte
			if j+1 < len(text) {
				next = text[j+1]
			}
			prevRedir := inWord && word.Len() > 0 && strings.ContainsRune("<>", rune(word.String()[word.Len()-1]))
			opensSubst := c == '`' || c == '$' && (next == '(' || next == '{')
			switch {
			case quote == '"' && opensSubst:
				j = substitution(text, j, s.line)
			case quote != 0:
				if c == quote {
					quote = 0
				} else {
					word.WriteByte(c)
				}
			case opensSubst:
				j = substitution(text, j, s.line)
			case c == '\'' || c == '"':
				if !inWord {
					inWord, wordLine = true, s.line
				}
				quote = c
			case c == '\\' && j+1 < len(text):
				j++
				add(text[j], s.line)
			case c == '#' && !inWord:
				j = len(text) // a shell comment runs to the end of the line
			case c == '&' && (next == '>' || prevRedir):
				add(c, s.line) // &>file, 2>&1
			case c == '|' && prevRedir:
				add(c, s.line) // >|file
			case c == '&' && next == '&':
				j++
				op("&&")
			case c == '|' && next == '|':
				j++
				op("||")
			case c == '&' || c == '|' || c == ';' || c == '(' || c == ')':
				op(string(c))
			case c == ' ' || c == '\t':
				endWord()
			default:
				add(c, s.line)
			}
		}
		endWord()
	}
	return toks
}

// substEnd is the index just past the substitution starting at text[j]: $(…)
// and $((…)) to their balanced ), ${…} to its }, `…` to the next `. One that
// does not close on the line runs to its end.
func substEnd(text string, j int) int {
	if text[j] == '`' {
		if k := strings.IndexByte(text[j+1:], '`'); k >= 0 {
			return j + 1 + k + 1
		}
		return len(text)
	}
	openB, closeB := byte('('), byte(')')
	if text[j+1] == '{' {
		openB, closeB = '{', '}'
	}
	depth := 0
	var q byte
	for i := j + 1; i < len(text); i++ {
		c := text[i]
		if q != 0 {
			switch {
			case c == '\\' && q == '"':
				i++
			case c == q:
				q = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			q = c
		case '\\':
			i++
		case openB:
			depth++
		case closeB:
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(text)
}

// shellScript reads an instruction (shell form, or exec form) as simple
// commands, each marked trusted when its failure fails the RUN step.
//
// The RUN step's status is its last list's: `sh -c` has no errexit. So a
// command is trusted when it is
//
//   - at the top level: not in ( ), { }, an if/while/until/for/case, or
//     after `!`, any of which can decide what its failure means;
//   - not in a pipeline (whose status is the last command's) and not
//     backgrounded with &;
//   - in an and-or list with no || (which runs something else on failure);
//   - and either in the RUN step's last list (an && chain carries its
//     failure out), or, once errexit is on (SHELL with -e, set -e, a heredoc
//     run by sh -e), the last command of its list: errexit ignores a failure
//     anywhere else in an && chain.
func shellScript(segs []shellSeg, errexit bool, sw *stageWrites) []shellCmd {
	if len(segs) > 0 && strings.HasPrefix(strings.TrimSpace(segs[0].text), "[") {
		var argv []string
		if json.Unmarshal([]byte(joinSegs(segs)), &argv) == nil {
			// The exec form runs one command, with no shell: its status is
			// the step's.
			cmd := shellCmd{trusted: true, why: whyNotFailing}
			for _, a := range argv {
				cmd.words = append(cmd.words, shellWord{text: a, line: segs[0].line})
			}
			cmd.raw = cmd.words
			if w := writesRelease(cmd.words, sw.workdir, sw); w != "" && sw.releaseWriter == "" {
				sw.releaseWriter = w
			}
			sw.recordWrites(cmd.words, sw.workdir)
			return []shellCmd{cmd}
		}
	}

	type rawCmd struct {
		words  []shellWord
		nested bool
		// subshell: the command runs in ( … ), whose exit ends only it.
		subshell bool
		// defines is the function a definition names (f() { … },
		// function f { … }), at defLine; the definition runs nothing.
		defines string
		defLine int
	}
	type pipeline struct{ cmds []rawCmd }
	type andOr struct {
		pipes      []pipeline
		hasOr      bool
		background bool
	}
	var items []andOr
	var item andOr
	var pipe pipeline
	var cmd rawCmd
	paren, brace, compound := 0, 0, 0
	depth := func() bool { return paren > 0 || brace > 0 || compound > 0 }

	endCmd := func() {
		if len(cmd.words) > 0 {
			pipe.cmds = append(pipe.cmds, cmd)
		}
		cmd = rawCmd{}
	}
	endPipe := func() {
		endCmd()
		if len(pipe.cmds) > 0 {
			item.pipes = append(item.pipes, pipe)
		}
		pipe = pipeline{}
	}
	endItem := func(background bool) {
		endPipe()
		item.background = item.background || background
		if len(item.pipes) > 0 {
			items = append(items, item)
		}
		item = andOr{}
	}
	toks := shellTokens(segs)
	defineNext := false
	define := func(name string, line int) {
		endCmd()
		cmd = rawCmd{defines: name, defLine: line, nested: depth()}
		pipe.cmds = append(pipe.cmds, cmd)
		cmd = rawCmd{}
		endPipe()
	}
	for ti := 0; ti < len(toks); ti++ {
		t := toks[ti]
		switch t.op {
		case "":
			w := t.word.text
			if len(cmd.words) == 0 {
				if defineNext {
					defineNext = false
					define(w, t.word.line)
					continue
				}
				switch w {
				case "function":
					defineNext = true
					continue
				case "if", "while", "until", "for", "case":
					compound++
					cmd.nested = true
					continue
				case "fi", "done", "esac":
					if compound > 0 {
						compound--
					}
					continue
				case "then", "else", "elif", "do":
					continue
				case "!":
					cmd.nested = true
					continue
				case "{":
					brace++
					continue
				case "}":
					if brace > 0 {
						brace--
					}
					continue
				}
				cmd.nested = cmd.nested || depth()
				cmd.subshell = paren > 0
			}
			cmd.words = append(cmd.words, t.word)
		case "|":
			endCmd()
		case "&&":
			endPipe()
		case "||":
			endPipe()
			item.hasOr = true
		case "(":
			if len(cmd.words) == 1 && ti+1 < len(toks) && toks[ti+1].op == ")" {
				// name() { … }: a function definition, not a subshell.
				name, line := cmd.words[0].text, cmd.words[0].line
				cmd = rawCmd{}
				define(name, line)
				ti++
				continue
			}
			endCmd()
			if compound == 0 {
				paren++
			}
		case ")":
			endCmd()
			if compound == 0 && paren > 0 {
				paren--
			}
		case ";", "&":
			if depth() {
				// Inside a group or a compound command: its commands are
				// untrusted, and the list goes on.
				endPipe()
				item.background = item.background || t.op == "&"
				continue
			}
			endItem(t.op == "&")
		}
	}
	endItem(false)

	var out []shellCmd
	skipper := "" // the first earlier command that can end the step
	cwd := sw.workdir
	// A RUN step is a fresh shell: PATH changes made in it end with it.
	savedDirs, savedUnknown := sw.runPathDirs, sw.runPathUnknown
	sw.runPathDirs, sw.runPathUnknown = nil, false
	defer func() { sw.runPathDirs, sw.runPathUnknown = savedDirs, savedUnknown }()
	wrote := func(ws []shellWord) {
		if sw.releaseWriter != "" {
			return
		}
		sw.releaseWriter = writesRelease(ws, cwd, sw)
		for _, w := range ws {
			for _, c := range substCmds(w) {
				if sw.releaseWriter == "" {
					sw.releaseWriter = writesRelease(c.raw, cwd, sw)
				}
				sw.recordWrites(c.raw, cwd)
			}
		}
		sw.recordWrites(ws, cwd)
	}
	for i, it := range items {
		last := i == len(items)-1
		for k, p := range it.pipes {
			for _, c := range p.cmds {
				trusted := !c.nested && len(p.cmds) == 1 && !it.hasOr && !it.background &&
					(last || (errexit && k == len(it.pipes)-1))
				why := whyNotFailing
				if skipper != "" {
					trusted, why = false, "after "+skipper+", which can end the step before it runs"
				} else if pm := packageManagerUnread(c.words, sw); pm != "" {
					trusted, why = false, "run by "+pm+", which need not install what it names"
				}
				if c.defines == "" {
					out = append(out, shellCmd{words: stripRedirections(c.words), raw: c.words, trusted: trusted, why: why})
				}
				if skipper == "" {
					skipper = ender(c.words, c.subshell, c.defines, c.defLine, sw.releaseWriter)
				}
				wrote(c.words)
				// export PATH=... or a bare PATH=... changes PATH for the
				// rest of the step.
				if name, _ := commandName(c.words); name == "export" || name == "" {
					for _, w := range c.words {
						if v, ok := strings.CutPrefix(w.text, "PATH="); ok {
							d, u := pathValue(v)
							sw.runPathDirs = append(d, sw.runPathDirs...)
							sw.runPathUnknown = sw.runPathUnknown || u
						}
					}
				}
				if name, _ := commandName(c.words); name == "cd" {
					// A cd in a subshell or a branch leaves the directory
					// of what follows unknown.
					dir := ""
					if args := wordsAfter(c.words, "cd"); len(args) > 0 && !c.nested && !c.subshell {
						dir = resolveDir(cwd, args[0])
					}
					cwd = dir
				}
			}
		}
		// A top-level `set -e` (or +e) changes what fails the step from here.
		if len(it.pipes) == 1 && len(it.pipes[0].cmds) == 1 && !it.background {
			if c := it.pipes[0].cmds[0]; !c.nested && len(c.words) > 1 && c.words[0].text == "set" {
				args := wordTexts(c.words)
				for j := 1; j < len(args); j++ {
					errexit = setFlag(errexit, args, &j)
				}
			}
		}
	}
	return out
}

var reRedirection = regexp.MustCompile(`^(?:\d*(?:>>|>&|<&|<<-|<<|<>|>\||>|<)|&>>|&>)(.*)$`)

// stripRedirections drops redirections, and the target of one written apart
// from its operator: `apt-get install -y x=1 >/dev/null 2>&1` installs x=1.
func stripRedirections(ws []shellWord) []shellWord {
	out := ws[:0:0]
	for i := 0; i < len(ws); i++ {
		if m := reRedirection.FindStringSubmatch(ws[i].text); m != nil {
			if m[1] == "" {
				i++
			}
			continue
		}
		out = append(out, ws[i])
	}
	return out
}

var reEnvAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// packageManagerOf is the package database each package manager changes.
var packageManagerOf = map[string]string{
	"apt-get": "dpkg", "apt": "dpkg", "dpkg": "dpkg", "aptitude": "dpkg", "apk": "apk",
	"dnf": "rpm", "yum": "rpm", "microdnf": "rpm", "zypper": "rpm", "tdnf": "rpm", "rpm": "rpm",
}

// unwrapAll reads through leading VAR=value assignments, env, command,
// builtin and the wrappers, to the command that runs, and says whether xargs
// was among them.
func unwrapAll(ws []shellWord) (cmd []shellWord, viaXargs bool) {
	cmd = ws
	for len(cmd) > 0 {
		switch t := cmd[0].text; {
		case reEnvAssignment.MatchString(t) || t == "command" || t == "builtin":
			cmd = cmd[1:]
		case path.Base(t) == "env":
			cmd = envCommand(cmd, t)
		default:
			_, w, rest, ok := unwrapOne(cmd)
			if !ok {
				return cmd, viaXargs
			}
			viaXargs = viaXargs || path.Base(w.text) == "xargs"
			cmd = rest
		}
	}
	return cmd, viaXargs
}

// commandPositions are the indices in ws of the programs it runs: each
// wrapper (and env) and the command they run.
func commandPositions(ws []shellWord) map[int]bool {
	at := map[int]bool{}
	cur := ws
	for len(cur) > 0 {
		i := len(ws) - len(cur)
		switch t := cur[0].text; {
		case reEnvAssignment.MatchString(t) || t == "command" || t == "builtin":
			cur = cur[1:]
		case path.Base(t) == "env":
			at[i] = true
			cur = envCommand(cur, t)
		default:
			at[i] = true
			_, _, rest, ok := unwrapOne(cur)
			if !ok {
				return at
			}
			cur = rest
		}
	}
	return at
}

// addPackageStep records cmd in st if it changes installed packages.
func addPackageStep(st *stageSteps, sc shellCmd, seq int) {
	cmd, viaXargs := unwrapAll(sc.words)
	if len(cmd) == 0 {
		return
	}
	line := cmd[0].line
	// xargs adds arguments from its input: the packages and versions are
	// not in the Dockerfile.
	if viaXargs {
		if manager, ok := packageManagerOf[path.Base(cmd[0].text)]; ok {
			if args := nonOptions(cmd[1:], nil); len(args) > 0 && args[0].text != "update" {
				st.blind = append(st.blind, aptBlind{line: line, what: "xargs " + path.Base(cmd[0].text) + " " + args[0].text, manager: manager, all: true, seq: seq})
			}
		}
		return
	}
	switch tool := path.Base(cmd[0].text); tool {
	case "apt-get", "apt":
		addApt(st, tool, cmd[1:], line, seq, sc)
	case "dpkg":
		for _, w := range cmd[1:] {
			if w.text == "-i" || w.text == "--install" {
				st.blind = append(st.blind, aptBlind{line: line, what: "dpkg --install", manager: "dpkg", all: true, seq: seq})
				return
			}
		}
	case "apk":
		addApk(st, cmd[1:], line, seq, sc)
	case "aptitude", "dnf", "yum", "microdnf", "zypper", "tdnf":
		// Not modelled beyond this: an upgrade or install changes packages
		// whose versions nox does not read from the Dockerfile.
		manager := "rpm"
		switch tool {
		case "aptitude":
			manager = "dpkg"
		}
		args := nonOptions(cmd[1:], nil)
		if len(args) == 0 {
			return
		}
		switch args[0].text {
		case "upgrade", "update", "dist-upgrade", "full-upgrade", "safe-upgrade", "add", "install", "up", "dup", "in":
			if tool == "aptitude" && args[0].text == "update" {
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

// aptInstallsNothing: options under which apt-get reports, downloads or
// declines, and changes nothing installed.
func aptInstallsNothing(args []shellWord) bool {
	for i := 0; i < len(args); i++ {
		a := args[i].text
		switch a {
		case "--simulate", "--dry-run", "--just-print", "--no-act", "--recon",
			"--download-only", "--print-uris", "--assume-no":
			return true
		case "-o", "--option":
			if i+1 < len(args) && aptConfigInstallsNothing(args[i+1].text) {
				return true
			}
			i++
			continue
		case "-c", "--config-file", "-t", "--target-release", "--default-release":
			i++
			continue
		}
		if v, ok := strings.CutPrefix(a, "--option="); ok && aptConfigInstallsNothing(v) {
			return true
		}
		// A cluster of short options: -sy, -qqd. -o, -c and -t carry their
		// value attached (-oAPT::Get::Simulate=true), so the rest is not flags.
		if len(a) > 1 && a[0] == '-' && a[1] != '-' {
			if strings.ContainsAny(a[1:2], "oct") {
				if a[1] == 'o' && aptConfigInstallsNothing(a[2:]) {
					return true
				}
				continue
			}
			if strings.ContainsAny(a[1:], "sd") {
				return true
			}
		}
	}
	return false
}

var reAptNoInstallConfig = regexp.MustCompile(`(?i)^APT::Get::(Simulate|Download-Only|Print-URIs|Assume-No)(=|$)`)

// aptConfigInstallsNothing reads an -o setting. Any value but an explicit
// false counts: a setting nox misreads then costs a pin, never an all-clear.
func aptConfigInstallsNothing(kv string) bool {
	if !reAptNoInstallConfig.MatchString(kv) {
		return false
	}
	_, v, _ := strings.Cut(kv, "=")
	switch strings.ToLower(v) {
	case "false", "0", "no", "off":
		return false
	}
	return true
}

func addApt(st *stageSteps, tool string, args []shellWord, line, seq int, sc shellCmd) {
	if aptInstallsNothing(args) {
		return
	}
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
		var unpinned, distrusted []string
		for _, s := range specs {
			name, version, pinned := strings.Cut(s.text, "=")
			switch {
			case strings.HasSuffix(s.text, ".deb") || strings.HasPrefix(s.text, "/") || strings.HasPrefix(s.text, "./"):
				st.blind = append(st.blind, aptBlind{line: s.line, what: tool + " " + sub + " " + s.text, manager: "dpkg", all: true, seq: seq})
				continue
			case pinned && version != "" && !strings.ContainsAny(version, "$*?[`"):
				name, _, _ = strings.Cut(name, ":") // libexpat1:amd64
				if sc.trusted {
					st.pins = append(st.pins, aptPin{binary: name, version: version, line: s.line, onlyUpgrade: onlyUpgrade, seq: seq})
				} else {
					distrusted = append(distrusted, name)
				}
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
		if len(distrusted) > 0 {
			st.blind = append(st.blind, aptBlind{line: line,
				what:    tool + " " + sub + " " + strings.Join(distrusted, " ") + " pinned, " + sc.why,
				manager: "dpkg", binaries: distrusted, seq: seq})
		}
	case "remove", "purge", "autoremove":
		// Removing a package can only make a base-image finding moot, never
		// hide one; it is noted, not modelled.
		st.blind = append(st.blind, aptBlind{line: line, what: strings.TrimSpace(tool + " " + sub + " " + joinWords(specs)), manager: "dpkg", all: sub == "autoremove", binaries: wordTexts(specs), seq: seq})
	}
}

// apkValueOptions are apk's options that take the next word as their value.
var apkValueOptions = map[string]bool{
	"-t": true, "--virtual": true,
	"-X": true, "--repository": true,
	"-p": true, "--root": true,
	"--arch": true, "--keys-dir": true, "--repositories-file": true,
	"--cache-dir": true, "--cache-max-age": true,
	"--progress-fd": true, "--wait": true,
}

// apkConstraint splits an apk package spec into its name, its constraint
// operator and the version the constraint names. No operator (a bare name) is
// not a constraint.
func apkConstraint(spec string) (name, op, version string, ok bool) {
	i := strings.IndexAny(spec, "<=>~")
	if i <= 0 || i == len(spec)-1 {
		return spec, "", "", false
	}
	op, rest := spec[i:i+1], spec[i+1:]
	if strings.HasPrefix(spec[i:], ">=") || strings.HasPrefix(spec[i:], "<=") {
		op, rest = spec[i:i+2], spec[i+2:]
	}
	if rest == "" {
		return spec, "", "", false
	}
	return spec[:i], op, rest, true
}

// addApk reads what an `apk` step does to the stage's packages: the floors its
// `apk add` constraints set (nox-hq/nox#1477), and the changes whose versions
// nox does not read.
//
// A floor is trusted where apt's pin is: where its failure fails the build,
// because `apk add 'busybox>=1.38.0-r13' || true` builds an image that may
// still hold the base image's busybox.
func addApk(st *stageSteps, args []shellWord, line, seq int, sc shellCmd) {
	words := nonOptions(args, apkValueOptions)
	if len(words) == 0 {
		return
	}
	sub, specs := words[0].text, words[1:]
	switch sub {
	case "add":
		var unpinned, distrusted []string
		for _, s := range specs {
			name, op, version, constrained := apkConstraint(s.text)
			switch {
			case strings.HasSuffix(s.text, ".apk") || strings.HasPrefix(s.text, "/") || strings.HasPrefix(s.text, "./"):
				// A package built from a file carries whatever is in it.
				st.blind = append(st.blind, aptBlind{line: s.line, what: "apk add " + s.text, manager: "apk", all: true, seq: seq})
				continue
			case !constrained || strings.ContainsAny(version, "$*?[`"):
				// A bare name, or a version the Dockerfile computes: the
				// version installed is the repository's on the day.
				unpinned = append(unpinned, strings.TrimRight(s.text, "+-"))
				continue
			}
			switch op {
			case ">=", "=", "~":
				if sc.trusted {
					st.floors = append(st.floors, apkFloor{binary: name, version: version, spec: s.text, line: s.line, seq: seq})
				} else {
					distrusted = append(distrusted, name)
				}
			default:
				// <, <= and a bare > bound the version without setting a
				// lowest one nox can check a base image against.
				unpinned = append(unpinned, name)
			}
		}
		if len(unpinned) > 0 {
			st.blind = append(st.blind, aptBlind{line: line, what: "apk add " + strings.Join(unpinned, " "), manager: "apk", binaries: unpinned, seq: seq})
		}
		if len(distrusted) > 0 {
			st.blind = append(st.blind, aptBlind{line: line,
				what:    "apk add " + strings.Join(distrusted, " ") + " floored, " + sc.why,
				manager: "apk", binaries: distrusted, seq: seq})
		}
	case "upgrade", "dist-upgrade", "full-upgrade", "fix":
		// The versions an upgrade leaves are the repository's on the day.
		st.blind = append(st.blind, aptBlind{line: line, what: "apk " + sub, manager: "apk", all: true, seq: seq})
	}
}

// lastFloors is each package's last floor: the lowest version its constraints
// leave the stage able to hold.
func (st stageSteps) lastFloors() map[string]apkFloor {
	if len(st.floors) == 0 {
		return nil
	}
	out := make(map[string]apkFloor, len(st.floors))
	for _, f := range st.floors {
		out[f.binary] = f
	}
	return out
}

func wordTexts(ws []shellWord) []string {
	out := make([]string, 0, len(ws))
	for _, w := range ws {
		out = append(out, w.text)
	}
	return out
}

func joinWords(ws []shellWord) string { return strings.Join(wordTexts(ws), " ") }

// lastPins is each pinned binary's last pin: the version it ends at.
func (st stageSteps) lastPins() map[string]aptPin {
	if len(st.pins) == 0 {
		return nil
	}
	out := make(map[string]aptPin, len(st.pins))
	for _, p := range st.pins {
		out[p.binary] = p
	}
	return out
}

// blindAfter lists the steps after seq that can change a package read from
// manager's database: any such package, or one of binaries.
func (st stageSteps) blindAfter(seq int, manager string, binaries []string) []aptBlind {
	var out []aptBlind
	names := make(map[string]bool, len(binaries))
	for _, b := range binaries {
		names[b] = true
	}
	for _, b := range st.blind {
		if b.seq <= seq || b.manager != manager {
			continue
		}
		if b.all || anyIn(b.binaries, names) {
			out = append(out, b)
		}
	}
	return out
}

func anyIn(xs []string, set map[string]bool) bool {
	for _, x := range xs {
		if set[x] {
			return true
		}
	}
	return false
}
