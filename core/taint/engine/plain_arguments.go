package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A program that the code names, started without a shell, gets each argument as
// plain text: nothing in it can start another command (#1653).
//
//	spawnSync(require.resolve("pkg/bin/tool"), process.argv.slice(2))
//
//	command = ["tool", "exec"]
//	command += ["--model", model]
//	subprocess.run(command)
//
// Every part of this is read, never assumed. What can't be read leaves the call
// reported:
//
//   - the program is a text, or a name the file sets once to one. It is none that
//     runs what its arguments say (runsItsArguments);
//   - the arguments are a list: one written in the call or the command line; in
//     Python also a name that the whole file only ever uses for lists that start
//     with such a program;
//   - no option asks for a shell or names another program, and no option is one
//     that can't be read; and
//   - no value of another option is tainted, and the environment is the own one.
//
// gh and glab pick a subcommand with their first argument, which may run an
// alias or an extension: it has to be one of harmlessSubcommands, written out.

// moreRunners are, beside the shells, the interpreters and the programs of
// shell_exec.go, those that run a command or code one of their arguments names,
// in the first place or a later one, as in `heroku run`.
var moreRunners = wordSet("sudo env nice nohup timeout time command java open cmd adb wsl lxc electron " +
	"julia r mshta wscript cscript rundll32 regsvr32 msiexec redis-cli sqlplus tsx ts-node " +
	"hub helm brew terraform tofu terragrunt pulumi aws az gcloud gsutil heroku vercel netlify wrangler " +
	"fly flyctl doctl oc vault nomad consul vagrant conda composer dart flutter mix rails rustup xcrun " +
	"swift supabase firebase argocd flux minikube k3d kind")

var (
	subcommandPrograms = wordSet("gh glab")
	// What gh and glab do with these takes the arguments behind them as data.
	harmlessSubcommands = wordSet("pr issue api release run workflow label search")
)

// takesSubcommand reports such a program, written as a quoted text.
func takesSubcommand(quoted string) bool {
	full := strings.TrimSuffix(strings.ToLower(unquoteLiteral(quoted)), ".exe")
	return subcommandPrograms[full[strings.LastIndexByte(full, '/')+1:]] || subcommandPrograms[fixedProgram(full)]
}

// isSubcommand reports a harmless subcommand that the code writes out.
func isSubcommand(text string) bool {
	return programText.MatchString(text) && harmlessSubcommands[unquoteLiteral(text)]
}

// subcommandIn reports whether the list, a literal, starts with a subcommand or
// holds nothing.
func subcommandIn(lang lexctx.Lang, list string) bool {
	if !wholeList(list) {
		return false // the command line, or what else can't be read
	}
	elements := splitArgumentTexts(lang, list[1:len(list)-1])
	return len(elements) == 0 || isSubcommand(elements[0])
}

// runsItsArguments reports a program, written as a quoted text, that can run
// what an argument says, or whose name can't be read.
func runsItsArguments(quoted string) bool {
	full := strings.ToLower(unquoteLiteral(quoted))
	for _, batch := range []string{".bat", ".cmd", ".ps1", ".sh"} {
		if strings.HasSuffix(full, batch) {
			return true
		}
	}
	full = strings.TrimSuffix(full, ".exe")
	base := full[strings.LastIndexByte(full, '/')+1:]
	name := fixedProgram(full)
	if name == "" {
		return true
	}
	for _, n := range []string{name, base} {
		if shellPrograms[n] || execDelegates[n] || execInterpreters[n] || moreRunners[n] {
			return true
		}
	}
	return false
}

// programText is a quoted text and nothing else.
var programText = regexp.MustCompile(`^(?:"[^"\\\n]+"|'[^'\\\n]+')$`)

func namesPlainProgram(text string) bool {
	return programText.MatchString(text) && !runsItsArguments(text)
}

var plainCalls = map[lexctx.Lang]map[string]bool{
	lexctx.LangJavaScript: {"spawn": true, "spawnSync": true, "execFile": true, "execFileSync": true},
	lexctx.LangPython:     {"run": true, "call": true, "Popen": true, "check_call": true, "check_output": true},
}

// plainSource is a file as the proofs read it: text without comments, and mask
// with the text of the literals blanked too.
type plainSource struct {
	text, mask string
	// What a name was found to be.
	proven map[string]bool
	// Where each name stands, read once for the whole file.
	places map[string][]namePlace
	// Python: the file can set a name in a way that can't be read.
	unseen bool
}

// namePlace is one place of a name, and how many brackets are open there.
type namePlace struct{ at, depth int }

func (s *plainSource) once(key string, prove func() bool) bool {
	is, known := s.proven[key]
	if !known {
		is = prove()
		s.proven[key] = is
	}
	return is
}

// namePlaces returns where name stands as a name of its own.
func (s *plainSource) namePlaces(name string) []namePlace {
	if s.places == nil {
		s.places = map[string][]namePlace{}
		workcount.Add(workcount.Rescan, len(s.mask))
		depth := 0
		for i := 0; i < len(s.mask); i++ {
			switch c := s.mask[i]; {
			case c == '(' || c == '[' || c == '{':
				depth++
			case c == ')' || c == ']' || c == '}':
				depth--
			case isNameByte(c):
				end := i + 1
				for end < len(s.mask) && isNameByte(s.mask[end]) {
					end++
				}
				if i == 0 || s.mask[i-1] != '.' {
					word := s.mask[i:end]
					s.places[word] = append(s.places[word], namePlace{i, depth})
				}
				i = end - 1
			}
		}
	}
	return s.places[name]
}

// applyPlainArguments marks the calls whose arguments no shell reads.
func applyPlainArguments(drafts []unitDraft, lang lexctx.Lang, content []byte) {
	names := plainCalls[lang]
	if names == nil {
		return
	}
	var src *plainSource
	for i := range drafts {
		for j := range drafts[i].stmts {
			st := &drafts[i].stmts[j]
			for call, a := range st.sinkArgs {
				if !names[call[strings.LastIndexByte(call, '.')+1:]] {
					continue
				}
				if src == nil {
					text := lexctx.WithoutComments(lang, content)
					src = &plainSource{text: string(text), mask: string(lexctx.MaskNonCode(lang, content)),
						proven: map[string]bool{}}
					src.unseen = lang == lexctx.LangPython && pyUnseen.MatchString(src.mask)
				}
				src.mark(lang, &a)
				st.sinkArgs[call] = a
			}
		}
	}
}

// mark sets what is proven of one call, and of those of the same name before it.
func (s *plainSource) mark(lang lexctx.Lang, a *sinkArgDraft) {
	for i := range a.earlier {
		s.mark(lang, &a.earlier[i])
	}
	args := splitArgumentTexts(lang, a.argsRaw)
	// A Python list written in the call is judged where all calls are.
	if len(args) == 0 || lang == lexctx.LangPython && !plainName.MatchString(args[0]) {
		return
	}
	var beside []string
	var ok bool
	if lang == lexctx.LangPython {
		beside, ok = s.pythonCall(args)
	} else {
		beside, ok = s.jsCall(args)
	}
	a.plainArguments, a.besideArguments = ok, beside
}

// splitArgumentTexts cuts the text of a list at its own commas, each part
// trimmed and without the comments.
func splitArgumentTexts(lang lexctx.Lang, list string) []string {
	text := string(lexctx.WithoutComments(lang, []byte(list)))
	mask := string(lexctx.MaskNonCode(lang, []byte(list)))
	if len(mask) != len(text) {
		return nil
	}
	var out []string
	depth, start := 0, 0
	for i := 0; i <= len(mask); i++ {
		if i < len(mask) {
			switch mask[i] {
			case '(', '[', '{':
				depth++
				continue
			case ')', ']', '}':
				depth--
				continue
			case ',':
				if depth != 0 {
					continue
				}
			default:
				continue
			}
		}
		if part := strings.TrimSpace(text[start:i]); part != "" {
			out = append(out, part)
		}
		start = i + 1
	}
	return out
}

var (
	plainName   = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	plainNumber = regexp.MustCompile(`^-?\d+(?:\.\d+)?$`)
	listOfText  = regexp.MustCompile(`^\[[\s\S]*\]$`)
)

// wholeList reports whether text is one list literal and nothing is done with it.
func wholeList(text string) bool {
	if !listOfText.MatchString(text) {
		return false
	}
	mask := lexctx.MaskNonCode(lexctx.LangJavaScript, []byte(text))
	return matchingBracket(string(mask), 0) == len(text)-1
}

// matchingBracket returns where the bracket opened at open closes, or -1.
func matchingBracket(mask string, open int) int {
	depth := 0
	for i := open; i < len(mask); i++ {
		switch mask[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// besideValue is the value of an option that says nothing about what runs: a
// literal or a list of them, or a name, which the engine checks for taint.
func besideValue(value string, constants map[string]bool, beside []string) ([]string, bool) {
	switch {
	case constants[value] || plainNumber.MatchString(value) || isText(value):
		return beside, true
	case wholeList(value) && !slices.ContainsFunc(splitArgumentTexts(lexctx.LangJavaScript, value[1:len(value)-1]),
		func(element string) bool { return !isText(element) }):
		return beside, true
	case plainName.MatchString(value):
		return append(beside, value), true
	}
	return beside, false
}

// isText reports a quoted text, which may be empty.
func isText(value string) bool {
	return programText.MatchString(value) || value == `""` || value == "''"
}

var (
	jsConstants = map[string]bool{"true": true, "false": true, "null": true, "undefined": true,
		"process.env": true, "process.cwd()": true}
	jsOptions = map[string]bool{"stdio": true, "cwd": true, "env": true, "encoding": true, "timeout": true,
		"maxBuffer": true, "windowsHide": true, "detached": true, "killSignal": true, "uid": true, "gid": true,
		"input": true, "signal": true, "shell": true, "windowsVerbatimArguments": true}
	jsCommandLine = regexp.MustCompile(`^process\.argv(?:\.slice\(\s*\d*\s*\))?$`)
	jsCallback    = regexp.MustCompile(`^(?:async\s+)?(?:function\b|\([^()]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)`)
)

func (s *plainSource) jsCall(args []string) (beside []string, ok bool) {
	program := args[0]
	// open: the program needs no subcommand, so any list will do.
	open := !takesSubcommand(program)
	switch {
	case namesPlainProgram(program):
	case plainName.MatchString(program) && s.once("program "+program, func() bool { return s.jsProgramName(program, namesPlainProgram) }):
		open = s.once("open "+program, func() bool {
			return s.jsProgramName(program, func(value string) bool { return !takesSubcommand(value) })
		})
	default:
		return nil, false
	}
	rest := args[1:]
	if n := len(rest); n > 0 && jsCallback.MatchString(rest[n-1]) {
		rest = rest[:n-1]
	}
	if len(rest) == 0 {
		return nil, true
	}
	// What is no array here would be read as the options.
	if list := rest[0]; !wholeList(list) && !jsCommandLine.MatchString(list) || !open && !subcommandIn(lexctx.LangJavaScript, list) {
		return nil, false
	}
	if len(rest) == 1 {
		return nil, true
	}
	options := rest[1]
	if len(rest) > 2 || !strings.HasPrefix(options, "{") || !strings.HasSuffix(options, "}") {
		return nil, false
	}
	for _, entry := range splitArgumentTexts(lexctx.LangJavaScript, options[1:len(options)-1]) {
		key, value, given := strings.Cut(entry, ":")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !given {
			value = key // { cwd }
		}
		if !jsOptions[key] || key == "shell" && value != "false" {
			return nil, false
		}
		// An environment from elsewhere decides which program a name means.
		if key == "env" && !jsConstants[value] {
			return nil, false
		}
		if beside, ok = besideValue(value, jsConstants, beside); !ok {
			return nil, false
		}
	}
	return beside, true
}

// jsProgramName reports a name that is a constant of one program: declared once,
// and used only to be started, whose value accept takes.
func (s *plainSource) jsProgramName(name string, accept func(string) bool) bool {
	declared := 0
	for _, place := range s.namePlaces(name) {
		at := place.at
		before, after := s.mask[max(0, at-60):at], s.mask[at+len(name):]
		if jsStarted.MatchString(before) && startsWithAny(after, ",", ")") && !jsDefines(afterBracket(after)) {
			continue
		}
		head := jsConst.FindStringIndex(before)
		if head == nil {
			return false
		}
		from := at - len(before) + head[0]
		m := jsDeclaration.FindStringSubmatch(s.text[from:])
		if len(m) != 3 || m[1] != name || !s.statementEnds(from+len(m[0])) {
			return false
		}
		value := m[2]
		if inner, ok := strings.CutPrefix(value, "require.resolve("); ok {
			value = strings.TrimSpace(strings.TrimSuffix(inner, ")"))
		}
		if !accept(value) {
			return false
		}
		declared++
	}
	return declared == 1
}

var (
	jsConst       = regexp.MustCompile(`\bconst\s+$`)
	jsStarted     = regexp.MustCompile(`\b(?:spawn|spawnSync|execFile|execFileSync|existsSync)\s*\(\s*$`)
	jsDeclaration = regexp.MustCompile(`^const\s+([\w$]+)\s*=\s*(require\.resolve\(\s*(?:"[^"\n]*"|'[^'\n]*')\s*\)|"[^"\n]*"|'[^'\n]*')`)
	// A semicolon, or a next line that can't go on with the value before it.
	jsEnd  = regexp.MustCompile(`^(?:[ \t]*;|[ \t\r]*\n\s*(\}|[A-Za-z_$][\w$]*|$))`)
	jsGoOn = map[string]bool{"in": true, "instanceof": true, "as": true, "satisfies": true}
)

// statementEnds reports whether the statement ends at offset at.
func (s *plainSource) statementEnds(at int) bool {
	m := jsEnd.FindStringSubmatch(s.mask[at:])
	return len(m) == 2 && !jsGoOn[m[1]]
}

// jsDefines reports what stands behind the brackets of a definition, not of a
// call.
func jsDefines(after string) bool {
	return startsWithAny(strings.TrimLeft(after, " \t\r\n"), "{", ":", "=>")
}

var (
	pyConstants = map[string]bool{"True": true, "False": true, "None": true,
		"subprocess.PIPE": true, "subprocess.DEVNULL": true, "subprocess.STDOUT": true, "os.environ": true}
	pyOptions = map[string]bool{"check": true, "capture_output": true, "text": true, "timeout": true,
		"stdin": true, "stdout": true, "stderr": true, "input": true, "cwd": true, "env": true, "shell": true,
		"encoding": true, "errors": true, "universal_newlines": true, "close_fds": true, "bufsize": true,
		"start_new_session": true, "creationflags": true}
)

// pythonCall proves a list that is built up in place.
func (s *plainSource) pythonCall(args []string) (beside []string, ok bool) {
	if s.unseen {
		return nil, false
	}
	for _, arg := range args[1:] {
		key, value, given := strings.Cut(arg, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !given || !pyOptions[key] || key == "shell" && value != "False" {
			return nil, false
		}
		if key == "env" && !pyConstants[value] {
			return nil, false
		}
		if beside, ok = besideValue(value, pyConstants, beside); !ok {
			return nil, false
		}
	}
	return beside, s.once(args[0], func() bool { return s.pyListName(args[0]) })
}

var (
	// What may stand before the name, and behind it, where it is used.
	pyStartsLine = regexp.MustCompile(`(?:^|\n)[ \t]*$`)
	pyCalledWith = regexp.MustCompile(`\bsubprocess\.(?:run|call|Popen|check_call|check_output)\s*\(\s*$`)
	pyReadBy     = regexp.MustCompile(`(?:(?:^|[^.\w])(?:print|len)|['"][^'"\n]*['"]\.join|\bshlex\.join)\s*\(\s*$`)
	pyContinued  = regexp.MustCompile(`\\\r?\n[ \t]*$`)
	// What sets names, or runs code that may, without naming them.
	pyUnseen   = regexp.MustCompile(`(?:^|[^.\w])(?:globals|vars|exec|eval)\s*\(|\bsys\.modules\b|__dict__|\bimport\s+\*`)
	pyDeclared = regexp.MustCompile(`^(?::[^=\n]*)?=[ \t]*\[`)
	pyAddsTo   = regexp.MustCompile(`^(?:\+=|\.(?:append|extend)\s*\()`)
)

// pyListName reports a name that only ever holds a list whose first element is a
// program named by the code. The whole file is read: where the name's scope
// begins and ends is not always plain.
func (s *plainSource) pyListName(name string) bool {
	declared := false
	for _, place := range s.namePlaces(name) {
		at := place.at
		before, after := s.text[max(0, at-200):at], strings.TrimLeft(s.mask[at+len(name):], " \t")
		starts := place.depth == 0 && pyStartsLine.MatchString(before) && !pyContinued.MatchString(before)
		switch {
		case starts && pyAddsTo.MatchString(after):
		case starts && pyDeclared.MatchString(after):
			if !s.pyProgramList(len(s.mask) - len(after) + len(pyDeclared.FindString(after)) - 1) {
				return false
			}
			declared = true
		case (pyCalledWith.MatchString(before) || pyReadBy.MatchString(before)) && startsWithAny(strings.TrimLeft(after, " \t\r\n"), ",", ")"):
		default:
			return false
		}
	}
	return declared
}

// pyProgramList reports whether the bracket at open holds a list that starts
// with a fixed program and is all the line gives the name.
func (s *plainSource) pyProgramList(open int) bool {
	end := matchingBracket(s.mask, open)
	if end < 0 {
		return false
	}
	if rest, _, _ := strings.Cut(s.mask[end+1:], "\n"); strings.TrimSpace(rest) != "" {
		return false
	}
	inner := s.text[open+1 : end]
	elements := splitArgumentTexts(lexctx.LangPython, inner)
	if len(elements) == 0 || !namesPlainProgram(elements[0]) || strings.Contains(s.mask[open+1:end], " for ") {
		return false
	}
	return !takesSubcommand(elements[0]) || len(elements) > 1 && isSubcommand(elements[1])
}

func isNameByte(c byte) bool {
	return c >= 0x80 || c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func startsWithAny(s string, prefixes ...string) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(s, p) })
}

// afterBracket returns what stands behind the parenthesis that closes the one
// after is in.
func afterBracket(after string) string {
	depth := 1
	for i := 0; i < len(after); i++ {
		switch after[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return after[i+1:]
			}
		}
	}
	return ""
}

// plainArguments reports whether the call is one whose arguments no shell reads,
// and nothing tainted stands anywhere else in it.
func plainArguments(lang string, sink *taint.Sink, info taint.SinkArgInfo, tainted map[string]taintInfo) bool {
	module := map[string]string{"javascript": "child_process.", "python": "subprocess."}[lang]
	if !info.PlainArguments || module == "" || !strings.HasPrefix(sink.Call, module) {
		return false
	}
	return !slices.ContainsFunc(info.BesideArguments, func(name string) bool {
		_, is := tainted[name]
		return is
	})
}
