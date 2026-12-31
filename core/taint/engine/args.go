package engine

import (
	"regexp"
	"strings"
)

// argInfo analyzes a call's raw argument text into the argument-shape evidence
// the engine needs for the catalog's per-sink notes: positional argument count,
// whether shell=True/shell:true is present, which variables appear as arguments,
// and whether a variable appears in the FIRST positional argument (the SQL
// string of cursor.execute, the command of subprocess.run). Best-effort and
// deterministic.
func argInfo(lang langKind, c callChain) sinkArgDraft {
	// Positional arity and shell=True are counted from the RAW args (literals
	// intact) so a string-literal argument is not lost. Variable reads come from
	// the CODE args (literals blanked) so identifiers inside strings never leak.
	rawParts := splitTopLevelArgs(c.rawArgs)
	codeParts := splitTopLevelArgs(c.codeArgs)
	info := sinkArgDraft{argCount: countPositional(rawParts, codeParts), argsCode: c.codeArgs, argsRaw: c.rawArgs, alone: c.alone}

	info.fixedNames = lang == langRuby && namesFixed(c.codeArgs)

	for _, p := range rawParts {
		if isShellTrue(lang, p) {
			info.shellTrue = true
		}
	}
	for _, p := range rawParts {
		// Whatever the list says, this is the program that runs.
		if name, value, ok := keywordParts(p); ok && name == "executable" && namesShellProgram(value) {
			info.shellProgram = true
		}
	}
	// The program is the first positional argument, read RAW so the string
	// literal naming it survives.
	for _, p := range rawParts {
		if isKeywordArg(p) {
			continue
		}
		info.shellProgram = info.shellProgram || namesShellProgram(p)
		break
	}
	// The SQL text of the first positional argument, read from the literal
	// characters the code view blanked. The split above trims each part and
	// breaks the raw text at commas inside literals too, so it is cut here
	// instead: at the first top-level comma of the code view, the same offset
	// in both views.
	if code, raw, ok := firstArgViews(c.codeArgs, c.rawArgs); ok && !isKeywordArg(code) {
		info.firstArgSQLVars = sqlBuiltVars(code, raw)
	}

	seen := map[string]struct{}{}
	next := len(c.codeArgs) - len(strings.TrimLeft(c.codeArgs, " \t\r\n")) // where the next argument starts
	fixedServer := func(idx, from, to int) bool {
		if idx == 0 {
			from = 0 // a text at the very beginning is blank
		}
		if idx == len(codeParts)-1 {
			to = len(c.codeArgs)
		}
		return len(c.codeArgs) == len(c.rawArgs) && goesToFixedServer(lang, c.codeArgs[from:to], c.rawArgs[from:to])
	}
	for idx, p := range codeParts {
		from, to := next, next+len(p)
		next = to + 1
		if strings.TrimSpace(p) == "" {
			// A string literal is blank in the code view. It still occupies
			// its position: skipping it shifted every later slot down by one,
			// so `q("SELECT ?", source())` read the source as the first
			// argument, and the interprocedural pass mapped arguments to the
			// wrong parameters.
			// Keyword-ness is read from the code view, where the literal's
			// text is blank: `"… WHERE id=?"` is not `name=value`.
			if idx < len(rawParts) && strings.TrimSpace(rawParts[idx]) != "" && !isKeywordArg(p) {
				info.positionalVars = append(info.positionalVars, nil)
				info.positionalArgs = append(info.positionalArgs, p)
			}
			continue
		}
		trimmed := strings.TrimSpace(p)
		// A first argument that is a list/array literal ([...]) is an arg VECTOR,
		// not a command string — its inner variables do not make the first
		// positional argument "a tainted command", which is what firstArgTainted
		// must capture (subprocess.run(["ls", cmd]) is safe; subprocess.run(cmd)
		// is not).
		firstIsVector := idx == 0 && strings.HasPrefix(trimmed, "[")
		// A JavaScript options object (`axios({ url, data })`) names its
		// arguments: its top-level properties are recorded like keywords.
		if idx == 0 && strings.HasPrefix(trimmed, "{") && lang == langJavaScript && idx < len(rawParts) {
			for name, value := range objectProperties(rawParts[idx], p) {
				if info.keywordArgs == nil {
					info.keywordArgs = map[string]string{}
					info.keywordVars = map[string][]string{}
				}
				info.keywordArgs[name] = value
				info.keywordVars[name] = freeIdentifiers(lang, value)
			}
		}
		slotVars := freeIdentifiers(lang, p)
		// Record the positional slot's variables so the interprocedural pass can
		// map argument position → callee parameter. Keyword args occupy no fixed
		// position and are excluded, so positionalVars[i] is the i-th POSITIONAL
		// argument's variables.
		if name, value, ok := keywordParts(p); ok {
			if info.keywordArgs == nil {
				info.keywordArgs = map[string]string{}
				info.keywordVars = map[string][]string{}
			}
			info.keywordArgs[name] = value
			info.keywordVars[name] = freeIdentifiers(lang, value)
			if fixedServer(-1, to-len(value), to) {
				info.fixedServerNames = append(info.fixedServerNames, name)
			}
		}
		if !isKeywordArg(p) {
			if fixedServer(idx, from, to) {
				info.fixedServer = append(info.fixedServer, len(info.positionalVars))
			}
			info.positionalVars = append(info.positionalVars, append([]string(nil), slotVars...))
			// Record the slot's code text (literals already blanked) so the engine
			// can detect a source used directly as this argument — sink(source()).
			info.positionalArgs = append(info.positionalArgs, p)
		}
		for _, id := range slotVars {
			if _, dup := seen[id]; !dup {
				seen[id] = struct{}{}
				info.taintedArgVars = append(info.taintedArgVars, id)
			}
			if idx == 0 && !isKeywordArg(p) && !firstIsVector {
				info.firstArgTainted = true
			}
		}
	}
	if (lang == langJava || lang == langKotlin) && len(rawParts) > 0 && hostTemplate.MatchString(rawParts[0]) {
		// get("https://{host}/", x): one of the values behind it names the host.
		info.firstArgTainted = info.firstArgTainted || len(info.taintedArgVars) > 0
	}
	sortStrings(info.taintedArgVars)
	// Role-awareness for LLM prompt sinks: if this call is chat-message-shaped
	// (a messages=[{role,content}] list or a system= parameter), map each argument
	// variable to the chat role it lands in and note whether a static system message
	// establishes the instruction/data boundary. Populated for Python only; other
	// languages keep the role-blind behavior (documented in detectPromptRoles).
	info.promptRoles, info.promptStaticSystem = detectPromptRoles(lang, c.rawArgs, c.codeArgs)
	return info
}

// hostTemplate is an address with a value to fill in before its path.
var hostTemplate = regexp.MustCompile(`^\s*"\w+://[^/?#"]*\{`)

// firstArgViews returns the first top-level argument of a call in both its
// code view and its raw text, cut at the same offset. It needs the two views
// aligned, as extractCalls produces them; ok is false when they are not.
func firstArgViews(code, raw string) (firstCode, firstRaw string, ok bool) {
	if len(code) != len(raw) {
		return "", "", false
	}
	depth := 0
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				return code[:i], raw[:i], true
			}
		}
	}
	return code, raw, true
}

// splitTopLevelArgs splits raw argument text on commas that are not nested
// inside brackets, returning each argument's text. Empty input yields no args.
func splitTopLevelArgs(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, raw[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, raw[start:])
	return parts
}

// countPositional returns the number of positional (non-keyword) arguments.
// It counts a slot as present when its RAW text is non-empty (so a string
// literal, blanked in the code view, still counts) and classifies keyword-ness
// from the CODE view (blanked), so an `=` inside a string literal — e.g. a SQL
// `WHERE x = %s` — is never mistaken for a keyword argument. rawParts and
// codeParts are the same top-level split of the same call, so they align by
// index; a missing code counterpart falls back to the raw text.
func countPositional(rawParts, codeParts []string) int {
	n := 0
	for i, raw := range rawParts {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		code := raw
		if i < len(codeParts) {
			code = codeParts[i]
		}
		if isKeywordArg(code) {
			continue
		}
		n++
	}
	return n
}

// objectProperties returns the top-level properties of an object literal as
// name -> code-view value text. Names are read from the raw text (a quoted key
// is blank in the code view), values from the code view at the same offsets.
// A shorthand property (`{ url }`) is its own value. Nil when the two views do
// not align.
func objectProperties(raw, code string) map[string]string {
	raw, code = strings.TrimSpace(raw), strings.TrimSpace(code)
	if len(raw) != len(code) || len(raw) < 2 || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return nil
	}
	out := map[string]string{}
	depth, start := 0, 1
	flush := func(end int) {
		r, c := raw[start:end], code[start:end]
		if colon := objectKeyColon(c); colon >= 0 {
			name := strings.Trim(strings.TrimSpace(r[:colon]), `"'`)
			if isIdentifier(name) {
				out[name] = c[colon+1:]
			}
		} else if name := strings.TrimSpace(c); isIdentifier(name) {
			out[name] = name
		}
	}
	for i := 1; i < len(code)-1; i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				flush(i)
				start = i + 1
			}
		}
	}
	flush(len(code) - 1)
	return out
}

// objectKeyColon is the index of the first colon outside brackets, or -1: the
// end of an object property's key. Unlike Rust's topLevelColon, < and > are
// not brackets here, since a JavaScript value may compare.
func objectKeyColon(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ':':
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// keywordParts splits a keyword argument `name=value` into its name and value,
// ok false for a positional argument or a name that is not an identifier.
func keywordParts(p string) (name, value string, ok bool) {
	if !isKeywordArg(p) {
		return "", "", false
	}
	depth := 0
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '=':
			if depth != 0 {
				continue
			}
			name = strings.TrimSpace(p[:i])
			if name == "" || !isIdentifier(name) {
				return "", "", false
			}
			return name, p[i+1:], true
		}
	}
	return "", "", false
}

func isIdentifier(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isIdentByte(s[i]) || (i == 0 && s[i] >= '0' && s[i] <= '9') {
			return false
		}
	}
	return true
}

// isKeywordArg reports whether an argument is a keyword/named argument
// (`shell=True`, `timeout=5`) rather than positional. A top-level `=` not part
// of a comparison marks it. Bracket-nested `=` is ignored.
func isKeywordArg(p string) bool {
	depth := 0
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '=':
			if depth != 0 {
				continue
			}
			if i+1 < len(p) && p[i+1] == '=' {
				return false
			}
			if i > 0 {
				switch p[i-1] {
				case '=', '!', '<', '>', '+', '-', '*', '/':
					return false
				}
			}
			return true
		}
	}
	return false
}

// isShellTrue reports whether an argument expresses shell=True (Python) or
// shell:true (JS object property). Whitespace-insensitive.
func isShellTrue(lang langKind, p string) bool {
	compact := strings.ReplaceAll(strings.ReplaceAll(p, " ", ""), "\t", "")
	if lang == langJavaScript {
		return strings.Contains(compact, "shell:true")
	}
	return strings.Contains(compact, "shell=True")
}

// shellPrograms are the interpreters whose presence as the PROGRAM voids the
// arg-vector exemption.
//
// The exemption's premise is that a tainted value passed as its own argv
// element is never parsed by a shell. Running a shell AS the program is exactly
// how that premise fails, and `sh -c "…"` is the ordinary way a command line is
// executed through an argv-taking API — so the exemption was silencing the
// classic injection rather than the safe case it was written for.
//
// Basename-matched, so `/bin/sh` and `/usr/bin/env` resolve. `env` is included
// because `env sh -c …` and `env VAR=1 sh -c …` reach a shell just as directly.
var shellPrograms = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ash": true,
	"ksh": true, "csh": true, "tcsh": true, "fish": true, "busybox": true,
	"cmd": true, "cmd.exe": true, "powershell": true, "powershell.exe": true,
	"pwsh": true, "env": true,
}

// literalPrefix is what Python allows before a text: r'/bin/sh'.
var literalPrefix = regexp.MustCompile(`^[rRbBuU]{1,2}(["'])`)

// namesShellProgram reports whether a call's first positional argument names a
// shell, either directly (`spawn("sh", …)`) or as the head of an argv vector
// (`subprocess.run(["sh", "-c", …])`).
//
// It reads the RAW argument text, literals intact, because the program name is
// a string literal and the code view blanks it.
func namesShellProgram(raw string) bool {
	arg := strings.TrimSpace(raw)
	if arg == "" {
		return false
	}
	// An argv vector: take its first element.
	if strings.HasPrefix(arg, "[") || strings.HasPrefix(arg, "(") {
		inner := strings.TrimLeft(arg, "[(")
		if i := strings.IndexAny(inner, ",])"); i >= 0 {
			arg = inner[:i]
		} else {
			arg = inner
		}
	}
	return shellPrograms[shellBasename(unquoteLiteral(literalPrefix.ReplaceAllString(strings.TrimSpace(arg), "$1")))]
}

// unquoteLiteral strips one layer of surrounding quotes, returning "" when the
// text is not a quoted literal — an identifier naming the program is unknown,
// not a shell.
func unquoteLiteral(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return ""
	}
	q := s[0]
	if (q != '"' && q != '\'' && q != '`') || s[len(s)-1] != q {
		return ""
	}
	return s[1 : len(s)-1]
}

// shellBasename reduces a program path to the executable name, so `/bin/sh`
// and `sh` are the same program.
func shellBasename(p string) string {
	p = strings.TrimSpace(p)
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		p = p[i+1:]
	}
	return strings.ToLower(p)
}
