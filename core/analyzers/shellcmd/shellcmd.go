// Package shellcmd reports a shell command built from a value that is not a
// constant and run through a shell (CMDI-001, CWE-78).
//
// TAINT-002 reports command injection when it can trace a request value to the
// call. The RealVuln development split showed where that stops: 59 command
// injections went unreported, and nearly all were one shape -- a service
// method handed a format, a path or an id by a controller in another file,
// interpolating it into `pandoc ... ${format}` or `"sh", "-c", "soffice " +
// name`, and running it through a shell. The value's origin is a file away;
// the hazard is on the line: the shell parses whatever the string holds.
//
// So this reader states the sink, not the flow: a command string that is not
// a constant, handed to an API that runs it through a shell (or, for
// Runtime.exec(String), splits it into a program and arguments). A command
// passed as an argument vector to a program that is not a shell is not
// reported -- that is the safe form the remediation points to.
package shellcmd

import (
	"bytes"
	"context"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
)

// RuleID is CMDI-001.
const RuleID = "CMDI-001"

// Analyzer reports shell commands built from non-constant values.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "Shell command built from a value that is not a constant: a command string assembled by interpolation, concatenation " +
			"or a variable is run through a shell (exec, execSync, spawn with shell, sh -c, os.system, subprocess with shell=True, " +
			"Runtime.exec, system, shell_exec), so any shell syntax in the value runs as commands (CWE-78)",
		Severity: findings.SeverityHigh,
		// Medium: the shell and the non-constant command are read from the
		// call; whether every value reaching it is trusted is not.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"command-injection", "shell", "cwe-78", "owasp-a03"},
		Remediation: "Do not build a shell command from data. Run the program directly with an argument vector and no shell -- " +
			"execFile/spawn(cmd, [args]) without shell: true, subprocess.run([prog, arg]) without shell=True, " +
			"new ProcessBuilder(prog, arg), exec.Command(prog, arg) -- so each value is one argument the program receives as text. " +
			"Validate values that select behaviour (a format, a preset) against an allowlist, and pass paths after `--`.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/78.html",
			"https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
		},
		Metadata: map[string]string{"cwe": "CWE-78"},
	})
	return rs
}

// ScanArtifacts reports shell commands built from non-constant values.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if calls[lang] == nil || strings.HasSuffix(art.Path, ".d.ts") || source.IsTestPath(art.Path) || operatorPath(art.Path) {
			continue
		}
		content, err := os.ReadFile(art.AbsPath)
		if err != nil || source.IsGenerated(content) {
			continue
		}
		for _, f := range ScanFile(art.Path, lang, content) {
			fs.Add(f)
		}
	}
	return fs, nil
}

// operatorDirs hold code an operator runs on purpose -- a build script or a
// CLI running the command its user typed -- and vendored packages.
var operatorDirs = map[string]bool{
	"cmd": true, "scripts": true, "script": true, "tools": true, "bin": true, "examples": true, "example": true,
	"bench": true, "benchmark": true, "benchmarks": true, "docs": true, "migrations": true, "seeds": true, "seed": true,
	"test": true, "tests": true, "testing": true, "testdata": true, "fixtures": true, "__tests__": true, "e2e": true,
	"site-packages": true, ".venv": true, "venv": true, "node_modules": true, "vendor": true, "third_party": true,
}

// buildFiles are task-runner definitions: they run the commands a
// developer configured.
var buildFiles = map[string]bool{"gruntfile.js": true, "gruntfile.coffee": true, "gulpfile.js": true, "gulpfile.ts": true,
	"jakefile.js": true, "rakefile": true, "fabfile.py": true, "noxfile.py": true, "tasks.py": true, "setup.py": true}

func operatorPath(path string) bool {
	norm := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	if buildFiles[norm[strings.LastIndexByte(norm, '/')+1:]] {
		return true
	}
	segs := strings.Split(strings.ToLower(strings.ReplaceAll(path, "\\", "/")), "/")
	for _, s := range segs[:len(segs)-1] {
		if operatorDirs[s] {
			return true
		}
	}
	return false
}

// kind is what a matched call needs before it is reported.
type kind int

const (
	cmdArg0     kind = iota // the first argument is the command: report when it is not a constant
	shellOption             // the first argument is the command, run through a shell only when an option says so
	shellArgv               // a shell, -c, then the command: report when the command is not a constant
)

type callSpec struct {
	re   *regexp.Regexp // matched on the masked code; ends at the opening parenthesis
	kind kind
	// option, for shellOption: the argument that turns the shell on.
	option *regexp.Regexp
	// argvArray, for shellArgv: the shell and its command are elements of an
	// array literal in the first argument (spawn('sh', ['-c', cmd]) is not;
	// Runtime.exec(new String[]{"sh","-c",cmd}) is).
	argvArray bool
}

var (
	jsShellOpt = regexp.MustCompile(`\bshell\s*:\s*(?:true|[A-Za-z_$][\w$.]*)`)
	// jsShellEntry: the option in an object, with its value, if it has one.
	jsShellEntry = regexp.MustCompile(`^(?:shell|'shell'|"shell")\s*(?::\s*([\s\S]*))?$`)
	jsShellOff   = map[string]bool{"false": true, "null": true, "undefined": true, "''": true, `""`: true}
	pyShellOpt   = regexp.MustCompile(`\bshell\s*=\s*True\b`)
	shellNames   = regexp.MustCompile(`^(?:/bin/|/usr/bin/)?(?:sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|pwsh)$`)
	shellFlag    = regexp.MustCompile(`^(?:-c|/c|/C|-Command|-command)$`)
)

var calls = map[lexctx.Lang][]callSpec{
	lexctx.LangJavaScript: {
		// A bare exec family call, or one on a child_process handle; never a
		// method on another object (RegExp.exec, a query builder's exec).
		{re: regexp.MustCompile(`(?:^|[^\w$.]|\b(?:child_process|childProcess|cp)\.)(?:exec|execSync|execAsync|execPromise)\s*\(`), kind: cmdArg0},
		{re: regexp.MustCompile(`(?:^|[^\w$.]|\b(?:child_process|childProcess|cp)\.)spawn(?:Sync)?\s*\(`), kind: shellOption, option: jsShellOpt},
		{re: regexp.MustCompile(`(?:^|[^\w$.]|\b(?:child_process|childProcess|cp)\.)spawn(?:Sync)?\s*\(`), kind: shellArgv},
	},
	lexctx.LangPython: {
		{re: regexp.MustCompile(`\bos\.(?:system|popen)\s*\(`), kind: cmdArg0},
		{re: regexp.MustCompile(`\bsubprocess\.(?:getoutput|getstatusoutput)\s*\(`), kind: cmdArg0},
		{re: regexp.MustCompile(`\bsubprocess\.(?:run|call|check_output|check_call|Popen)\s*\(`), kind: shellOption, option: pyShellOpt},
	},
	lexctx.LangJava: {
		{re: regexp.MustCompile(`\bRuntime\.getRuntime\(\)\s*\.exec\s*\(`), kind: cmdArg0},
		{re: regexp.MustCompile(`\bRuntime\.getRuntime\(\)\s*\.exec\s*\(`), kind: shellArgv, argvArray: true},
		{re: regexp.MustCompile(`\bnew\s+ProcessBuilder\s*\(`), kind: shellArgv},
		{re: regexp.MustCompile(`\bnew\s+ProcessBuilder\s*\(`), kind: shellArgv, argvArray: true},
	},
	lexctx.LangKotlin: {
		{re: regexp.MustCompile(`\bRuntime\.getRuntime\(\)\s*\.exec\s*\(`), kind: cmdArg0},
		{re: regexp.MustCompile(`\bProcessBuilder\s*\(`), kind: shellArgv},
	},
	lexctx.LangGo: {
		{re: regexp.MustCompile(`\bexec\.Command\s*\(`), kind: shellArgv},
		{re: regexp.MustCompile(`\bexec\.CommandContext\s*\(`), kind: shellArgv},
	},
	lexctx.LangRuby: {
		{re: regexp.MustCompile(`(?:^|[^\w.])(?:system|exec|spawn)\s*\(`), kind: cmdArg0},
		{re: regexp.MustCompile(`\b(?:IO\.popen|Open3\.(?:capture2e?|capture3|popen2e?|popen3))\s*\(`), kind: cmdArg0},
	},
	lexctx.LangPHP: {
		{re: regexp.MustCompile(`(?:^|[^\w$>:])(?:shell_exec|system|exec|passthru|popen|proc_open)\s*\(`), kind: cmdArg0},
	},
	lexctx.LangCSharp: {
		{re: regexp.MustCompile(`\bProcess\.Start\s*\(`), kind: shellArgv},
		{re: regexp.MustCompile(`\bnew\s+ProcessStartInfo\s*\(`), kind: shellArgv},
	},
}

// ScanFile returns the findings in one source file.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	specs := calls[lang]
	if specs == nil {
		return nil
	}
	mask := lexctx.MaskNonCode(lang, content)
	text := string(content)
	seen := map[int]bool{}
	var out []findings.Finding
	for _, sp := range specs {
		for _, m := range sp.re.FindAllIndex(mask, -1) {
			open := m[1] - 1
			end := matchClose(mask, open)
			if end < 0 {
				continue
			}
			if methodCall(mask, m[0]+leadingSkip(mask, m[0])) {
				continue // query.find()\n  .exec(cb): a method of the line above
			}
			if lang == lexctx.LangJavaScript && ownFunction(text, mask, m[0], open) {
				continue // shelljs's own execSync: a declaration, or a call to a function the file defines
			}
			args := splitTop(mask, text, open+1, end)
			if len(args) == 0 || callback(args[0]) || !reported(sp, lang, args) || neutralized(text, m[0], args[cmdIndex(sp, lang, args)]) {
				continue
			}
			if sp.kind == cmdArg0 && (lang == lexctx.LangJava || lang == lexctx.LangKotlin) && argvVariable(text[:m[0]], strings.TrimSpace(args[0])) {
				continue // Runtime.exec(String[]) runs the program directly, with no shell
			}
			line := lexctx.LineForOffset(content, m[0]+leadingSkip(mask, m[0]))
			if seen[line] {
				continue
			}
			seen[line] = true
			cmd := strings.TrimSpace(args[cmdIndex(sp, lang, args)])
			severity := findings.SeverityHigh
			message := "Shell command built from a value that is not a constant: " + clip(cmd, 80) +
				" is run through a shell, so shell syntax in the value runs as commands (CWE-78)"
			if passedWhole(cmd, text[aboveStart(text, m[0]):m[0]]) {
				severity = findings.SeverityMedium
				message = "Shell command passed in whole: " + clip(cmd, 80) + " is run through a shell. A command the program's user " +
					"configured (a task runner's step) runs this way by design; if the value can come from a request, shell syntax in it " +
					"runs as commands (CWE-78)"
			}
			out = append(out, findings.Finding{
				RuleID:     RuleID,
				Severity:   severity,
				Confidence: findings.ConfidenceMedium,
				Message:    message,
				Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
				Metadata:   map[string]string{"cwe": "CWE-78", "language": lang.String()},
			})
		}
	}
	return out
}

// calleeName is the identifier that ends just before the opening parenthesis.
func calleeName(mask []byte, open int) string {
	end := open
	for end > 0 && (mask[end-1] == ' ' || mask[end-1] == '\t') {
		end--
	}
	start := end
	for start > 0 && isIdent(mask[start-1]) {
		start--
	}
	return string(mask[start:end])
}

func isIdent(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// ownFunction reports whether a bare JS call names a function this file
// declares rather than child_process's: the file defines a function of that
// name (which also covers the match being that declaration) and the call is
// not made through a child_process handle.
func ownFunction(text string, mask []byte, at, open int) bool {
	name := calleeName(mask, open)
	if name == "" {
		return false
	}
	if before := strings.TrimRight(string(mask[max(0, open-len(name)-40):open-len(name)]), " \t"); strings.HasSuffix(before, ".") {
		return false // child_process.exec(...): the handle names the module
	}
	q := regexp.QuoteMeta(name)
	defined := regexp.MustCompile(`\bfunction\s*\*?\s*` + q + `\s*\(|\b(?:const|let|var)\s+` + q + `\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)`)
	return defined.MatchString(string(mask))
}

// argvVariable reports whether the nearest declaration of name before the
// call gives it an array or list type: Runtime.exec(String[]) and
// exec(List) run a program with arguments, not a shell.
func argvVariable(before, name string) bool {
	if !regexp.MustCompile(`^[A-Za-z_]\w*$`).MatchString(name) {
		return false
	}
	q := regexp.QuoteMeta(name)
	decl := regexp.MustCompile(`(?:\bString\s*(\[\s*\]|\.\.\.)?|\b(?:List|ArrayList|Array)<String>|\bArray<String>)\s+` + q + `\b|\bval\s+` + q + `\s*=\s*(arrayOf|listOf)\(`)
	all := decl.FindAllStringSubmatch(before, -1)
	if len(all) == 0 {
		return false
	}
	last := all[len(all)-1]
	return last[1] != "" || last[2] != "" || strings.Contains(last[0], "<String>")
}

// spawnsShell reports whether the options of a spawn call run its command
// through a shell. In an object, the last shell entry decides; a spread after it
// may turn the shell on. Any value that is not plainly off counts as on.
func spawnsShell(options string) bool {
	mask := lexctx.MaskNonCode(lexctx.LangJavaScript, []byte(options))
	code := strings.TrimSpace(string(mask))
	if !strings.HasPrefix(code, "{") || !strings.HasSuffix(code, "}") {
		return jsShellOpt.Match(mask)
	}
	from, to := bytes.IndexByte(mask, '{')+1, bytes.LastIndexByte(mask, '}')
	on, set := false, false
	for _, masked := range splitTop(mask, string(mask), from, to) {
		// The entry without the comments around it, which the mask blanks.
		start := from + len(masked) - len(strings.TrimLeft(masked, " \t\r\n"))
		end := from + len(strings.TrimRight(masked, " \t\r\n"))
		from += len(masked) + 1
		if start > end {
			continue
		}
		entry := options[start:end]
		if m := jsShellEntry.FindStringSubmatch(entry); m != nil {
			on, set = !jsShellOff[m[1]], true
		} else if set && strings.HasPrefix(entry, "...") {
			on = true
		}
	}
	return on
}

// reported decides a matched call from its arguments.
func reported(sp callSpec, lang lexctx.Lang, args []string) bool {
	switch sp.kind {
	case cmdArg0:
		a := strings.TrimSpace(args[0])
		if strings.HasPrefix(a, "new String[]") || strings.HasPrefix(a, "arrayOf(") || strings.HasPrefix(a, "[") {
			return false // an argument vector, judged by shellArgv
		}
		if lang == lexctx.LangRuby && len(args) > 1 {
			return false // system("prog", arg) runs prog with arguments, no shell
		}
		return !literal(lang, a)
	case shellOption:
		if lang == lexctx.LangJavaScript {
			if !slices.ContainsFunc(args[1:], spawnsShell) {
				return false
			}
		} else if !sp.option.MatchString(strings.Join(args[1:], ",")) {
			return false
		}
		a := strings.TrimSpace(args[0])
		if strings.HasPrefix(a, "[") {
			return false // an argument list with shell=True: the list's first element is the command
		}
		return !literal(lang, a)
	case shellArgv:
		elems := args
		switch {
		case sp.argvArray:
			a := strings.TrimSpace(args[0])
			i := strings.IndexByte(a, '{')
			j := strings.LastIndexByte(a, '}')
			if !strings.HasPrefix(a, "new String[]") || i < 0 || j <= i {
				return false
			}
			elems = splitPlain(a[i+1 : j])
		case lang == lexctx.LangJavaScript:
			// spawn('sh', ['-c', cmd]) has the shell, then an array.
			if len(args) < 2 {
				return false
			}
			a := strings.TrimSpace(args[1])
			if !strings.HasPrefix(a, "[") || !strings.HasSuffix(a, "]") {
				return false
			}
			elems = append([]string{args[0]}, splitPlain(a[1:len(a)-1])...)
		case lang == lexctx.LangGo && !isStringLit(strings.TrimSpace(args[0])):
			elems = args[1:] // CommandContext's first argument is the context
		}
		if len(elems) < 3 {
			if lang == lexctx.LangCSharp && len(elems) == 2 && shellNames.MatchString(unquote(elems[0])) {
				// Process.Start("cmd.exe", "/c " + x): the arguments string.
				return !literal(lang, strings.TrimSpace(elems[1]))
			}
			return false
		}
		if !shellNames.MatchString(unquote(elems[0])) || !shellFlag.MatchString(unquote(elems[1])) {
			return false
		}
		return !literal(lang, strings.TrimSpace(elems[2]))
	}
	return false
}

// cmdIndex is the argument that holds the command: the third of
// ("sh", "-c", cmd), the fourth of Go's CommandContext(ctx, "sh", "-c", cmd).
func cmdIndex(sp callSpec, lang lexctx.Lang, args []string) int {
	if sp.kind != shellArgv || sp.argvArray || len(args) < 3 {
		return 0
	}
	if lang == lexctx.LangGo && !isStringLit(strings.TrimSpace(args[0])) && len(args) >= 4 {
		return 3
	}
	return 2
}

var (
	jsLit   = regexp.MustCompile("^(?:'(?:[^'\\\\\\n]|\\\\.)*'|\"(?:[^\"\\\\\\n]|\\\\.)*\"|`[^`$]*`)$")
	pyLit   = regexp.MustCompile(`^[rRbBuU]{0,2}(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")$`)
	cLit    = regexp.MustCompile(`^@?"(?:[^"\\\n]|\\.)*"$`)
	goLit   = regexp.MustCompile("^(?:\"(?:[^\"\\\\\\n]|\\\\.)*\"|`[^`]*`)$")
	rbLit   = regexp.MustCompile(`^(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n#]|\\.|#[^{])*")$`)
	phpLit  = regexp.MustCompile(`^(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n$]|\\.)*")$`)
	ktLit   = regexp.MustCompile(`^"(?:[^"\\\n$]|\\.)*"$`)
	anyQuot = regexp.MustCompile(`^["'` + "`" + `]`)
)

// literal reports whether a is one constant string in lang: no interpolation,
// no concatenation, not a name.
func literal(lang lexctx.Lang, a string) bool {
	switch lang {
	case lexctx.LangJavaScript:
		return jsLit.MatchString(a)
	case lexctx.LangPython:
		return pyLit.MatchString(a)
	case lexctx.LangGo:
		return goLit.MatchString(a)
	case lexctx.LangRuby:
		return rbLit.MatchString(a)
	case lexctx.LangPHP:
		return phpLit.MatchString(a)
	case lexctx.LangKotlin:
		return ktLit.MatchString(a)
	default:
		return cLit.MatchString(a)
	}
}

func isStringLit(a string) bool { return anyQuot.MatchString(a) }

func unquote(a string) string {
	a = strings.TrimSpace(a)
	if len(a) >= 2 && strings.ContainsRune("\"'`", rune(a[0])) && a[len(a)-1] == a[0] {
		return a[1 : len(a)-1]
	}
	return a
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// methodCall reports whether the name at at is a method of an expression
// ending on an earlier line: the previous code byte is a dot.
func methodCall(mask []byte, at int) bool {
	for i := at - 1; i >= 0; i-- {
		switch mask[i] {
		case ' ', '\t', '\n', '\r':
			continue
		case '.':
			return true
		}
		return false
	}
	return false
}

// callback is a function passed where a command would be: Mongoose's
// query.exec(function (err, docs) {...}) is not a shell.
var callbackRe = regexp.MustCompile(`^\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)`)

func callback(arg string) bool { return callbackRe.MatchString(arg) }

// neutralizer coerces a value to a number or escapes it for the shell: what
// survives it carries no shell syntax.
var neutralizer = `(?:parseInt|parseFloat|Number|int|float|shlex\.quote|pipes\.quote|escapeshellarg|escapeshellcmd|` +
	`Shellwords\.escape|shellescape|shell_escape|shellEscape|shellQuote|quote|Integer\.parseInt|Integer\.valueOf|` +
	`Long\.parseLong|Long\.valueOf|Double\.parseDouble|UUID\.fromString|strconv\.Atoi|strconv\.ParseInt|` +
	`\.toInt|\.toLong|\.toIntOrNull|\.toLongOrNull|\.to_i)`

var (
	identRe       = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	qualifiedCall = regexp.MustCompile(`^(?:\s*\.\s*[A-Za-z_$][\w$]*)*\s*\(`)
	quotedRe      = regexp.MustCompile("'(?:[^'\\\\]|\\\\.)*'|\"(?:[^\"\\\\]|\\\\.)*\"")
	langWord      = map[string]bool{"str": true, "String": true, "toString": true, "new": true, "this": true, "self": true,
		"true": true, "false": true, "null": true, "None": true, "nil": true, "undefined": true, "await": true, "f": true}
)

// neutralized reports whether every value interpolated into cmd is coerced or
// escaped, either inline (shlex.quote(q)) or where it is bound within the 40
// lines above the call (n = parseInt(req.query.n); $h = escapeshellarg($raw)).
func neutralized(text string, at int, cmd string) bool {
	body := quotedRe.ReplaceAllString(cmd, `""`)
	// a template's ${...} and an f-string's {...} are code; keep them.
	for _, q := range quotedRe.FindAllString(cmd, -1) {
		for _, m := range regexp.MustCompile(`\$?\{([^}]*)\}`).FindAllStringSubmatch(q, -1) {
			body += " " + m[1]
		}
	}
	if strings.HasPrefix(strings.TrimSpace(cmd), "`") {
		for _, m := range regexp.MustCompile(`\$\{([^}]*)\}`).FindAllStringSubmatch(cmd, -1) {
			body += " " + m[1]
		}
		body = strings.Replace(body, cmd, "", 1)
	}
	above := text[aboveStart(text, at):at]
	var names []string
	for _, loc := range identRe.FindAllStringIndex(body, -1) {
		name := body[loc[0]:loc[1]]
		if langWord[name] || loc[0] > 0 && body[loc[0]-1] == '.' {
			continue
		}
		if qualifiedCall.MatchString(body[loc[1]:]) {
			continue // a function name (quote(...), shlex.quote(...)), not a value
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return false
	}
	for _, name := range names {
		q := regexp.QuoteMeta(name)
		inline := regexp.MustCompile(neutralizer + `\s*\(\s*` + q + `\b|\b` + q + `\s*\.(?:toInt|toLong|toIntOrNull|toLongOrNull|to_i)\b`)
		bound := regexp.MustCompile(`(?m)(?:^|[^\w$.])` + q + `\s*(?::[^=\n]*)?=[^=\n][^\n]*` + neutralizer)
		if !inline.MatchString(cmd) && !bound.MatchString(above) {
			return false
		}
	}
	return true
}

// leadingSkip is the one character a pattern consumes before the call name.
func leadingSkip(mask []byte, at int) int {
	if at < len(mask) {
		c := mask[at]
		if c != '_' && c != '$' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return 1
		}
	}
	return 0
}

// matchClose returns the offset of the parenthesis closing the one at open,
// read on the mask so brackets inside strings and comments do not count.
func matchClose(mask []byte, open int) int {
	depth := 0
	for i := open; i < len(mask) && i < open+4000; i++ {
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

// splitTop splits the argument list between from and to at top-level commas,
// found on the mask and cut from the original text.
func splitTop(mask []byte, text string, from, to int) []string {
	var out []string
	depth, start := 0, from
	for i := from; i < to; i++ {
		switch mask[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, text[start:i])
				start = i + 1
			}
		}
	}
	if s := text[start:to]; strings.TrimSpace(s) != "" {
		out = append(out, s)
	}
	return out
}

// splitPlain splits an array literal's body at top-level commas, keeping
// quoted strings whole.
func splitPlain(s string) []string {
	var out []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	if strings.TrimSpace(s[start:]) != "" {
		out = append(out, s[start:])
	}
	return out
}

// aboveStart is the offset 40 lines above at, where a value read at at is
// looked for being bound.
func aboveStart(text string, at int) int {
	start := at
	for n := 0; n < 40 && start > 0; n++ {
		start = strings.LastIndexByte(text[:start], '\n')
		if start < 0 {
			start = 0
		}
	}
	return start
}

// wholeValue is an expression that hands a value on unchanged: a name, a
// field, an index or a getter with one key, and nothing put around it --
// step.Command, cfg.Commands[name], config.get("command"), $config['build'].
var wholeValue = regexp.MustCompile(`^[$@]?[A-Za-z_]\w*(?:\??\.[A-Za-z_]\w*|->[A-Za-z_]\w*|\[[^\[\]]*\]|\(\s*(?:"[^"]*"|'[^']*'|[A-Za-z_]\w*)?\s*\))*$`)

// passedWhole reports whether cmd is a command string handed to the shell
// whole, as a task runner runs the command its user configured (#1310): an
// expression that hands a value on unchanged and, where it was bound in the
// lines above, bound to such an expression and never appended to. A
// command assembled by putting a value into a constant program, at the call
// or where the local is bound, is not: that is where the hazard is. Neither
// is a value the framework binds from the request (#1369 review).
func passedWhole(cmd, above string) bool {
	if !wholeValue.MatchString(cmd) || requestValue.MatchString(cmd) || requestBound(cmd, above) {
		return false
	}
	name := regexp.QuoteMeta(cmd)
	bindRe := regexp.MustCompile(`(?m)(?:^|[^\w$.])` + name + `\s*(?::\s*[\w.\[\]<>?]+\s*)?(:=|\+=|\.=|=)(?:([^=\n][^\n]*))?$`)
	binds := bindRe.FindAllStringSubmatchIndex(above, -1)
	if len(binds) == 0 {
		// String command; then pieces bound where nox cannot read them is
		// not a parameter.
		return !regexp.MustCompile(`(?m)\b(?:var|let|const|val)\s+` + name + `\b|^\s*(?:final\s+)?[A-Z][\w.]*(?:<[^>\n]*>)?(?:\[\])?\s+` + name + `\s*(?:;|=|$)`).MatchString(above)
	}
	for _, b := range binds {
		if op := above[b[2]:b[3]]; op != ":=" && op != "=" {
			return false // appended to after it was bound
		}
	}
	last := binds[len(binds)-1]
	rhs := ""
	if last[4] >= 0 {
		rhs = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(above[last[4]:last[5]]), ";"))
	}
	if rhs == "" || continuesOnNextLine(above[last[1]:]) {
		return false // String command =\n  "convert " + size ...
	}
	// c = cmd, where cmd is a route parameter: still the request (#1371).
	return wholeValue.MatchString(rhs) && !requestValue.MatchString(rhs) && !requestBound(rhs, above)
}

// rootName is the name an expression starts from: job in job.command.
var rootName = regexp.MustCompile(`^[$@]?[A-Za-z_]\w*`)

// continuesOnNextLine reports whether the expression goes on to the next
// line: the next line starts with an operator. One ending in an operator is
// already not a whole value.
func continuesOnNextLine(rest string) bool {
	next := strings.TrimLeft(rest, " \t\r\n")
	return next != "" && strings.ContainsAny(next[:1], "+.?:")
}

// requestAnnotation is a parameter annotation that binds a request value:
// Spring's @RequestParam and kin, JAX-RS's @QueryParam and kin.
var requestAnnotation = `@(?:RequestParam|RequestHeader|PathVariable|RequestBody|RequestPart|CookieValue|MatrixVariable|ModelAttribute|` +
	`QueryParam|PathParam|HeaderParam|FormParam|CookieParam|MatrixParam|BeanParam)\b(?:\s*\([^)]*\))?\s*`

// pyRoute is a Python route decorator: Flask's @app.route, FastAPI's
// @app.get / @router.post, and the like.
var pyRoute = regexp.MustCompile(`@\w+(?:\.\w+)*\.(?:route|get|post|put|patch|delete|api_route|websocket)\s*\(`)

// requestBound reports whether name, read at the end of above, is a value the
// framework binds from the request: an annotated parameter (Spring, JAX-RS,
// in Java or Kotlin), a parameter of a Python route handler, or a name
// destructured from req.query, req.body and the like (#1369 review).
func requestBound(name, above string) bool {
	// job.command, job.getCommand(): a field of a request-bound value is
	// the request's too (#1371).
	if root := rootName.FindString(name); root != "" && root != name {
		return requestBound(root, above)
	}
	q := regexp.QuoteMeta(name)
	if regexp.MustCompile(requestAnnotation + `(?:final\s+)?(?:[\w.<>\[\]?]+\s+)?` + q + `\b`).MatchString(above) {
		return true
	}
	if m := regexp.MustCompile(`\{[^{}]*\b`+q+`\b[^{}]*\}\s*=\s*([^;\n]+)`).FindAllStringSubmatch(above, -1); len(m) > 0 &&
		requestValue.MatchString(m[len(m)-1][1]) {
		return true
	}
	defs := regexp.MustCompile(`(?m)^[ \t]*(?:async\s+)?def\s+\w+\s*\(([^)]*)\)`).FindAllStringSubmatchIndex(above, -1)
	if len(defs) == 0 {
		return false
	}
	d := defs[len(defs)-1]
	param, ok := pyParam(above, d[2], name)
	if !ok || pyDependency.MatchString(param) {
		// A FastAPI dependency (= Depends(...), Security(...), or either in
		// Annotated[...]) is built by the server, not read from the request.
		return false
	}
	// The decorators directly above the def.
	head := above[:d[0]]
	lines := strings.Split(strings.TrimRight(head, " \t\n"), "\n")
	for k := len(lines) - 1; k >= 0 && k >= len(lines)-6; k-- {
		l := strings.TrimSpace(lines[k])
		if !strings.HasPrefix(l, "@") && l != "" && !strings.HasPrefix(l, ")") && !strings.HasPrefix(l, "\"") && !strings.HasPrefix(l, "'") {
			break
		}
		if pyRoute.MatchString(l) {
			return true
		}
	}
	return false
}

// pyDependency marks a FastAPI parameter the server injects.
var pyDependency = regexp.MustCompile(`\b(?:Depends|Security)\s*\(`)

// pyParam is the text of the parameter called name in the Python signature
// whose parameter list starts at open (just after its parenthesis), with its
// annotation and default.
func pyParam(src string, open int, name string) (string, bool) {
	depth, start := 0, open
	for i := open; i < len(src); i++ {
		switch src[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return matchParam(src[start:i], name)
			}
			depth--
		case ',':
			if depth == 0 {
				if p, ok := matchParam(src[start:i], name); ok {
					return p, true
				}
				start = i + 1
			}
		}
	}
	return "", false
}

// matchParam returns p when it declares name (name, name: T, name=v,
// *name, **name).
func matchParam(p, name string) (string, bool) {
	t := strings.TrimLeft(strings.TrimSpace(p), "*")
	n := t
	if i := strings.IndexAny(t, ":="); i >= 0 {
		n = t[:i]
	}
	if strings.TrimSpace(n) == name {
		return t, true
	}
	return "", false
}

// requestValue is a value read from the request: passed whole to a shell, it
// is the injection itself, not a configured command.
var requestValue = regexp.MustCompile(`\b(?:request|req|params|query|body|form|args|headers|cookies|path|argv)\b|` +
	`\b(?:get_argument|get_arguments|get_query_argument|get_query_arguments|get_body_argument|get_body_arguments)\s*\(|\bparameters\s*\[|` +
	`\.\s*(?:Query|DefaultQuery|PostForm|Param|FormValue|PostFormValue|URL|Header|Cookie|GetString)\b|\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b`)
