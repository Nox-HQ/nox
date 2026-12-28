package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

// A program started from a list that begins with a fixed name runs no shell, whatever else
// the list holds. Written in the call itself, such a list was known before; here it is held
// in a variable, or a function returns it (#1567, #1521). Every use of the variable and
// every return has to be one of the forms named here.

// writtenList is a list that begins with a text, given to a name or returned.
var writtenList = regexp.MustCompile(`(?:=|\breturn)\s*\(?\s*\[\s*[rRbBuU]?["']`)

// attachArgv records on each unit the lists it holds. at are the functions by line.
func (s *pyShapes) attachArgv(units []taint.Unit, at map[int]int32, names map[string][]int32) {
	rebound := map[string]bool{}
	star := uint32(0) // where the last from x import * stands: it can replace each function above it. Calls are resolved by name, so one
	// within another function counts, too
	for i := range s.nodes {
		if s.nodes[i].Kind == "wildcard_import" {
			star = s.nodes[i].Start
		}
	}
	for name, uses := range names {
		called, set, imported, defined := false, false, false, false
		for _, i := range uses {
			n := s.nodes[i]
			p := s.kind(n.Parent)
			called = called || p == "call" && n.Field == "function"
			imported = imported || s.importedAs(i)
			defined = defined || p == "function_definition"
			set = set || p == "function_definition" && n.Start < star
			set = set || p != "call" && p != "attribute" && p != "argument_list" && p != "keyword_argument" && p != "dotted_name" && p != "aliased_import" && p != "function_definition"
		}
		if called && (set || imported && defined) {
			rebound[name] = true
		}
	}
	returns, other := map[string]bool{}, map[string]bool{}
	for i := range units {
		u := &units[i]
		u.Rebound = rebound
		fn, ok := at[u.Line]
		if u.FuncName == "" {
			fn, ok = 0, true
		}
		if !ok {
			other[u.FuncName] = true
			continue
		}
		u.ArgvVars = s.argvVars(fn, names)
		if u.FuncName != "" && s.returnsArgv(fn, u.ArgvVars) {
			returns[u.FuncName] = true
		} else {
			other[u.FuncName] = true
		}
	}
	for i := range units {
		// Calls are resolved by name: every function of it has to return such a list.
		units[i].ReturnsArgv = returns[units[i].FuncName] && !other[units[i].FuncName]
	}
}

// importedAs reports whether an import gives the name at i its meaning: as in import n,
// import n.x, import x as n and from x import n, but not in import x.n or from n import x.
func (s *pyShapes) importedAs(i int32) bool {
	n := s.nodes[i]
	if s.kind(n.Parent) != "dotted_name" {
		return s.kind(n.Parent) == "aliased_import" && n.Field == "alias"
	}
	path := s.nodes[n.Parent]
	switch s.kind(path.Parent) {
	case "import_statement":
		return n.Start == path.Start
	case "import_from_statement":
		return path.Field == "name"
	}
	return false
}

// in reports whether node i stands in outer.
func (s *pyShapes) in(i, outer int32) bool {
	return s.nodes[i].Start >= s.nodes[outer].Start && s.nodes[i].End <= s.nodes[outer].End
}

// argv reports a list that begins with the fixed name of a program which is no shell.
func (s *pyShapes) argv(i int32) bool { return s.startsFixed(i) && s.noShell(i) }

func (s *pyShapes) startsFixed(i int32) bool {
	switch s.kind(i) {
	case "parenthesized_expression":
		return len(s.kids[i]) == 1 && s.startsFixed(s.kids[i][0])
	case "binary_operator": // ["ls"] + more
		return strings.Contains(s.between(i), "+") && s.startsFixed(s.child(i, "left"))
	case "list":
		if len(s.kids[i]) == 0 {
			return false
		}
		program, ok := s.literal(s.kids[i][0])
		return ok && !startsOthers[programName(program)] && !batchFile.MatchString(program)
	}
	return false
}

var (
	// version is what stands behind a program's name: python3.11.
	version    = regexp.MustCompile(`[-.\d]+$`)
	windowsExe = regexp.MustCompile(`\.(?:exe|com)$`)
	// batchFile is one that Windows hands to its shell, with the arguments.
	batchFile = regexp.MustCompile(`(?i)\.(?:bat|cmd)\s*$`)
)

// programName is the name of a program without its directory, version and extension.
func programName(word string) string {
	return version.ReplaceAllString(windowsExe.ReplaceAllString(shellBasename(word), ""), "")
}

// startsOthers are programs whose arguments name another one to start, or a script.
var startsOthers = map[string]bool{
	"find": true, "env": true, "awk": true, "gawk": true, "mawk": true, "parallel": true, "flock": true, "entr": true, "make": true, "gdb": true, "tmux": true, "screen": true,
	"script": true, "busybox": true, "systemd-run": true, "taskset": true, "fakeroot": true, "rsh": true, "expect": true, "lua": true, "rscript": true, "java": true,
	"tclsh": true, "wish": true, "julia": true, "groovy": true, "scala": true, "swift": true, "dotnet": true, "mono": true, "sed": true, "m4": true,
	"cscript": true, "wscript": true, "mshta": true, "rundll": true, "regsvr": true, "npm": true, "yarn": true, "pnpm": true, "pip": true, "cargo": true, "go": true,
	"sudo": true, "doas": true, "su": true, "runuser": true, "nohup": true, "nice": true, "ionice": true, "timeout": true, "xargs": true,
	"time": true, "setsid": true, "stdbuf": true, "strace": true, "watch": true, "chroot": true, "unshare": true, "nsenter": true, "exec": true,
	"docker": true, "podman": true, "kubectl": true, "npx": true, "bunx": true, "uvx": true, "pipx": true, "uv": true, "poetry": true,
	"python": true, "pythonw": true, "pypy": true, "node": true, "deno": true, "bun": true, "ruby": true, "perl": true, "php": true, "osascript": true, "wine": true,
}

// runsText are words that make a program, or one it starts in turn, run a text.
var runsText = map[string]bool{"ssh": true, "eval": true, "-c": true, "-lc": true, "-ic": true, "-e": true, "/c": true, "/k": true, "-command": true, "--command": true, "--eval": true}

// startsMore is an option that names a program or a script: -exec, --to-command, --rsh.
var startsMore = regexp.MustCompile(`(?i)^-+[\w-]*(?:exec|command|cmd|shell|script|rsh|hook|action|program|pager|editor|plugin|load)|^-ok(?:dir)?$`)

// noShell reports that no text written out in i names a shell, or tells a program to run
// a text: ["sudo", "sh", "-c", x].
func (s *pyShapes) noShell(i int32) bool {
	for k := i; int(k) < len(s.nodes) && s.nodes[k].Start < s.nodes[i].End; k++ {
		if s.kind(k) != "string" || !s.in(k, i) {
			continue
		}
		word, plain := s.literal(k)
		if plain && (strings.Contains(word, "\\") || shellPrograms[shellBasename(word)] || shellPrograms[programName(word)] || runsText[strings.ToLower(word)] || startsMore.MatchString(word) && !strings.HasPrefix(word, "--no-") || runsText[programName(word)]) {
			return false
		}
	}
	return true
}

// between is what stands between the two sides of a binary expression.
func (s *pyShapes) between(i int32) string {
	l, r := s.child(i, "left"), s.child(i, "right")
	if l < 0 || r < 0 {
		return ""
	}
	return string(s.src[s.nodes[l].End:s.nodes[r].Start])
}

// argvVars are the variables of fn that only ever hold such a list, with the functions
// that has to be true of for it.
func (s *pyShapes) argvVars(fn int32, names map[string][]int32) map[string][]string {
	out := map[string][]string{}
	seen := map[string]bool{}
	for i := fn; int(i) < len(s.nodes) && s.nodes[i].Start < s.nodes[fn].End; i++ {
		if s.kind(i) != "assignment" || s.function(i) != fn {
			continue
		}
		left := s.child(i, "left")
		if s.kind(left) != "identifier" || seen[s.str(left)] {
			continue
		}
		name := s.str(left)
		seen[name] = true
		from, ok := []string{}, true
		for _, u := range s.usesIn(names[name], fn) {
			if s.keepsArgv(u, names) {
				continue
			}
			made := s.madeBy(u)
			if ok = made != ""; !ok {
				break
			}
			from = append(from, made)
		}
		if ok {
			out[name] = from
		}
	}
	return out
}

// madeBy is the function in `name = function(…)` for the name at i.
func (s *pyShapes) madeBy(i int32) string {
	p := s.nodes[i].Parent
	if s.kind(p) != "assignment" || s.nodes[i].Field != "left" || s.kind(s.nodes[p].Parent) != "expression_statement" { // in d = c = f() d is the same list
		return ""
	}
	name, _ := s.call(s.child(p, "right"))
	return name
}

// readsArgv are functions that leave a list as it is.
var readsArgv = map[string]bool{
	"len": true, "str": true, "repr": true, "print": true, "list": true, "tuple": true, "shlex.join": true,
	"subprocess.run": true, "subprocess.call": true, "subprocess.Popen": true, "subprocess.check_output": true, "subprocess.check_call": true,
}

// keepsArgv reports whether the use at i leaves a variable with a list that begins with
// its fixed name: it is set to one, more is put behind it, or it is only read.
func (s *pyShapes) keepsArgv(i int32, names map[string][]int32) bool {
	n := s.nodes[i]
	p := n.Parent
	switch s.kind(p) {
	case "assignment":
		// On its own: in `d = c = […]` d is the same list.
		return n.Field == "left" && s.kind(s.nodes[p].Parent) == "expression_statement" && s.argv(s.child(p, "right"))
	case "augmented_assignment":
		return n.Field == "left" && strings.Contains(s.between(p), "+=") && s.noShell(p)
	case "argument_list":
		name, _ := s.call(s.nodes[p].Parent)
		return readsArgv[name] && s.meant(name, names)
	case "attribute":
		call := s.nodes[p].Parent
		if n.Field == "attribute" {
			return true // another object's field
		}
		method := s.child(p, "attribute")
		return s.kind(call) == "call" && s.child(call, "function") == p && s.noShell(call) && method >= 0 && (s.str(method) == "append" || s.str(method) == "extend" || s.str(method) == "copy")
	case "return_statement", "interpolation":
		return true
	case "list_splat": // run(*c), [*c, x], but *c, x = v sets it
		k := s.kind(s.nodes[p].Parent)
		return k == "argument_list" || k == "list"
	case "keyword_argument":
		return n.Field == "name"
	}
	return false
}

// returnsArgv reports whether every return of fn gives such a list.
func (s *pyShapes) returnsArgv(fn int32, vars map[string][]string) bool {
	if p := s.nodes[fn].Parent; s.kind(p) == "decorated_definition" {
		return false // the decorator can return something else
	}
	returns := 0
	for i := fn; int(i) < len(s.nodes) && s.nodes[i].Start < s.nodes[fn].End; i++ {
		if k := s.kind(i); k != "return_statement" && k != "yield" || s.function(i) != fn {
			continue
		}
		if s.kind(i) == "yield" || len(s.kids[i]) != 1 {
			return false
		}
		v := s.kids[i][0]
		if from, ok := vars[s.str(v)]; !s.argv(v) && (s.kind(v) != "identifier" || !ok || len(from) > 0) {
			return false
		}
		returns++
	}
	return returns > 0
}

// holdsArgv reports whether the first argument of a call is a list that begins with the
// fixed name of a program: a variable that only holds one, or what a function of the
// project returns.
func holdsArgv(unit *taint.Unit, st *taint.Statement, info taint.SinkArgInfo, summaries map[string]*funcSummary) bool {
	if len(info.PositionalArgs) != 1 || strings.Contains(info.PositionalArgs[0], "*") {
		return false // the third one can name another program
	}
	for name, value := range info.KeywordArgs { // in any order: one decides
		if name == "executable" || name == "shell" && strings.TrimSpace(value) != "False" {
			return false
		}
	}
	arg := strings.TrimSpace(info.PositionalArgs[0])
	if from, ok := unit.ArgvVars[arg]; ok {
		return !slices.ContainsFunc(from, func(f string) bool {
			return slices.ContainsFunc(unit.Stmts, func(s taint.Statement) bool {
				return s.Assigns == arg && slices.Contains(s.Calls, f) && !givesArgv(unit, &s, f, summaries)
			}) || !slices.ContainsFunc(unit.Stmts, func(s taint.Statement) bool { return s.Assigns == arg && slices.Contains(s.Calls, f) })
		})
	}
	calls, rest := topLevelCallsRest(arg)
	return len(calls) == 1 && strings.TrimSpace(rest) == "" && givesArgv(unit, st, calls[0].callee, summaries)
}

// givesArgv reports whether function, called in st, returns such a list.
func givesArgv(unit *taint.Unit, st *taint.Statement, function string, summaries map[string]*funcSummary) bool {
	if hasParam(unit, function) || unit.Rebound[function] {
		return false
	}
	sum := ownFunction("", function, summaries)
	found := sum != nil
	if found && !sum.returnsArgv {
		return false
	}
	for _, call := range st.Calls { // also under the name its import stands for
		if call != function && !strings.HasSuffix(call, "."+function) {
			continue
		}
		if sum := summaries[externalKey(call)]; sum != nil {
			if !sum.returnsArgv {
				return false
			}
			found = true
		}
	}
	return found
}

// argvExec are the calls that take a program as a list.
var argvExec = map[string]bool{
	"subprocess.run": true, "subprocess.call": true, "subprocess.Popen": true, "subprocess.check_output": true, "subprocess.check_call": true,
}

// startsPrograms is how many calls that start a program a statement holds.
func startsPrograms(st *taint.Statement) int {
	n := 0
	for call := range st.SinkArgs {
		if argvExec[canonicalSuffix(call)] {
			n++
		}
	}
	return n
}
