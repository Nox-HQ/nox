package engine

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint"
	"github.com/nox-hq/nox/core/treesitter"
)

// Two shapes that make a call in Python harmless, whatever the value in it, and that take
// more than the call to see. Both are read from the syntax tree, and both name what they
// recognise: every use of the variable, every return, every header has to be one of these.
//
//   - A program started from a list that begins with a fixed name, when a variable holds
//     the list or a function returns it (#1567, #1521). Written in the call itself, such a
//     list was known before.
//   - An HTTP answer that is JSON and says so (#1564): no browser runs a script in it.

type pyShapes struct {
	src   []byte
	nodes []treesitter.Node
	kids  [][]int32
	line  func(uint32) int
}

// writtenList is a list that begins with a text, given to a name or returned.
var writtenList = regexp.MustCompile(`(?:=|\breturn)\s*\(?\s*\[\s*[rRbBuU]?["']`)

// attachPyShapes records on each unit the lists and the answers it holds.
func attachPyShapes(units []taint.Unit, content []byte) {
	text := string(content)
	if !strings.Contains(text, "subprocess") && !strings.Contains(text, "wfile.write") && !writtenList.MatchString(text) {
		return
	}
	p := sharedTreeParser()
	if p == nil {
		return
	}
	tree, lim := p.ParseFile(context.Background(), "python", content, treesitter.Budget{})
	if lim != nil {
		return
	}
	starts := lineStartsOf(content)
	seg := pySegmenter{lineStarts: starts}
	s := pyShapes{src: content, nodes: tree.Nodes, kids: make([][]int32, len(tree.Nodes)), line: func(at uint32) int { return seg.row(at) + 1 }}
	for i, n := range tree.Nodes {
		if n.Parent >= 0 && n.Named && !n.Extra {
			s.kids[n.Parent] = append(s.kids[n.Parent], int32(i))
		}
	}
	at := map[int]int32{}
	names := map[string][]int32{}
	for i, n := range tree.Nodes {
		if n.Kind == "function_definition" {
			at[s.line(n.Start)] = int32(i)
		}
		if n.Kind == "identifier" {
			names[s.str(int32(i))] = append(names[s.str(int32(i))], int32(i))
		}
	}
	rebound := map[string]bool{}
	for name, uses := range names {
		called, set := false, false
		for _, i := range uses {
			n := s.nodes[i]
			p := s.kind(n.Parent)
			called = called || p == "call" && n.Field == "function"
			set = set || p != "call" && p != "attribute" && p != "argument_list" && p != "keyword_argument" && p != "dotted_name" && p != "aliased_import" && p != "function_definition"
		}
		if called && set {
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
		u.JSONAnswers = s.jsonAnswers(fn, names)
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

func (s *pyShapes) str(i int32) string { return string(s.src[s.nodes[i].Start:s.nodes[i].End]) }

func (s *pyShapes) child(i int32, field string) int32 {
	for _, k := range s.kids[i] {
		if s.nodes[k].Field == field {
			return k
		}
	}
	return -1
}

func (s *pyShapes) kind(i int32) string {
	if i < 0 {
		return ""
	}
	return s.nodes[i].Kind
}

// in reports whether node i stands in outer.
func (s *pyShapes) in(i, outer int32) bool {
	return s.nodes[i].Start >= s.nodes[outer].Start && s.nodes[i].End <= s.nodes[outer].End
}

// function is the function that node i stands in, 0 for none.
func (s *pyShapes) function(i int32) int32 {
	for p := s.nodes[i].Parent; p > 0; p = s.nodes[p].Parent {
		if k := s.nodes[p].Kind; k == "function_definition" || k == "lambda" {
			return p
		}
	}
	return 0
}

// call takes `a.b.c(args)` apart; name is "" for anything else.
func (s *pyShapes) call(i int32) (name string, args []int32) {
	if s.kind(i) != "call" {
		return "", nil
	}
	if a := s.child(i, "arguments"); s.kind(a) == "argument_list" {
		args = s.kids[a]
	}
	if fn := s.child(i, "function"); s.kind(fn) == "identifier" || s.kind(fn) == "attribute" {
		return s.str(fn), args
	}
	return "", args
}

// literal returns the text of a string without values in it.
func (s *pyShapes) literal(i int32) (string, bool) {
	if s.kind(i) != "string" {
		return "", false
	}
	text := ""
	for _, k := range s.kids[i] {
		switch s.kind(k) {
		case "string_start", "string_end":
		case "string_content":
			text += s.str(k)
		default:
			return "", false
		}
	}
	return text, true
}

// argv reports a list that begins with the fixed name of a program which is no shell.
func (s *pyShapes) argv(i int32) bool {
	switch s.kind(i) {
	case "parenthesized_expression":
		return len(s.kids[i]) == 1 && s.argv(s.kids[i][0])
	case "binary_operator": // ["ls"] + more
		return s.argv(s.child(i, "left")) && strings.Contains(s.between(i), "+") && s.noShell(i)
	case "list":
		if len(s.kids[i]) == 0 {
			return false
		}
		program, ok := s.literal(s.kids[i][0])
		return ok && !startsOthers[version.ReplaceAllString(shellBasename(program), "")] && s.noShell(i)
	}
	return false
}

// version is what stands behind a program's name: python3.11.
var version = regexp.MustCompile(`[-.\d]+$`)

// startsOthers are programs whose arguments name another one to start, or a script.
var startsOthers = map[string]bool{
	"sudo": true, "doas": true, "su": true, "runuser": true, "nohup": true, "nice": true, "ionice": true, "timeout": true, "xargs": true,
	"time": true, "setsid": true, "stdbuf": true, "strace": true, "watch": true, "chroot": true, "unshare": true, "nsenter": true, "exec": true,
	"docker": true, "podman": true, "kubectl": true, "npx": true, "bunx": true, "uvx": true, "pipx": true, "uv": true, "poetry": true,
	"python": true, "pythonw": true, "pypy": true, "node": true, "deno": true, "bun": true, "ruby": true, "perl": true, "php": true, "osascript": true, "wine": true,
}

// runsText are words that make a program, or one it starts in turn, run a text.
var runsText = map[string]bool{"ssh": true, "eval": true, "-c": true, "-lc": true, "-ic": true, "-e": true, "/c": true, "/k": true, "-command": true, "--command": true, "--eval": true}

// noShell reports that no text written out in i names a shell, or tells a program to run
// a text: ["sudo", "sh", "-c", x].
func (s *pyShapes) noShell(i int32) bool {
	for k := i; int(k) < len(s.nodes) && s.nodes[k].Start < s.nodes[i].End; k++ {
		if s.kind(k) != "string" || !s.in(k, i) {
			continue
		}
		word, plain := s.literal(k)
		if plain && (strings.Contains(word, "\\") || shellPrograms[shellBasename(word)] || runsText[strings.ToLower(word)] || runsText[shellBasename(word)]) {
			return false
		}
	}
	return true
}

// meant reports that name, or the module before its dot, is what everyone means by it:
// the file only calls it, or hands it on.
func (s *pyShapes) meant(name string, names map[string][]int32) bool {
	name, _, _ = strings.Cut(name, ".")
	return !slices.ContainsFunc(names[name], func(i int32) bool {
		n := s.nodes[i]
		switch p := s.kind(n.Parent); {
		case p == "call" && n.Field == "function", p == "attribute", p == "argument_list", p == "keyword_argument":
			return false
		case p == "dotted_name":
			return s.kind(s.nodes[n.Parent].Parent) != "import_statement"
		}
		return true
	})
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
		for _, u := range names[name] {
			if !s.in(u, fn) || s.keepsArgv(u, names) {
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
	if s.kind(p) != "assignment" || s.nodes[i].Field != "left" {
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
	case "return_statement", "interpolation", "list_splat", "keyword_argument":
		return s.kind(p) != "keyword_argument" || n.Field == "name"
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

// jsonAnswers are the lines of fn that write a JSON answer: the text comes from
// json.dumps, and every Content-Type the function sends says so, before it in the same
// block or one around it.
func (s *pyShapes) jsonAnswers(fn int32, names map[string][]int32) map[int]bool {
	var out map[int]bool
	if !s.meant("json", names) {
		return nil
	}
	var headers, writes []int32
	ended := false
	raw := map[int]bool{} // lines with a write that is something else
	for i := fn; int(i) < len(s.nodes) && s.nodes[i].Start < s.nodes[fn].End; i++ {
		if s.kind(i) != "call" || s.function(i) != fn {
			continue
		}
		name, args := s.call(i)
		switch {
		case strings.HasSuffix(name, ".wfile.write") && len(args) == 1:
			writes = append(writes, i)
		case strings.HasSuffix(name, ".end_headers"):
			ended = true // what is sent after it is no header any more
		case strings.HasSuffix(name, ".send_header"):
			if len(args) != 2 {
				return nil
			}
			header, ok := s.literal(args[0])
			if ok && !strings.EqualFold(header, "content-type") {
				continue
			}
			value, fixed := s.literal(args[1])
			if !ok || !fixed || !jsonType.MatchString(value) {
				return nil
			}
			if !ended {
				headers = append(headers, i)
			}
		}
	}
	for _, w := range writes {
		_, args := s.call(w)
		line := s.line(s.nodes[w].Start)
		if s.kind(s.nodes[w].Parent) != "expression_statement" || !s.dumped(args[0], fn, names, map[string]bool{}) {
			raw[line] = true
			continue
		}
		for _, h := range headers {
			if s.sender(h, ".send_header") != s.sender(w, ".wfile.write") {
				continue
			}
			block := s.nodes[s.nodes[h].Parent].Parent // of the statement that sends it
			if s.kind(s.nodes[h].Parent) == "expression_statement" && s.in(w, block) && s.nodes[h].Start < s.nodes[w].Start {
				if out == nil {
					out = map[int]bool{}
				}
				out[line] = true
			}
		}
	}
	maps.DeleteFunc(out, func(line int, _ bool) bool { return raw[line] })
	return out
}

var jsonType = regexp.MustCompile(`(?i)^application/json\s*(?:;|$)`)

// sender is the object a method is called on, as it is written.
func (s *pyShapes) sender(call int32, method string) string {
	name, _ := s.call(call)
	return strings.TrimSuffix(name, method)
}

// dumped reports text that json.dumps made, also when it is encoded.
func (s *pyShapes) dumped(i, fn int32, names map[string][]int32, seen map[string]bool) bool {
	switch s.kind(i) {
	case "call":
		if name, _ := s.call(i); name == "json.dumps" {
			return true
		}
		f := s.child(i, "function")
		return s.kind(f) == "attribute" && s.child(f, "attribute") >= 0 && s.str(s.child(f, "attribute")) == "encode" && s.dumped(s.child(f, "object"), fn, names, seen)
	case "identifier":
		if seen[s.str(i)] {
			return true // adds nothing of its own
		}
		seen[s.str(i)] = true
		set := 0
		for _, u := range names[s.str(i)] {
			p := s.nodes[u].Parent
			switch {
			case !s.in(u, fn) || s.kind(p) == "argument_list" || s.kind(p) == "attribute":
			case s.kind(p) == "assignment" && s.nodes[u].Field == "left" && s.kind(s.child(p, "right")) == "call" && s.dumped(s.child(p, "right"), fn, names, seen):
				set++
			default:
				return false
			}
		}
		return set > 0
	}
	return false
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
