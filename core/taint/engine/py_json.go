package engine

import (
	"cmp"
	"context"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint"
	"github.com/nox-hq/nox/core/treesitter"
)

// No browser runs a script in an answer that is JSON and says so (#1564). That takes more
// than the call that writes it to see, so it is read from the syntax tree.

type pyShapes struct {
	src   []byte
	nodes []treesitter.Node
	kids  [][]int32
	line  func(uint32) int
	kinds map[string][]int32 // calls by kind
	known map[string]bool    // what meant has said about a name
	names map[string][]int32 // the uses of each name
	plain map[string]bool    // what noShell has said about a name
	// within is the function around each node, once function has been asked.
	within []int32
}

// attachPyShapes records on each unit the lines that write such an answer, and the lists
// that start a program (py_argv.go).
func attachPyShapes(units []taint.Unit, content []byte) {
	text := string(content)
	answers, lists := strings.Contains(text, "wfile.write"), strings.Contains(text, "subprocess") || writtenList.MatchString(text)
	if !answers && !lists {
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
	s := pyShapes{src: content, nodes: tree.Nodes, kids: make([][]int32, len(tree.Nodes)), kinds: map[string][]int32{}, line: func(at uint32) int { return seg.row(at) + 1 }}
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
		if n.Kind == "call" {
			s.kinds[n.Kind] = append(s.kinds[n.Kind], int32(i))
		}
		if n.Kind == "identifier" {
			names[s.str(int32(i))] = append(names[s.str(int32(i))], int32(i))
		}
	}
	if lists {
		s.attachArgv(units, at, names)
	}
	if !answers || !s.meant("json", names) {
		return
	}
	for i := range units {
		u := &units[i]
		fn, ok := at[u.Line]
		if u.FuncName == "" {
			fn, ok = 0, true
		}
		if ok {
			u.JSONAnswers = s.jsonAnswers(fn, names)
		}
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

// function is the function that node i stands in, 0 for none.
func (s *pyShapes) function(i int32) int32 {
	if s.within == nil { // a node stands behind its parent
		s.within = make([]int32, len(s.nodes))
		for n := 1; n < len(s.nodes); n++ {
			p := s.nodes[n].Parent
			if k := s.nodes[max(p, 0)].Kind; p > 0 && (k == "function_definition" || k == "lambda") {
				s.within[n] = p
			} else if p > 0 {
				s.within[n] = s.within[p]
			}
		}
	}
	return s.within[i]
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

// meant reports that name, or the module before its dot, is what everyone means by it:
// the file only calls it, or hands it on.
func (s *pyShapes) meant(name string, names map[string][]int32) bool {
	name, _, _ = strings.Cut(name, ".")
	if ok, seen := s.known[name]; seen {
		return ok
	}
	if s.known == nil {
		s.known = map[string]bool{}
	}
	s.known[name] = !slices.ContainsFunc(names[name], func(i int32) bool {
		n := s.nodes[i]
		switch p := s.kind(n.Parent); {
		case p == "call" && n.Field == "function", p == "attribute", p == "argument_list", p == "keyword_argument":
			return false
		case p == "dotted_name":
			return s.kind(s.nodes[n.Parent].Parent) != "import_statement"
		}
		return true
	})
	return s.known[name]
}

// jsonAnswers are the lines of fn that write a JSON answer. From where the function starts
// the answer to where it writes it, it sends the type once and first, and does nothing else
// that could send, change or end it:
//
//	self.send_response(200)
//	self.send_header("Content-Type", "application/json")
//	self.end_headers()
//	self.wfile.write(json.dumps(v).encode())
//
// Another answer before it has to leave the function. What a method called before the start
// does with the answer is not followed.
func (s *pyShapes) jsonAnswers(fn int32, names map[string][]int32) map[int]bool {
	var writes, sent []int32
	starts, places := map[int32][]int32{}, map[int32]int{} // by block, and their order
	var begun []int32
	raw := map[int]bool{} // lines with a write that is something else
	for _, i := range s.nodesIn(fn, "call") {
		name, args := s.call(i)
		if answered.MatchString(name) && s.function(i) == fn {
			sent = append(sent, i)
		}
		switch {
		case s.function(i) != fn:
		case name == "self.send_response" && s.kind(s.nodes[i].Parent) == "expression_statement":
			places[i], begun = len(begun), append(begun, i)
			starts[s.block(i)] = append(starts[s.block(i)], i)
		case name == "self.wfile.write" && len(args) == 1 && s.kind(s.nodes[i].Parent) == "expression_statement":
			writes = append(writes, i)
			continue
		}
		if f := s.child(i, "function"); strings.HasSuffix(s.str(max(f, 0)), "write") {
			raw[s.line(s.nodes[i].Start)] = true
		}
	}
	var out map[int]bool
	known := map[string]bool{} // by variable, whether json.dumps made its text
	left := maxDumpedLooks
	read := make([]*answer, len(begun))
	for _, w := range writes {
		_, args := s.call(w)
		seen, line := map[string]bool{}, s.line(s.nodes[w].Start)
		ok := s.dumped(args[0], fn, names, seen, known, &left)
		if ok {
			maps.Copy(known, seen) // each of them is one
			// The last one before it, in a block around it.
			at := -1
			for p := s.nodes[w].Parent; p >= 0; p = s.nodes[p].Parent {
				before, _ := slices.BinarySearch(starts[p], w)
				if before > 0 {
					at = max(at, places[starts[p][before-1]])
				}
			}
			ok = at >= 0
			if ok && read[at] == nil {
				read[at] = &answer{next: begun[at], typed: map[int32]uint32{}, sent: map[int32]uint32{}, broken: !s.isFirst(begun[at], fn, sent, &left)}
			}
			ok = ok && s.staysJSON(read[at], begun[at], w)
		}
		if !ok {
			raw[line] = true
			continue
		}
		if out == nil {
			out = map[int]bool{}
		}
		out[line] = true
	}
	maps.DeleteFunc(out, func(line int, _ bool) bool { return raw[line] })
	return out
}

// answered are the calls that send a part of an answer.
var answered = regexp.MustCompile(`^self\.(?:send_\w+|end_headers|flush_headers|wfile\.\w+)$`)

// plainStatus are the ways to write one status: 200, code, HTTPStatus.OK, 200 if ok else 400.
var plainStatus = map[string]bool{"integer": true, "identifier": true, "attribute": true, "conditional_expression": true, "call": true, "subscript": true}

// isFirst reports whether the answer that begins at start has a plain status and follows no
// other one: each call before it stands in another branch, or in a block that returns.
func (s *pyShapes) isFirst(start, fn int32, sent []int32, left *int) bool {
	// The text behind the status may hold a header, and *a may be more than one argument.
	if _, args := s.call(start); len(args) != 1 || !plainStatus[s.kind(args[0])] {
		return false
	}
	for p := s.nodes[start].Parent; p > fn; p = s.nodes[p].Parent {
		if k := s.kind(p); k == "for_statement" || k == "while_statement" {
			return false
		}
	}
	for _, c := range sent {
		if c >= start {
			break
		}
		for p, returns := c, false; ; {
			*left--
			if *left < 0 {
				return false
			}
			from := p
			p = s.nodes[p].Parent
			switch k := s.kind(p); {
			case s.nodes[p].End <= s.nodes[start].Start:
				if k == "block" {
					last := s.kids[p][len(s.kids[p])-1]
					returns = returns || s.kind(last) == "return_statement"
				}
				continue
			case k == "if_statement" && s.kind(from) != "call": // in two branches
			case returns && k != "try_statement": // what stands in finally runs all the same
			default:
				return false
			}
			break
		}
	}
	return true
}

// nodesIn are the nodes of a kind inside node i.
func (s *pyShapes) nodesIn(i int32, kind string) []int32 { return s.usesIn(s.kinds[kind], i) }

// usesIn are those of all that stand inside node i.
func (s *pyShapes) usesIn(all []int32, i int32) []int32 {
	from, _ := slices.BinarySearch(all, i)
	to, _ := slices.BinarySearchFunc(all, s.nodes[i].End, func(n int32, end uint32) int { return cmp.Compare(s.nodes[n].Start, end) })
	return all[from:max(from, to)]
}

// block is the block that holds the statement of a call.
func (s *pyShapes) block(call int32) int32 { return s.nodes[s.nodes[call].Parent].Parent }

var (
	// answers are what a handler may do with itself between the start of an answer and its text.
	answers = regexp.MustCompile(`^self\.(?:send_header|end_headers|flush_headers|wfile\.(?:write|flush)|path|command|client_address|headers(?:\.get)?|requestline)$`)
	// plain are the calls that touch no answer.
	plain = regexp.MustCompile(`^(?:str|len|int|bytes|json\.dumps|[\w.]+\.encode)$`)
)

// answer is one answer that a handler starts, read up to the node next.
type answer struct {
	next   int32
	broken bool             // something else happens to it
	ended  bool             // its headers are sent
	sent   map[int32]uint32 // the blocks in which its headers are sent, and from where on
	typed  map[int32]uint32 // the blocks in which it is said to be JSON, and from where on
}

// staysJSON reports whether the answer that begins at start is JSON by its type when the
// call at write writes its text.
func (s *pyShapes) staysJSON(a *answer, start, write int32) bool {
	end := s.nodes[write].Start
	for p := s.nodes[write].Parent; p > 0 && s.nodes[p].Start > s.nodes[start].Start; p = s.nodes[p].Parent {
		if k := s.kind(p); k == "for_statement" || k == "while_statement" {
			end = s.nodes[p].End // what stands below runs before the next text
		}
	}
	for ; int(a.next) < len(s.nodes) && s.nodes[a.next].Start < end && !a.broken; a.next++ {
		// Not the start itself.
		a.broken = s.nodes[a.next].Start >= s.nodes[start].End && !s.keepsJSON(a, a.next)
	}
	return !a.broken && s.saidIn(a.typed, write) && s.saidIn(a.sent, write)
}

// saidIn reports whether something is done before node i, in a block around it.
func (s *pyShapes) saidIn(done map[int32]uint32, i int32) bool {
	for p := s.nodes[i].Parent; p > 0; p = s.nodes[p].Parent {
		if from, ok := done[p]; ok && from < s.nodes[i].Start {
			return true
		}
	}
	from, ok := done[0]
	return ok && from < s.nodes[i].Start
}

// keepsJSON reads one node behind the start of an answer. False is anything that could
// make it another one.
func (s *pyShapes) keepsJSON(a *answer, i int32) bool {
	switch s.kind(i) {
	case "call":
		name, args := s.call(i)
		if f := s.child(i, "function"); s.kind(f) == "attribute" && s.kind(s.child(f, "object")) == "call" {
			name = "a." + s.str(s.child(f, "attribute")) // made of what another call returns
		}
		if !plain.MatchString(name) && !answers.MatchString(name) {
			return false
		}
		if !a.ended && (name == "self.flush_headers" || strings.HasPrefix(name, "self.wfile.")) {
			return false
		}
		if name == "self.send_header" && len(args) != 2 {
			return false
		}
		if name == "self.end_headers" {
			if _, ok := a.sent[s.block(i)]; !ok && s.kind(s.nodes[i].Parent) == "expression_statement" {
				a.sent[s.block(i)] = s.nodes[i].Start
			}
			a.ended = true
		}
		if name != "self.send_header" {
			return true
		}
		header, ok := s.literal(args[0])
		if !ok || strings.ContainsAny(header, "\\\r\n") {
			return false
		}
		if !strings.EqualFold(header, "content-type") {
			// A line break in a value ends the headers, or begins another type.
			value, ok := s.literal(args[1])
			return ok && !strings.ContainsAny(value, "\\\r\n") || lengthOf.MatchString(s.str(args[1]))
		}
		if value, ok := s.literal(args[1]); !ok || !jsonType.MatchString(value) {
			return false
		}
		if !a.ended && s.kind(s.nodes[i].Parent) == "expression_statement" {
			if _, ok := a.typed[s.block(i)]; !ok {
				a.typed[s.block(i)] = s.nodes[i].Start
			}
		}
	case "identifier":
		if s.str(i) != "self" {
			return true
		}
		p := s.nodes[i].Parent
		if s.kind(p) != "attribute" {
			return false // handed on, or set
		}
		if q := s.nodes[p].Parent; s.kind(q) == "attribute" {
			p = q
		}
		if k := s.kind(s.nodes[p].Parent); !answers.MatchString(s.str(p)) || k == "assignment" && s.nodes[p].Field == "left" {
			return false
		}
	}
	return true
}

// lengthOf is the usual Content-Length.
var lengthOf = regexp.MustCompile(`^str\(len\([\w.()]+\)\)$`)

var jsonType = regexp.MustCompile(`(?i)^application/json(?:\s*;\s*charset\s*=\s*[\w-]+)?$`)

// maxDumpedLooks is at how many uses of variables dumped looks in one function.
const maxDumpedLooks = 1_000_000

// dumped reports text that json.dumps made, also when it is encoded. seen are the variables
// on the way, taken to be one until something says otherwise; known has the answers so far.
func (s *pyShapes) dumped(i, fn int32, names map[string][]int32, seen, known map[string]bool, left *int) bool {
	switch s.kind(i) {
	case "call":
		if name, _ := s.call(i); name == "json.dumps" {
			return true
		}
		f := s.child(i, "function")
		return s.kind(f) == "attribute" && s.child(f, "attribute") >= 0 && s.str(s.child(f, "attribute")) == "encode" && s.dumped(s.child(f, "object"), fn, names, seen, known, left)
	case "identifier":
		if seen[s.str(i)] {
			return true // adds nothing of its own
		}
		if ok, told := known[s.str(i)]; told {
			return ok
		}
		seen[s.str(i)] = true
		set := 0
		for _, u := range s.usesIn(names[s.str(i)], fn) {
			*left--
			if *left < 0 {
				return false
			}
			p := s.nodes[u].Parent
			switch {
			case s.kind(p) == "argument_list" || s.kind(p) == "attribute":
			case s.kind(p) == "assignment" && s.nodes[u].Field == "left" && s.kind(s.child(p, "right")) == "call" && s.dumped(s.child(p, "right"), fn, names, seen, known, left):
				set++
			default:
				known[s.str(i)] = false
				return false
			}
		}
		if set == 0 {
			known[s.str(i)] = false
		}
		return set > 0
	}
	return false
}
