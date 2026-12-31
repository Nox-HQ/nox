package engine

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

var (
	shCaseVar   = regexp.MustCompile(`^\s*"?\$\{?([A-Za-z_]\w*)\}?"?\s*$`)
	shFixedHost = regexp.MustCompile(`^['"]?https?://[A-Za-z0-9.\-]+(?::\d+)?/`)
)

// shellHostAllowlists recognizes
//
//	case "$url" in
//	  https://raw.githubusercontent.com/*) ;;
//	  *) echo "bad host" >&2; exit 2 ;;
//	esac
//
// Every arm but the default must match only URLs on a literal host (the host
// is followed by '/', so `https://good.example*` — which also matches
// good.example.attacker.net — does not count), and the default arm must exit
// whenever it runs. The check counts to the end of the block it stands in (#1511).
// A script whose blocks don't match up has none.
func shellHostAllowlists(content []byte) []taint.HostAllowlist {
	r := shellReader{src: content, code: shellCode(content), line: 1, start: true, sure: true}
	if !r.read() || len(r.blocks) > 0 {
		return nil
	}
	return r.found
}

// shellCode is content with each comment as spaces and each byte of a string as an x.
func shellCode(content []byte) []byte {
	out := append([]byte(nil), content...)
	for _, r := range lexctx.Classify(lexctx.LangShell, content) {
		if r.Kind == lexctx.KindCode {
			continue
		}
		for i := r.Start; i < r.End; i++ {
			switch {
			case r.Kind == lexctx.KindString:
				out[i] = 'x'
			case out[i] != '\n':
				out[i] = ' '
			}
		}
	}
	return out
}

// shellBlock is one block that is open: its kind is the word that opened it, or a
// bracket: ( for commands, [ for the words of an array or a pattern.
type shellBlock struct {
	kind string
	sure bool // it runs whenever what is around it runs
	// arm is the block of the case whose default arm runs this one, or -1.
	arm int

	// Of a case.
	from              int // where its value, or the pattern, begins
	pattern, fallback bool
	name              string // the variable it looks at
	other             bool   // it has an arm for more than fixed hosts
	leaves            bool   // the default arm exits
}

// shellReader reads a script command by command.
type shellReader struct {
	src, code []byte
	pos, line int
	start     bool   // a command may begin here
	sure      bool   // the command runs whenever its block does
	command   string // its first word
	function  bool   // the header of a function was just read
	blocks    []shellBlock
	found     []taint.HostAllowlist
	open      []openCheck
}

// openCheck is a check whose block has not ended.
type openCheck struct{ index, depth int }

func (r *shellReader) read() bool {
	for r.pos < len(r.code) {
		c := r.code[r.pos]
		top := r.top()
		switch {
		case c == '\\':
			r.pos++
			if r.pos < len(r.code) && r.code[r.pos] == '\n' {
				r.line++
			}
			r.pos++
		case c == ' ' || c == '\t' || c == '\r':
			r.pos++
		case c == '\n':
			r.line++
			r.pos++
			// A line may end in && or |, and the command goes on.
			r.next(r.sure || r.command != "")
		case top != nil && top.kind == "[":
			r.pos++
			switch c {
			case '(':
				r.push("[")
			case ')':
				r.pop()
			}
		case top != nil && top.pattern && c != ')' && !r.at("esac"):
			// The pattern of an arm, to its bracket.
			if c == '(' && r.pos > top.from {
				return false
			}
			r.pos++
		case c == ')':
			r.pos++
			if top == nil {
				return false
			}
			if top.pattern {
				r.arm(top)
				continue
			}
			if top.kind != "(" {
				return false
			}
			r.pop()
		case c == '(':
			r.bracket()
		case c == ';' || c == '&' || c == '|':
			r.operator(c)
		case c == '`':
			r.pos++
			r.next(true)
		default:
			if !r.word() {
				return false
			}
		}
	}
	return true
}

func (r *shellReader) top() *shellBlock {
	if len(r.blocks) == 0 {
		return nil
	}
	return &r.blocks[len(r.blocks)-1]
}

// next begins a command.
func (r *shellReader) next(sure bool) { r.start, r.sure, r.command = true, sure, "" }

func (r *shellReader) push(kind string) {
	b := shellBlock{kind: kind, sure: r.sure && !r.function, arm: -1}
	if top := r.top(); top != nil && b.sure && kind == "{" {
		b.arm = top.arm
	}
	r.function = false
	r.blocks = append(r.blocks, b)
}

// pop ends the innermost block, and with it each check that stands in it.
func (r *shellReader) pop() {
	r.branch()
	last := len(r.blocks) - 1
	r.sure, r.blocks = r.blocks[last].sure, r.blocks[:last]
}

// branch ends the checks of the innermost block.
func (r *shellReader) branch() {
	for n := len(r.open) - 1; n >= 0 && r.open[n].depth >= len(r.blocks); n-- {
		r.found[r.open[n].index].Until = r.line
		r.open = r.open[:n]
	}
}

func (r *shellReader) at(word string) bool {
	end := r.pos + len(word)
	return r.pos == r.top().from && end <= len(r.code) && string(r.code[r.pos:end]) == word &&
		(end == len(r.code) || !isShellCommandByte(r.code[end]))
}

// bracket reads an opening bracket: of commands, of a function's header, or in a word.
func (r *shellReader) bracket() {
	before := byte(' ')
	if r.pos > 0 {
		before = r.code[r.pos-1]
	}
	r.pos++
	rest := r.code[r.pos:]
	blank := len(rest) - len(strings.TrimLeft(string(rest[:min(len(rest), 8)]), " \t")) - max(0, len(rest)-8)
	switch {
	case blank >= 0 && blank < len(rest) && rest[blank] == ')' && r.command != "":
		r.pos += blank + 1
		r.function = true
		r.next(r.sure)
	case before != '$' && before != '(' && !strings.ContainsRune(" \t\n;&|<>`!", rune(before)):
		r.push("[")
	default:
		r.push("(")
		r.next(true)
	}
}

// operator reads what stands between two commands.
func (r *shellReader) operator(c byte) {
	n := 1
	for r.pos+n < len(r.code) && n < 3 && strings.IndexByte(";&|", r.code[r.pos+n]) >= 0 {
		n++
	}
	op := string(r.code[r.pos : r.pos+n])
	redirect := c == '&' && (r.pos > 0 && strings.IndexByte("<>", r.code[r.pos-1]) >= 0 || r.pos+1 < len(r.code) && r.code[r.pos+1] == '>')
	r.pos += n
	top := r.top()
	switch {
	case redirect:
	case top != nil && top.kind == "case" && len(op) > 1 && c == ';':
		r.branch()
		r.patternNext(top)
	case op == "&&":
		// A message is no condition: echo "bad host" && exit 1.
		r.next(r.sure && (r.command == "echo" || r.command == "printf"))
	case op == ";":
		r.next(true)
	default:
		if op == "|" || op == "|&" || op == "&" {
			// The check just read ran in a shell of its own.
			if n := len(r.open) - 1; r.command == "esac" && n >= 0 && r.open[n].depth == len(r.blocks) {
				r.found = r.found[:r.open[n].index]
				r.open = r.open[:n]
			}
		}
		r.next(op == "&")
	}
}

func (r *shellReader) patternNext(b *shellBlock) {
	for r.pos < len(r.code) && strings.IndexByte(" \t\r\n", r.code[r.pos]) >= 0 {
		if r.code[r.pos] == '\n' {
			r.line++
		}
		r.pos++
	}
	b.pattern, b.fallback, b.from, b.arm = true, false, r.pos, -1
	r.next(true)
}

// arm reads the pattern that ends here.
func (r *shellReader) arm(b *shellBlock) {
	pattern := strings.TrimSpace(strings.TrimPrefix(string(r.src[b.from:r.pos-1]), "("))
	b.pattern = false
	if pattern == "*" {
		b.fallback, b.arm = true, len(r.blocks)-1
	} else {
		for _, one := range strings.Split(pattern, "|") {
			b.other = b.other || !shFixedHost.MatchString(strings.TrimSpace(one))
		}
	}
	r.next(true)
}

var shellEnds = map[string]string{"fi": "if", "done": "do", "}": "{", "esac": "case"}

// word reads one word, which may open or end a block.
func (r *shellReader) word() bool {
	from := r.pos
	for r.pos < len(r.code) && strings.IndexByte(" \t\r\n;&|()`\\", r.code[r.pos]) < 0 {
		r.pos++
	}
	w := string(r.code[from:r.pos])
	top := r.top()
	if top != nil && top.kind == "case" && top.name == "" && !top.pattern && top.from >= 0 && w == "in" {
		// The value of a case ends here.
		if m := shCaseVar.FindSubmatch(r.src[top.from:from]); m != nil {
			top.name = string(m[1])
		} else {
			top.name = "?"
		}
		r.patternNext(top)
		return true
	}
	if !r.start {
		return true
	}
	switch w {
	case "if", "{":
		r.push(w)
		r.next(true)
	case "while", "until", "for", "select":
		r.push("do")
		r.next(true)
	case "case":
		r.push(w)
		r.top().from = r.pos
		r.start = false
	case "then", "do", "!", "time":
		// What follows is a command still.
	case "else", "elif":
		if top == nil || top.kind != "if" {
			return false
		}
		r.branch()
		r.next(true)
	case "fi", "done", "}", "esac":
		if top == nil || top.kind != shellEnds[w] {
			return false
		}
		b := *top
		r.pop()
		if w == "esac" && b.sure && !b.other && b.leaves {
			r.open = append(r.open, openCheck{len(r.found), len(r.blocks)})
			r.found = append(r.found, taint.HostAllowlist{Line: r.line, Offset: taint.CheckAt(from), Var: b.name})
		}
		r.start, r.command = false, w
	case "function":
		for r.pos < len(r.code) && strings.IndexByte(" \t", r.code[r.pos]) >= 0 {
			r.pos++
		}
		for r.pos < len(r.code) && isShellCommandByte(r.code[r.pos]) {
			r.pos++
		}
		r.function, r.command = true, w
	case "exit", "return":
		if top != nil && top.arm >= 0 && r.sure {
			r.blocks[top.arm].leaves = true
		}
		r.start, r.command = false, w
	default:
		if name, _, ok := strings.Cut(w, "="); !ok || !isSimpleIdent(name) {
			r.start = false
		}
		r.command = w
	}
	return true
}
