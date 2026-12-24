package engine

import (
	"maps"
	"slices"
	"strings"
)

// A value declared as a number, a date or a UUID holds no text a sink could read
// as syntax, whatever it was read from (#1413). Only a declaration that states
// such a type counts, in a language that holds the value to it. In one function,
// a name is clean only when every binding of it is such a declaration: the same
// name may hold text in another block. What is looked up with such a value is
// followed as before.

// textlessTypes are the types, by simple name, in each language.
var textlessTypes = map[langKind]map[string]bool{
	langJava: wordSet("byte short int long float double boolean Byte Short Integer Long Float Double Boolean " +
		"BigDecimal BigInteger UUID LocalDate LocalTime LocalDateTime OffsetDateTime ZonedDateTime Instant Date"),
	langKotlin: wordSet("Byte Short Int Long UByte UShort UInt ULong Float Double Boolean " +
		"BigDecimal BigInteger UUID LocalDate LocalTime LocalDateTime OffsetDateTime ZonedDateTime Instant Date"),
	langCSharp: wordSet("sbyte byte short ushort int uint long ulong float double decimal bool " +
		"Int16 Int32 Int64 UInt16 UInt32 UInt64 Single Double Decimal Boolean Guid DateTime DateTimeOffset DateOnly TimeOnly TimeSpan"),
}

var goTextlessTypes = wordSet("int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 float32 float64 bool time.Time time.Duration uuid.UUID")

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// textless reports whether decl, a parameter or the left side of an assignment,
// declares a name with one of those types: `final long id`, `val id: Long?`.
func textless(lang langKind, decl string) (name string, ok bool) {
	decl = strings.TrimSpace(decl)
	var typ string
	switch lang {
	case langJava:
		_, decl = leadingAnnotations(decl)
		fields := strings.Fields(strings.TrimPrefix(decl, "final "))
		if len(fields) != 2 {
			return "", false
		}
		typ, name = fields[0], fields[1]
	case langCSharp:
		for strings.HasPrefix(decl, "[") {
			end := strings.IndexByte(decl, ']')
			if end < 0 {
				return "", false
			}
			decl = strings.TrimSpace(decl[end+1:])
		}
		fields := strings.Fields(decl)
		if len(fields) != 2 {
			return "", false
		}
		typ, name = fields[0], fields[1]
	case langKotlin:
		colon := topLevelColon(decl)
		if colon < 0 {
			return "", false
		}
		words := strings.Fields(decl[:colon])
		if len(words) == 0 {
			return "", false
		}
		typ, name = strings.TrimSpace(decl[colon+1:]), words[len(words)-1]
	default:
		return "", false
	}
	typ = strings.TrimSuffix(typ, "?")
	return name, textlessTypes[lang][typ[strings.LastIndexByte(typ, '.')+1:]]
}

// textlessParams are the parameters in slots, a header's parameters, that are
// declared with one of those types.
func textlessParams(lang langKind, slots []string) map[string]bool {
	names := map[string]bool{}
	for _, slot := range slots {
		if eq := topLevelAssignIndex(slot); eq >= 0 {
			slot = slot[:eq]
		}
		if name, ok := textless(lang, slot); ok {
			names[name] = true
		}
	}
	return names
}

// textlessBinding reports whether an assignment's line declares its target with
// one of those types: `long n = count(q)`.
func textlessBinding(lang langKind, code string) bool {
	if textlessTypes[lang] == nil {
		return false
	}
	left, _, _ := strings.Cut(code, "=")
	_, ok := textless(lang, left)
	return ok
}

// writesOut are calls that return their argument as text and look nothing up.
var writesOut = wordSet("String.valueOf String.format Long.toString Integer.toString Convert.ToString string.Format " +
	"fmt.Sprint fmt.Sprintf strconv.Itoa strconv.FormatInt")

// markTextless marks, on each call, the names that hold no text where the value
// itself is passed. A value looked up with one is followed as
// before: a record found by its number may hold any text.
func markTextless(u *unitDraft) {
	clean := map[string]bool{}
	for name := range u.textless {
		clean[name] = true
	}
	for i := range u.stmts {
		if u.stmts[i].textless {
			clean[u.stmts[i].assigns] = true
		}
	}
	for _, p := range u.params {
		if !u.textless[p] {
			delete(clean, p)
		}
	}
	for i := range u.stmts {
		if !u.stmts[i].textless {
			delete(clean, u.stmts[i].assigns)
		}
	}
	if len(clean) == 0 {
		return
	}
	for i := range u.stmts {
		for call, info := range u.stmts[i].sinkArgs {
			info.textless = passedItself(info, clean)
			u.stmts[i].sinkArgs[call] = info
		}
	}
}

// passedItself are the names among clean whose value a call receives, and not
// what another call makes of it.
func passedItself(info sinkArgDraft, clean map[string]bool) map[string]bool {
	itself, handedOn := map[string]bool{}, map[string]bool{}
	for _, arg := range slices.Concat(slices.Collect(maps.Values(info.keywordArgs)), info.positionalArgs, info.goArgs) {
		namesIn(arg, clean, itself, handedOn)
	}
	for name := range handedOn {
		delete(itself, name)
	}
	return itself
}

// namesIn adds each name of clean that arg holds to itself, or to handedOn if
// arg hands it to another call, whose result is then what arg holds.
func namesIn(arg string, clean, itself, handedOn map[string]bool) {
	var calls []bool // for each open parenthesis, whether it is such a call
	inside := 0      // how many of them are
	for i := 0; i < len(arg); i++ {
		switch c := arg[i]; {
		case c == '(':
			start := i
			for start > 0 && (isIdentByte(arg[start-1]) || arg[start-1] == '.') {
				start--
			}
			callee := arg[start:i]
			call := callee != "" && !writesOut[callee]
			calls = append(calls, call)
			if call {
				inside++
			}
		case c == ')' && len(calls) > 0:
			if calls[len(calls)-1] {
				inside--
			}
			calls = calls[:len(calls)-1]
		case isIdentByte(c):
			end := i
			for end < len(arg) && isIdentByte(arg[end]) {
				end++
			}
			if name := arg[i:end]; clean[name] {
				if inside > 0 {
					handedOn[name] = true
				} else {
					itself[name] = true
				}
			}
			i = end - 1
		}
	}
}
