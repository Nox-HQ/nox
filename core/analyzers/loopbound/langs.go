package loopbound

import (
	"regexp"

	"github.com/nox-hq/nox/core/lexctx"
)

// langSpec is what one language reads from the request and loops over.
type langSpec struct {
	src    *regexp.Regexp // an expression that reads the request
	assign *regexp.Regexp // (name)(rhs)
	param  *regexp.Regexp // a numeric parameter bound from the request; first non-empty group is the name
	sinks  []*regexp.Regexp
	scope  *regexp.Regexp // a new function or route: a read before it is not this sink's
}

// v captures the bound: a name, PHP's $name included.
const v = `(\$?[A-Za-z_]\w*)`

// forLess is a C-style loop header whose condition is i < v or i <= v.
const forLess = `\bfor\s*\(?[^;{\n]*;\s*[^;{\n<]*<=?\s*` + v

func rx(ps ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(ps))
	for i, p := range ps {
		out[i] = regexp.MustCompile(p)
	}
	return out
}

var (
	jsSpec = &langSpec{
		scope: regexp.MustCompile(`(?m)\bfunction\b|\.\s*(?:get|post|put|patch|delete|all|route)\s*\(\s*['"` + "`" + `]|@(?:Get|Post|Put|Patch|Delete)\s*\(|^[ \t]*(?:public|private|protected|async)\s+(?:async\s+)?[A-Za-z_]\w*\s*\(`),
		src: regexp.MustCompile(`\breq(?:uest)?\s*\.\s*(?:query|body|params|headers)\b|\breq(?:uest)?\s*\.\s*(?:header|get|param)\s*\(|` +
			`searchParams\s*\.\s*get\s*\(|\bctx\s*\.\s*(?:query|params|request\s*\.\s*body)\b|\bc\s*\.\s*req\s*\.\s*(?:query|param|header)\s*\(|` +
			`\bformData\s*\.\s*get\s*\(|\bawait\s+req(?:uest)?\s*\.\s*json\s*\(`),
		assign: regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*([^;\n]+)`),
		param:  regexp.MustCompile(`@(?:Query|Param|Headers|Body)\s*\([^()]*\)\s*([A-Za-z_]\w*)\s*:\s*number\b`),
		sinks: rx(forLess, `\bwhile\s*\(\s*\w+\s*<=?\s*`+v,
			`\b(?:new\s+)?Array\s*\(\s*`+v+`\s*\)`, `\bArray\s*\.\s*from\s*\(\s*\{\s*length\s*:\s*`+v,
			`\.\s*repeat\s*\(\s*`+v+`\s*\)`, `\bBuffer\s*\.\s*alloc\w*\s*\(\s*`+v),
	}
	pySpec = &langSpec{
		scope:  regexp.MustCompile(`(?m)^[ \t]*(?:async[ \t]+)?def[ \t]|^[ \t]*@`),
		src:    regexp.MustCompile(`\brequest\s*\.\s*(?:args|form|GET|POST|query_params|values|headers|data|json)\b|\brequest\s*\.\s*get_json\s*\(`),
		assign: regexp.MustCompile(`(?m)^[ \t]*([A-Za-z_]\w*)\s*(?::[^=\n]+)?=\s*([^\n]+)`),
		sinks: rx(`\brange\s*\(\s*(?:[^,()]+,\s*)?`+v+`\s*[,)]`, `\]\s*\*\s*`+v,
			`\bwhile\s+\w+\s*<=?\s*`+v),
	}
	jvmSpec = &langSpec{
		scope:  regexp.MustCompile(`@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b|@(?:GET|POST|PUT|DELETE|Get|Post|Put|Delete)\b|\bfun\s+\w|\b(?:public|private|protected)\s+[^;{=()]*\(|\b(?:get|post|put|patch|delete|route)\s*\(\s*"`),
		src:    regexp.MustCompile(`\.\s*getParameter\s*\(|\brequest\s*\.\s*getHeader\s*\(|\bcall\s*\.\s*(?:parameters|request\s*\.\s*queryParameters)\b`),
		assign: regexp.MustCompile(`\b(?:int|long|short|Integer|Long|var|val)\s+([A-Za-z_]\w*)\s*(?::\s*\w+\??\s*)?=\s*([^;\n]+)`),
		param: regexp.MustCompile(`@(?:RequestParam|RequestHeader|PathVariable|QueryValue|QueryParam|HeaderParam|PathParam|Header)\b(?:\s*\([^()]*\))?\s*(?:final\s+)?(?:int|long|short|Integer|Long|Short)\s+([A-Za-z_]\w*)|` +
			`@(?:RequestParam|RequestHeader|PathVariable|QueryValue|QueryParam|HeaderParam|PathParam|Header)\b(?:\s*\([^()]*\))?\s*([A-Za-z_]\w*)\s*:\s*(?:Int|Long)\b`),
		sinks: rx(forLess, `\bwhile\s*\(\s*\w+\s*<=?\s*`+v,
			`\bnew\s+\w+\s*\[\s*`+v+`\s*\]`, `\b(?:Int|Long)Stream\s*\.\s*range(?:Closed)?\s*\(\s*[^,()]+,\s*`+v+`\s*\)`,
			`\bnCopies\s*\(\s*`+v, `\buntil\s+`+v, `\b\d+\s*\.\.\s*`+v, `\brepeat\s*\(\s*`+v+`\s*\)`),
	}
	goSpec = &langSpec{
		scope: regexp.MustCompile(`(?m)^func\s|\bfunc\s*\(\s*\w+\s+(?:http\.ResponseWriter|\*gin\.Context|echo\.Context|\*fiber\.Ctx)`),
		src: regexp.MustCompile(`\.\s*URL\s*\.\s*Query\s*\(\s*\)\s*\.\s*Get\s*\(|\b(?:r|req|request)\s*\.\s*(?:FormValue|PostFormValue)\s*\(|` +
			`\b(?:c|ctx|e)\s*\.\s*(?:Query|DefaultQuery|Param|QueryParam|FormValue|PostForm|GetHeader|Params)\s*\(|\b(?:r|req|request)\s*\.\s*Header\s*\.\s*Get\s*\(`),
		assign: regexp.MustCompile(`\b([A-Za-z_]\w*)\s*(?:,\s*\w+\s*)?:?=\s*([^\n]+)`),
		sinks: rx(`\bfor\s+\w+\s*:=\s*[^;{]+;\s*\w+\s*<=?\s*`+v,
			`\bmake\s*\(\s*\[\][^,()]+,\s*(?:\d+\s*,\s*)?`+v+`\s*\)`, `\bstrings\s*\.\s*Repeat\s*\([^,()]+,\s*`+v+`\s*\)`),
	}
	csSpec = &langSpec{
		scope:  regexp.MustCompile(`\[Http(?:Get|Post|Put|Patch|Delete)\b|\b(?:public|private|protected|internal)\s+[^;{=()]*\(`),
		src:    regexp.MustCompile(`\bRequest\s*\.\s*(?:Query|Form|Headers)\s*\[`),
		assign: regexp.MustCompile(`\b(?:int|long|short|var)\s+([A-Za-z_]\w*)\s*=\s*([^;\n]+)`),
		param:  regexp.MustCompile(`\[From(?:Query|Header|Route|Form)\b[^\]]*\]\s*(?:int|long|short|uint|ulong)\??\s+([A-Za-z_]\w*)`),
		sinks: rx(forLess, `\bwhile\s*\(\s*\w+\s*<=?\s*`+v,
			`\bEnumerable\s*\.\s*(?:Range|Repeat)\s*\([^,()]+,\s*`+v+`\s*\)`, `\bnew\s+\w+\s*\[\s*`+v+`\s*\]`),
	}
	phpSpec = &langSpec{
		scope:  regexp.MustCompile(`\bfunction\b`),
		src:    regexp.MustCompile(`\$_(?:GET|POST|REQUEST)\b|\$request\s*->\s*(?:input|query|get|header|post)\s*\(|\brequest\s*\(\s*\)\s*->\s*(?:input|query)\s*\(`),
		assign: regexp.MustCompile(`\$([A-Za-z_]\w*)\s*=\s*([^;\n]+)`),
		sinks: rx(forLess, `\bwhile\s*\(\s*\$\w+\s*<=?\s*`+v,
			`\bstr_repeat\s*\([^,()]+,\s*`+v+`\s*\)`, `\barray_fill\s*\(\s*\d+\s*,\s*`+v, `\brange\s*\(\s*\d+\s*,\s*`+v+`\s*\)`),
	}
	rbSpec = &langSpec{
		scope:  regexp.MustCompile(`(?m)^[ \t]*def[ \t]`),
		src:    regexp.MustCompile(`\bparams\s*\[|\bparams\s*\.\s*(?:fetch|require|permit)\b|\brequest\s*\.\s*headers\s*\[`),
		assign: regexp.MustCompile(`(?m)^[ \t]*([A-Za-z_]\w*)\s*=\s*([^\n]+)`),
		sinks: rx(`\b`+v+`\s*\.\s*(?:to_i\s*\.\s*)?times\b`, `\(\s*\d+\s*\.\.\.?\s*`+v,
			`\bArray\s*\.\s*new\s*\(\s*`+v),
	}
)

func specFor(lang lexctx.Lang) *langSpec {
	switch lang {
	case lexctx.LangJavaScript:
		return jsSpec
	case lexctx.LangPython:
		return pySpec
	case lexctx.LangJava, lexctx.LangKotlin:
		return jvmSpec
	case lexctx.LangGo:
		return goSpec
	case lexctx.LangCSharp:
		return csSpec
	case lexctx.LangPHP:
		return phpSpec
	case lexctx.LangRuby:
		return rbSpec
	}
	return nil
}
