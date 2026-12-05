package respleak

import (
	"regexp"

	"github.com/nox-hq/nox/core/lexctx"
)

// langSpec is what writes a response in one language. Patterns run on the key
// view (comments and non-key string bodies blanked); ctrl runs on the raw file.
type langSpec struct {
	// sinks write a response wherever they appear.
	sinks []*regexp.Regexp
	// handlerSinks write one only in a file that registers handlers (ctrl):
	// a returned object or map, a constructed view, a map being filled.
	handlerSinks []*regexp.Regexp
	ctrl         *regexp.Regexp
	// verifierReturn, outside handler files, is a `return {...}` read for
	// verifier keys only, when the object reads like a response body.
	verifierReturn []*regexp.Regexp
}

func res(ps ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(ps))
	for i, p := range ps {
		out[i] = regexp.MustCompile(p)
	}
	return out
}

var (
	jsSpec = &langSpec{
		sinks: res(
			`\btoJSON\s*\(\s*\)\s*(?::\s*\w+\s*)?\{\s*return\s*\{`,
			`\b(?:res|response|reply|ctx|c)\s*(?:\.\s*\w+\s*\([^()]*\)\s*)*\.\s*(?:json|send)\s*\(`,
			`\b(?:NextResponse|Response)\s*\.\s*json\s*\(`,
			`\bctx\s*\.\s*body\s*=\s*\{`,
		),
		handlerSinks:   res(`\breturn\s*\{`),
		ctrl:           regexp.MustCompile(`@Controller\s*\(|@(?:Get|Post|Put|Patch)\s*\(|\.(?:get|post|put|patch|delete)\s*\(\s*['"` + "`" + `]/|export\s+(?:async\s+)?function\s+(?:GET|POST)\b`),
		verifierReturn: res(`\breturn\s*\{`),
	}
	pySpec = &langSpec{
		sinks: res(
			`\bdef\s+(?:serialize|to_dict|to_json|as_dict|to_api|json)\s*\(\s*self[^)]*\)\s*(?:->[^:\n]+)?:\s*\n\s*return\s*\{`,
			`\bjsonify\s*\(`, `\bJsonResponse\s*\(`, `\bJSONResponse\s*\(`, `\bResponse\s*\(\s*\{`,
		),
		handlerSinks:   res(`\breturn\s*\{`),
		ctrl:           regexp.MustCompile(`@\w+\.(?:route|get|post|put|patch)\s*\(|@api_view|APIRouter\s*\(`),
		verifierReturn: res(`\breturn\s*\{`),
	}
	jvmSinks = res(
		`\bResponseEntity\s*\.\s*(?:ok|accepted)\s*\(`,
		`\bResponseEntity\b[^;\n]{0,160}?\.\s*body\s*\(`,
		`\bmodel\s*\.\s*addAttribute\s*\(`,
	)
	jvmHandlerSinks = res(
		`\breturn\s+(?:java\.util\.)?Map\s*\.\s*(?:of|ofEntries)\s*\(`,
		`\breturn\s+(?:mapOf|hashMapOf|mutableMapOf)\s*\(`,
		`\b(?:row|body|out|result|resp|response|data|payload|view|m|map|cfg|config|json)\s*\.\s*put\s*\(`,
		`\b(?:row|body|out|result|resp|response|data|payload|view|m|map|cfg|config|json)\s*\[\s*"[^"]*"\s*\]\s*=`,
		`\breturn\s+new\s+\w+\s*\(`,
	)
	jvmCtrl  = regexp.MustCompile(`@(?:Rest)?Controller\b|@(?:Get|Post|Put|Patch|Request)Mapping|@Path\s*\(|@(?:Get|Post)\s*\(`)
	javaSpec = &langSpec{sinks: jvmSinks, handlerSinks: jvmHandlerSinks, ctrl: jvmCtrl}
	goSpec   = &langSpec{sinks: res(
		`\.\s*(?:JSON|IndentedJSON|PureJSON)\s*\(`,
		`\bgin\s*\.\s*H\s*\{`,
		`\bfiber\s*\.\s*Map\s*\{`,
		`\bjson\s*\.\s*NewEncoder\s*\([^()]*\)\s*\.\s*Encode\s*\(`,
		`\b(?:write|respond|render|send)JSON\s*\(`,
	)}
	csSpec = &langSpec{sinks: res(
		`\b(?:Ok|Json|Created|CreatedAtAction|CreatedAtRoute|Accepted)\s*\(\s*new\b`,
		`\bnew\s+JsonResult\s*\(`,
	)}
	phpSpec = &langSpec{
		sinks: res(
			`\b(?:echo|return|print|exit|die)\s*\(?\s*json_encode\s*\(`,
			`->\s*json\s*\(`,
		),
		handlerSinks: res(`\breturn\s*\[`),
		ctrl:         regexp.MustCompile(`extends\s+\w*Controller\b|Route::(?:get|post|put|patch)\s*\(`),
	}
	rbSpec = &langSpec{sinks: res(`\brender\s*\(?\s*json:`)}
)

func specFor(lang lexctx.Lang) *langSpec {
	switch lang {
	case lexctx.LangJavaScript:
		return jsSpec
	case lexctx.LangPython:
		return pySpec
	case lexctx.LangJava, lexctx.LangKotlin:
		return javaSpec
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
