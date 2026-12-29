package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A program that starts another hands its own environment on:
//
//	spawnSync('git', ['status'], { env: { ...process.env, CI: '1' } })
//
// That is no command, and the operator chose it (#1626), unlike a value of the command line. Of { ...process.env, A: req.body.a }
// nox knows only the first source, so this holds only for a file that reads nothing from a
// request, the network or the command line. Options in a variable are not looked into.

// jsPrograms are the calls that start a program and take options.
var jsPrograms = wordSet("child_process.exec child_process.execSync child_process.execFile child_process.execFileSync child_process.spawn child_process.spawnSync child_process.fork")

// fromElsewhere are the names by which a file gets a request, an answer or its arguments, in
// doubt too many.
var fromElsewhere = regexp.MustCompile(`\b(?:argv|parseArgs|prompt|prompts|req|request|ctx|event|nextUrl|searchParams|document|location|window|URLSearchParams|socket|WebSocket|net|tls|dgram|createServer|stdin|` +
	`fetch|axios|got|undici|superagent|https?|express|koa|Koa|fastify|Fastify|Hono|hapi|Hapi|Body|Query|Param|Headers)\b`)

// maxOptions is how much of the options of a program is read.
const maxOptions = 5000

// moduleElsewhere are the modules for it, those that read the command line or ask included,
// whatever the file calls what it gets from them, and process['argv'].
var moduleElsewhere = regexp.MustCompile(`['"](?:node:)?(?:argv|https?|http2|net|tls|dgram|readline|undici|got|ws|axios|node-fetch|cross-fetch|superagent|request|express|koa|fastify|hono|@hapi/hapi|socket\.io|` +
	`commander|yargs|yargs-parser|minimist|mri|arg|cac|sade|meow|optimist|getopts|command-line-args|clipanion|citty|docopt|caporal|vorpal|@oclif/core|@inquirer|inquirer|enquirer|prompts|prompt|prompt-sync|readline-sync|@clack/prompts)['"/]`)

// readsElsewhere reports whether a JavaScript file may read from a request, the network or the command line.
func readsElsewhere(lang lexctx.Lang, content []byte) bool {
	if lang != lexctx.LangJavaScript {
		return true
	}
	regions := lexctx.Classify(lang, content)
	return fromElsewhere.MatchString(blanked(content, regions, true)) || moduleElsewhere.MatchString(blanked(content, regions, false))
}

// ownEnvironment reports whether a value of the operator's own reaches the start of a program
// in the env of its options, written in the call, and nowhere else.
func (e *StructuralEngine) ownEnvironment(unit *taint.Unit, sink *taint.Sink, info taint.SinkArgInfo, name string, src taint.Source) bool {
	if unit.Elsewhere || unit.Language != "javascript" || !jsPrograms[sink.Call] || src.Kind != taint.SourceEnv {
		return false
	}
	found := false
	for slot, arg := range info.PositionalArgs {
		inline := name == inlineOperandName(slot)
		if !inline && (slot >= len(info.PositionalVars) || !slices.Contains(info.PositionalVars[slot], name)) {
			continue
		}
		if slot == 0 || len(arg) > maxOptions {
			return false
		}
		rest, ok := withoutEnv(arg)
		if !ok || slices.Contains(jsNames.FindAllString(rest, -1), name) {
			return false
		}
		if inline {
			e.walkInlineSources(unit.Language, rest, func(taint.Source, map[taint.VulnClass]bool) { ok = false })
		}
		if !ok {
			return false
		}
		found = true
	}
	return found
}

// withoutEnv returns an object without its first property env, if it has one.
func withoutEnv(object string) (string, bool) {
	object = strings.TrimSpace(object)
	if !strings.HasPrefix(object, "{") {
		return "", false
	}
	depth, start, rest := 0, 0, "" // start is where a property at the top begins
	for i := 0; i < len(object); i++ {
		switch object[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
		default:
			continue
		}
		if depth > 1 || depth == 1 && object[i] != ',' && i > 0 {
			continue
		}
		if rest == "" && envProperty.MatchString(object[start:i]) {
			rest = object[:start] + object[i:]
		}
		if depth == 0 {
			return rest, rest != "" && i == len(object)-1 // not { env: v }.env
		}
		start = i + 1
	}
	return "", false
}

var (
	envProperty = regexp.MustCompile(`^\s*env\s*(?::|$)`)
	jsNames     = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
)
