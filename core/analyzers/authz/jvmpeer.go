package authz

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

// AUTHZ-003 over Spring MVC/WebFlux controllers and JAX-RS resources, in Java
// and Kotlin: a handler missing the authorization its siblings carry.
//
//	In a controller where most handlers (and at least two) carry an
//	authorization annotation, a handler that carries none, and that reads or
//	changes data itself, is reachable by any caller the application lets in.
//
// The controller's own annotations are the evidence. A developer who puts
// @PreAuthorize("@ss.hasPermi('system:role:edit')") on the add, edit and
// remove handlers has stated that this controller's operations are
// restricted; a sibling with no annotation is the one they forgot, or the one
// they meant to open. The rule does not decide which. It reports the
// handler, names the annotation its siblings carry, and leaves the intent to
// a reviewer. The usual result in practice is a `queryById` or `list` next to
// guarded writes: a read of an admin record any signed-in user can make.
//
// "Most" is a strict majority of the controller's handlers, which with one
// handler left to report means at least two annotated. With half or fewer
// annotated, the annotations mark the exceptions, not the rule.
//
// COUNTEREXAMPLES, each silencing the handler:
//
//   - the controller carries an authorization annotation, which covers every
//     handler;
//   - the handler is declared public (@PermitAll, @Anonymous, a permitAll()
//     expression);
//   - its route or name is a sign-in, sign-out, registration, password reset,
//     token or callback flow, or the caller's own record (me, profile,
//     current), which are open or self-scoped by design;
//   - it reads the caller (SecurityUtils, getUserId(), a principal
//     parameter) or checks access itself, which this reader cannot follow;
//   - it calls no data method on a collaborator the controller holds (a
//     field or Kotlin property): a redirect, a view model filled in, a local
//     it built, or a call forwarded to another tier's API client, which
//     decides there.
//
// Not read: a Kotlin handler with an expression body (`fun get(id: Long) =
// …`), which is neither counted nor reported; URL-level rules in a security configuration (requestMatchers),
// an interceptor or aspect, and a check inside the service the handler calls.
// Each is a false positive a runtime request settles: call the handler as a
// signed-in user without the siblings' permission.

// PeerGapRuleID is AUTHZ-003.
const PeerGapRuleID = "AUTHZ-003"

var (
	// jvmPeerDataRe: a call that reads or changes records, on a receiver that
	// is not another tier's API client.
	jvmPeerDataRe = regexp.MustCompile(`\b([a-z]\w*)\s*\.\s*((?i:get|find|select|query|list|page|count|load|fetch|read|delete|remove|del|update|modify|edit|save|insert|add|create|export|import|upload|download|reset|assign|grant|revoke|change|audit|approve|reject|run|exec|start|stop|pause|resume|send|sync|clear|batch|handle|do|set|enable|disable|lock|unlock|transfer)\w*)\s*\(`)
	// jvmPeerClientRe: receivers that call another service, which decides.
	jvmPeerClientRe = regexp.MustCompile(`(?i)^(?:api|client|\w*client|rest\w*|http\w*|webclient|gateway|feign\w*)$`)
	// jvmPeerFieldRe: a collaborator the controller holds: a Java field with
	// an access modifier or an injection annotation, or a Kotlin property.
	jvmPeerFieldRe = regexp.MustCompile(`(?:\b(?:private|protected|public)\s+(?:static\s+)?(?:final\s+)?|@(?:Autowired|Resource|Inject)\s+(?:private\s+|protected\s+|final\s+)*)[\w.<>,?\[\] ]+?\s+([a-z]\w*)\s*[;=]|\b(?:val|var)\s+([a-z]\w*)\s*:`)
	// jvmPeerCallerRe: caller holders jvmCallerReadRe does not name.
	jvmPeerCallerRe = regexp.MustCompile(`\bCurrentUser\s*\.|\bUserHolder\s*\.|\bLoginHelper\s*\.`)
	// jvmPeerOpenWords: route and handler words naming a flow that is open or
	// scoped to the caller by design.
	jvmPeerOpenWords = map[string]bool{
		"login": true, "logout": true, "signin": true, "signout": true, "signup": true, "register": true,
		"captcha": true, "forgot": true, "reset": true, "password": true, "me": true, "current": true,
		"profile": true, "public": true, "health": true, "ping": true, "verify": true, "token": true,
		"refresh": true, "callback": true, "oauth": true, "sso": true, "invite": true, "activate": true,
		"anon": true, "anonymous": true, "guest": true, "self": true, "mine": true, "my": true, "template": true,
	}
	jvmPeerWordRe = regexp.MustCompile(`[A-Za-z][a-z0-9]*`)
)

// jvmPeerHandler is one handler of a controller, as AUTHZ-003 sees it.
type jvmPeerHandler struct {
	function, method, path string
	line                   int
	authz                  string // the authorization annotation it carries, or ""
	exempt                 bool   // a counterexample applies
}

// peerGaps reports every handler missing its siblings' authorization.
func (ix *jvmIndex) peerGaps() []findings.Finding {
	var out []findings.Finding
	for _, f := range ix.files {
		if (!f.spring && !f.jaxrs) || nonProductionPath(f.path) {
			continue
		}
		scope := ix.scopes[ix.projectRoot(f.path)]
		for _, c := range nestScan(f.code, 0, len(f.code)) {
			out = append(out, jvmPeerClass(f, c, scope)...)
		}
	}
	return out
}

func jvmPeerClass(f *jvmFile, c nestMember, scope *jvmScope) []findings.Finding {
	ctl, ok := jvmControllerOf(f, c, scope)
	if !ok || jvmAuthorizes(f, c.decos) != "" {
		return nil
	}
	fields := jvmPeerFields(f.code[c.start:ctl.end])
	var hs []jvmPeerHandler
	for _, m := range nestScan(f.code, c.body+1, ctl.end) {
		verbs, own, ev := jvmMethodAnnotations(f, m, ctl.reader)
		if len(verbs) == 0 || m.body < 0 {
			continue
		}
		h := jvmPeerHandler{method: verbs[0].method, line: lineAt(f.lineStarts, verbs[0].at), authz: jvmAuthorizes(f, m.decos)}
		h.path = "(a path this reader cannot read)"
		if own.ok && len(own.paths) > 0 && len(ctl.prefixes.paths) > 0 {
			h.path = jvmJoin(ctl.prefixes.paths[0], own.paths[0])
		}
		if rel := strings.IndexByte(f.code[m.start:m.body], '('); rel >= 0 {
			h.function = jvmMethodName(f.code[m.start : m.start+rel])
		}
		h.exempt = ev.public || jvmPeerOpen(own.paths, h.function) || jvmPeerExempt(f, m, fields)
		hs = append(hs, h)
	}
	counts := map[string]int{}
	guarded := 0
	for _, h := range hs {
		if h.authz != "" {
			guarded++
			counts[h.authz]++
		}
	}
	if 2*guarded <= len(hs) {
		return nil
	}
	ann := jvmPeerCommon(counts)
	var out []findings.Finding
	for _, h := range hs {
		if h.authz != "" || h.exempt {
			continue
		}
		out = append(out, findings.Finding{
			RuleID:     PeerGapRuleID,
			Severity:   findings.SeverityHigh,
			Confidence: findings.ConfidenceMedium,
			Message: fmt.Sprintf("%s (%s %s) carries no authorization annotation, while %d of %d handlers in its controller carry one (%s): any caller the application lets in can reach it",
				h.function, h.method, h.path, guarded, len(hs), ann),
			Location: findings.Location{FilePath: f.path, StartLine: h.line, EndLine: h.line},
			Metadata: map[string]string{"cwe": "CWE-862", "framework": ctl.framework, "function": h.function, "siblings_annotation": ann},
		})
	}
	return out
}

// jvmPeerOpen reports a route or handler name for a flow that is open or
// scoped to the caller by design.
func jvmPeerOpen(paths []string, function string) bool {
	for _, w := range jvmPeerWordRe.FindAllString(strings.Join(paths, " ")+" "+function, -1) {
		if jvmPeerOpenWords[strings.ToLower(w)] {
			return true
		}
	}
	return false
}

// jvmPeerFields names the collaborators a controller holds (its services,
// mappers, repositories).
func jvmPeerFields(class string) map[string]bool {
	out := map[string]bool{}
	for _, sm := range jvmPeerFieldRe.FindAllStringSubmatch(class, -1) {
		out[sm[1]+sm[2]] = true
	}
	return out
}

// jvmPeerExempt reports a handler that reads or takes the caller, checks
// access itself, or calls no data method on a collaborator the controller
// holds. A call on the view model, on a local it built or on another tier's
// API client is not the handler reading or changing data.
func jvmPeerExempt(f *jvmFile, m nestMember, fields map[string]bool) bool {
	// The controller's body closes, so a method body inside it does too.
	bodyEnd := matchClose(f.code, m.body)
	if jvmPrincipalParamRe.MatchString(f.sans[m.start:m.body]) || jvmCallerReadRe.MatchString(f.sans[m.body:bodyEnd]) || jvmPeerCallerRe.MatchString(f.sans[m.body:bodyEnd]) {
		return true
	}
	body := f.code[m.body:bodyEnd]
	if jvmCheckRe.MatchString(body) {
		return true
	}
	for _, sm := range jvmPeerDataRe.FindAllStringSubmatch(body, -1) {
		if fields[sm[1]] && !jvmPeerClientRe.MatchString(sm[1]) {
			return false
		}
	}
	return true
}

// jvmPeerCommon is the annotation most siblings carry; ties go to the first
// in name order, so the message is stable.
func jvmPeerCommon(counts map[string]int) string {
	names := make([]string, 0, len(counts))
	for n := range counts {
		names = append(names, n)
	}
	slices.Sort(names)
	best := ""
	for _, n := range names {
		if best == "" || counts[n] > counts[best] {
			best = n
		}
	}
	return best
}
