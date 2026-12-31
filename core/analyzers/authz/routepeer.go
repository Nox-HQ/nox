package authz

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

// AUTHZ-003 over the route readers of every other language: Express and
// Fastify, NestJS, Next.js, Flask, FastAPI, Django, Rails, Laravel, Go and
// ASP.NET. The JVM readers are judged per handler in jvmpeer.go; here a route
// view's recorded authorization middleware (Route.Authz) is the evidence.
//
//	Among the routes one file registers, where most (a strict majority)
//	carry an authorization guard, a route that CHANGES data (POST, PUT,
//	PATCH or DELETE) with no guard is reachable by any caller the
//	application lets in.
//
// Why writes only, where the JVM reader reports reads too. Measured on
// RealVuln dev: in these frameworks a guard on the writes and none on the
// reads is how applications are built (any signed-in user may list the
// regions; only an admin may add one), so an unguarded read beside guarded
// writes was by design 25 times out of 25. An unguarded write beside guarded
// writes is the one the developer forgot. The same file is the grouping: a
// router or controller file is the unit a developer guards route by route.
//
// COUNTEREXAMPLES, as in jvmpeer.go: a route declared public, one whose path
// or handler names a sign-in, reset, token, callback or own-record flow, one
// whose handler reads the caller or checks access itself, one that proves the
// signature of its sender first (signature.go), and one whose handler could not
// be read or calls no data method.

var (
	// peerWriteMethods are the methods that change state.
	peerWriteMethods = map[string]bool{"POST": true, "PUT": true, "PATCH": true, "DELETE": true}
	// peerDataCallRe: a call that reads or changes records, on a receiver that
	// is not the request, the response or a utility.
	peerDataCallRe = regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\s*(?:\??\.|->|::)\s*(?i:find|select|query|get|create|insert|update|upsert|save|delete|destroy|remove|filter|exec|execute|run|add|set|put|patch|write|store|persist|commit)\w*!?\s*\(`)
	// peerNotDataRe: receivers whose calls are not data access.
	peerNotDataRe = regexp.MustCompile(`^(?i:req|request|res|response|reply|ctx|c|context|params|body|query|headers|json|object|array|math|console|logger|log|logging|this|self|cls|map|set|url|path|os|fs|re|str|string|date|datetime|time|crypto|hashlib|validator|schema|z|joi|yup|axios|fetch|http|api|client|router|app|cookies|form|serializer|errors?|w|rw|writer|ResponseWriter)$`)
	// peerCallerRe: the handler reads who the caller is, in any of the
	// languages whose routes reach here.
	peerCallerRe = regexp.MustCompile(`\b(?:req|request|ctx|c|authReq|authRequest)\s*\??\.\s*(?:user|userId|user_id|auth|currentUser|principal|identity|claims|session\s*\.\s*user(?:Id)?)\b|\b(?:user|me|current|caller|principal)\s*\.\s*(?:id|user_id|userId|pk|org\w*|tenant\w*|company\w*|account_?[iI]d)\b` +
		`|\bcurrent_user\b|\bg\s*\.\s*user\b|\bget_jwt_identity\s*\(|@CurrentUser\b|\bgetServerSession\s*\(|\bauth\s*\(\s*\)\s*->\s*(?:user|id)\b|\bAuth\s*::\s*(?:user|id)\b` +
		`|\bUser\s*\.\s*(?:FindFirst|Claims|Identity)\b|\bcurrent_account\b|\bres\s*\.\s*locals\s*\.\s*(?:user|auth)\b`)
	// peerCheckRe: the handler checks access, a role or a permission itself.
	peerCheckRe = regexp.MustCompile(`(?i)\b(?:require|check|assert|ensure|authorize|verify)_?\w*(?:role|permission|perm|access|owner|admin|scope|policy)\w*\s*\(` +
		`|\bhas_?(?:any_?)?(?:role|permission|perm|authority)\w*\s*\(|\bis_?admin\b|\bcan\s*\(|\.can\?|\bauthorize!?\s*[(\s]|\bGate\s*::|\babort_unless\s*\(` +
		`|\bstatus\s*\(\s*403\b|\bcode\s*\(\s*403\b|\babort\s*\(\s*403\b|\bForbidden\w*\b|\bPermissionDenied\b|\bAccessDenied\w*\b|HTTP_403`)
)

// peerRouteGaps reports an unguarded write among routes most of which carry
// an authorization guard, per registering file and reader.
func peerRouteGaps(views []routeView) []findings.Finding {
	type group struct {
		views   []routeView
		guarded int
		guards  map[string]int
	}
	groups := map[string]*group{}
	var keys []string
	for _, v := range views {
		r := v.route
		// JVM route views carry no Authz (jvmpeer.go judges those handlers), so
		// they never form a guarded majority here.
		if nonProductionPath(r.FilePath) {
			continue
		}
		key := r.FilePath + "\x00" + r.Reader
		g := groups[key]
		if g == nil {
			g = &group{guards: map[string]int{}}
			groups[key] = g
			keys = append(keys, key)
		}
		g.views = append(g.views, v)
		if r.Authz != "" {
			g.guarded++
			g.guards[r.Authz]++
		}
	}
	slices.Sort(keys)
	var out []findings.Finding
	for _, key := range keys {
		g := groups[key]
		if 2*g.guarded <= len(g.views) {
			continue
		}
		guard := jvmPeerCommon(g.guards)
		for _, v := range g.views {
			if !peerRouteReported(v) {
				continue
			}
			r := v.route
			out = append(out, findings.Finding{
				RuleID:     PeerGapRuleID,
				Severity:   findings.SeverityHigh,
				Confidence: findings.ConfidenceMedium,
				Message: fmt.Sprintf("%s %s changes data with no authorization guard, while %d of %d routes in this file carry one (%s): any caller the application lets in can make the change",
					r.Method, r.Path, g.guarded, len(g.views), guard),
				Location: findings.Location{FilePath: r.FilePath, StartLine: r.Line, EndLine: r.Line},
				Metadata: map[string]string{"cwe": "CWE-862", "framework": r.Reader, "siblings_guard": guard},
			})
		}
	}
	return out
}

// peerRouteReported reports whether one route of a mostly guarded file is a
// finding: an unguarded write that no counterexample silences.
func peerRouteReported(v routeView) bool {
	r := v.route
	if r.Authz != "" || !peerWriteMethods[strings.ToUpper(r.Method)] {
		return false
	}
	if v.declaredPublic || v.loopbackOnly || jvmPeerOpen([]string{r.Path}, r.HandlerFunc) {
		return false
	}
	// The handler's text is required, not that every callee was resolved
	// (known): an unresolved service does not change the claim. A reader that
	// keeps no handler text (Go, Rust, ASP.NET, a Laravel controller action)
	// resolves it on demand, with the functions it calls.
	body := v.handler
	if strings.TrimSpace(body) == "" && v.resolveCallees != nil {
		body, _ = v.resolveCallees()
	}
	text := body + "\n" + v.chain
	if peerCallerRe.MatchString(text) || peerCheckRe.MatchString(text) {
		return false
	}
	for _, sm := range peerDataCallRe.FindAllStringSubmatch(body, -1) {
		if !peerNotDataRe.MatchString(sm[1]) {
			return v.signed == nil || !v.signed()
		}
	}
	return false
}
