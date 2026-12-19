package authz

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

// AUTHZ-001 over Spring MVC/WebFlux controllers and JAX-RS resources, in Java
// and Kotlin: the package's proposition, judged on a handler's own text.
//
//	A handler that requires an authenticated caller passes an id the caller
//	supplies (a @PathVariable, @RequestParam, @PathParam, @QueryParam or
//	@FormParam, or an unannotated scalar Spring binds from the query) to a
//	data-access call, and nothing in the handler relates the record to the
//	caller.
//
// "Requires an authenticated caller": an annotation or parameter that
// authenticates (see jvm.go), or a project that authenticates every request
// (a Spring Security filter chain or starter, a request filter, Quarkus
// configuration). Spring Security's default is to authenticate any request
// its configuration does not exempt; the exemptions (requestMatchers) are not
// evaluated, so a route exempted there is a false positive a runtime test
// settles.
//
// "A data-access call": `receiver.method(...)` whose method name begins with
// a data verb (get, find, select, delete, update, ...) and whose arguments
// name the id, or a local assigned from an expression naming it.
//
// COUNTEREXAMPLES, each refuting the route, and filed in the reasoning
// ledger:
//
//   - an authorization annotation on the method or its class: @PreAuthorize
//     with any expression but isAuthenticated(), @Secured, @RolesAllowed,
//     Shiro's @RequiresPermissions and @RequiresRoles, Sa-Token's
//     @SaCheckPermission and @SaCheckRole, or any annotation named for
//     authorization, permissions, roles, privileges, access, a policy or a
//     decision. Annotations that only authenticate (@SaCheckLogin,
//     @RequiresAuthentication, @PreAuthorize("isAuthenticated()")) do not
//     refute;
//   - the caller in the handler: a parameter that carries it
//     (@AuthenticationPrincipal, @CurrentUser, a Principal or Authentication),
//     or a read of it (SecurityContextHolder, SecurityUtils, getUserId(),
//     getCurrentUser(), StpUtil.getLoginId(), an `actor` or `principal`), or
//     the caller's session or token forwarded to an API that decides. This
//     reader does not follow the caller into the service, so it cannot tell
//     a lookup scoped by the caller from one that is not, and assumes the
//     scoped one;
//   - a check: a call named for requiring or checking access, ownership, a
//     role or a permission (requireOrderAccess, checkOwner, hasRole,
//     adminOnly), an AccessDeniedException, a 403;
//   - a request-scoped object (a parameter the framework resolves, not one
//     the caller fills in: a store, a tenant, the request itself) handed to
//     the same call, which may scope the lookup;
//   - URL-level authorization in the controller's build module: a
//     FilterInvocationSecurityMetadataSource, an AuthorizationManager
//     implementation or an AccessDecisionManager/Voter decides, per URL,
//     which roles may call each route.
//
// Not read: a lookup keyed by a non-id name (slug, username, code), an id
// that reaches the data layer through a request body object, a check in a
// HandlerInterceptor or aspect, and a handler outside a test-free production
// path (demo, example and test directories, as everywhere in this package).

var (
	jvmIDParamAnnRe = regexp.MustCompile(`@(PathVariable|RequestParam|PathParam|QueryParam|FormParam)\b`)
	// jvmInputAnnRe: a parameter the caller fills in, other than a scalar id.
	jvmInputAnnRe = regexp.MustCompile(`@(?:RequestBody|RequestHeader|CookieValue|ModelAttribute|RequestPart|BeanParam|HeaderParam|MatrixParam|Valid|Validated)\b`)
	jvmAnyAnnRe   = regexp.MustCompile(`@[\w.]+(?:\s*\([^()]*(?:\([^()]*\)[^()]*)*\))?`)
	jvmScalarRe   = regexp.MustCompile(`^(?:java\.lang\.)?(?:Long|long|Integer|int|String|UUID|BigInteger|Short|short)(?:\[\])?\??$|^(?:List|Set|Collection|Array)<(?:Long|Integer|String|UUID|Int)>\??$`)
	jvmIDNameRe   = regexp.MustCompile(`^(?:id|ids|pk|uuid|guid)$|(?:Id|ID|Ids|IDs|_id|_ids|Uuid|UUID)$`)
	// jvmCallRe: `receiver.method(`.
	jvmCallRe = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*(?:\(\s*\))?\s*\.\s*([A-Za-z_]\w*)\s*\(`)
	// jvmDataVerbRe: a method that reads, changes or removes a record.
	jvmDataVerbRe = regexp.MustCompile(`^(?i:get|find|select|query|load|fetch|read|retrieve|lookup|delete|remove|del[A-Z_]|update|modify|edit|save|detail|download|export|cancel|close|approve|reject|audit|change|mark|reset|assign|transfer|pay|refund|enable|disable|lock|unlock|confirm)`)
	// jvmAuthnOnlyAnnRe: annotations that authenticate and decide nothing else.
	jvmAuthnOnlyAnnRe = regexp.MustCompile(`(?i)login|authenticat|^RequiresUser$|^RequiresGuest$`)
	// jvmAuthzAnnRe: an annotation named for an authorization decision.
	jvmAuthzAnnRe = regexp.MustCompile(`(?i)authoriz|permission|^perms?$|role|privilege|access|^secured$|^requires|^check|guard|decision|^acl|policy`)
	// jvmAuthnOnlyExprRe: a method-security expression that only authenticates.
	jvmAuthnOnlyExprRe = regexp.MustCompile(`^\s*"\s*(?:isAuthenticated|isFullyAuthenticated|isRememberMe)\s*\(\s*\)\s*"\s*$`)
	// jvmCallerReadRe: the handler reads, or forwards, who the caller is.
	jvmCallerReadRe = regexp.MustCompile(`\bSecurityContextHolder\b|\bReactiveSecurityContextHolder\b|\bgetUserPrincipal\s*\(|\bgetRemoteUser\s*\(|\bgetAuthentication\s*\(` +
		`|\bgetUserId\s*\(|\bgetLoginUser\w*\s*\(|\bgetLoginId\w*\s*\(|\bgetCurrent\w*(?:User|Member|Account|Customer|Principal|Actor|Employee|Tenant)\w*\s*\(|\bcurrentUser\b|\bcurrent(?:Member|Account)\b` +
		`|\bactor\b|\bprincipal\b|\bStpUtil\s*\.|\bSecurityUtils\s*\.|\bUserContext\s*\.|\bCurrentSession\s*\.|\bgetSession\s*\(|\bsessionUser\b`)
	// jvmCheckRe: the handler checks access, ownership, a role or a permission.
	jvmCheckRe = regexp.MustCompile(`\b(?:require|check|assert|ensure|verify|authorize|validate)\w*(?:Access|Permission|Owner|Owns|Ownership|Role|Auth\w*|Tenant|Member|Scope|Admin)\w*\s*\(` +
		`|\b(?:hasRole|hasAnyRole|hasPermission|hasAuthority|hasAnyAuthority|isAdmin|adminOnly|requireAdmin)\w*\s*\(|\bcan(?:Read|Write|Edit|View|Access|Delete|Update|Manage)\w*\s*\(` +
		`|\bAccessDeniedException\b|\bForbiddenException\b|\bHttpStatus\s*\.\s*FORBIDDEN\b|\bStatus\s*\.\s*FORBIDDEN\b|\bstatus\s*\(\s*403\b`)
	// jvmDynamicAuthzRe: authorization decided per URL, outside any controller.
	jvmDynamicAuthzRe = regexp.MustCompile(`\bimplements\s+[^{]*\b(?:FilterInvocationSecurityMetadataSource|AuthorizationManager\s*<|AccessDecisionVoter|AccessDecisionManager)\b|\bextends\s+(?:AbstractSecurityInterceptor|AbstractAccessDecisionManager)\b`)
	// jvmFrameworkParamRe: parameters the framework supplies that scope nothing.
	jvmFrameworkParamRe = regexp.MustCompile(`^(?:Model|ModelMap|RedirectAttributes|BindingResult|Errors|Locale|Pageable|Sort|MultipartFile|UriComponentsBuilder|HttpServletResponse|ServerHttpResponse|HttpHeaders|Language|SessionStatus)\b`)
	// jvmAssignRe: `Type name = expression;` or `name = expression;`.
	jvmAssignRe = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*([^;=][^;]*);`)
)

// jvmParam is one handler parameter.
type jvmParam struct {
	name, typ string
	anns      []string
	text      string
}

// jvmParseParams splits a parameter list (the text between the parentheses).
func jvmParseParams(code, sans string, open, end int) []jvmParam {
	var out []jvmParam
	for _, a := range splitArgs(code, open+1, end) {
		text := strings.TrimSpace(sans[a.start:a.end])
		if text == "" {
			continue
		}
		var anns []string
		for _, m := range jvmAnyAnnRe.FindAllString(text, -1) {
			name := strings.TrimPrefix(m, "@")
			if i := strings.IndexAny(name, " \t("); i >= 0 {
				name = name[:i]
			}
			if i := strings.LastIndexByte(name, '.'); i >= 0 {
				name = name[i+1:]
			}
			anns = append(anns, name)
		}
		rest := strings.TrimSpace(jvmAnyAnnRe.ReplaceAllString(text, " "))
		rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(rest, "final "), "val "))
		p := jvmParam{anns: anns, text: text}
		if i := strings.IndexByte(rest, ':'); i >= 0 { // Kotlin: name: Type
			p.name, p.typ = strings.TrimSpace(rest[:i]), strings.Join(strings.Fields(rest[i+1:]), "")
			if j := strings.IndexByte(p.typ, '='); j >= 0 {
				p.typ = p.typ[:j]
			}
		} else { // Java: Type name
			f := strings.Fields(rest)
			if len(f) < 2 {
				continue
			}
			p.name, p.typ = f[len(f)-1], strings.Join(f[:len(f)-1], "")
		}
		out = append(out, p)
	}
	return out
}

func (p jvmParam) has(names ...string) bool {
	for _, a := range p.anns {
		for _, n := range names {
			if a == n {
				return true
			}
		}
	}
	return false
}

// idSource is the label of a parameter that carries a caller-supplied id, or 0.
func (p jvmParam) idSource(reader string) label {
	if !jvmScalarRe.MatchString(p.typ) || !jvmIDNameRe.MatchString(p.name) {
		return 0
	}
	switch {
	case p.has("PathVariable", "PathParam"):
		return lIDPath
	case p.has("RequestParam", "QueryParam"):
		return lIDQuery
	case p.has("FormParam"):
		return lIDBody
	case len(p.anns) == 0 && reader == ReaderSpring:
		return lIDQuery // Spring binds an unannotated simple parameter from the query
	}
	return 0
}

// scopeObject: a parameter the framework resolves for the request, which a
// data call handed it may use to scope the lookup.
func (p jvmParam) scopeObject() bool {
	if jvmScalarRe.MatchString(p.typ) || jvmFrameworkParamRe.MatchString(p.typ) || jvmInputAnnRe.MatchString(p.text) || jvmIDParamAnnRe.MatchString(p.text) {
		return false
	}
	return p.typ != ""
}

// jvmAuthorizes reports the first annotation among decos that makes an
// authorization decision, as "@Name".
func jvmAuthorizes(f *jvmFile, decos []nestDecorator) string {
	for _, d := range decos {
		name := jvmAnnotationName(d)
		if jvmRoutingAnnotations[name] || jvmSpringVerbs[name] != "" || jvmJAXRSVerbs[name] != "" || jvmAuthnOnlyAnnRe.MatchString(name) {
			continue
		}
		if name == "PreAuthorize" || name == "PostAuthorize" {
			if d.hasArgs && jvmAuthnOnlyExprRe.MatchString(f.sans[d.args.start:d.args.end]) {
				continue
			}
		}
		if jvmAuthzAnnRe.MatchString(name) {
			return "@" + name
		}
	}
	return ""
}

// jvmOwnershipResult is AUTHZ-001 over the JVM readers. It holds leads only,
// whether or not AUTHZ-001 is enabled: a Spring handler's lookup usually sits
// behind a service whose scoping this reader cannot follow, and as findings
// the claim measured +10 TP against +404 FP on RealVuln dev (F3 44.2 -> 44.0).
type jvmOwnershipResult struct {
	leads    []Lead
	refuted  []pyRefutation
	findings []findings.Finding
}

// ownership judges every Spring and JAX-RS handler.
func (ix *jvmIndex) ownership() jvmOwnershipResult {
	var res jvmOwnershipResult
	dynamic := map[string]bool{}
	for _, f := range ix.files {
		if jvmDynamicAuthzRe.MatchString(f.code) {
			dynamic[ix.moduleRoot(f.path)] = true
		}
	}
	reported := map[string]bool{}
	for _, f := range ix.files {
		if (!f.spring && !f.jaxrs) || nonProductionPath(f.path) {
			continue
		}
		scope := ix.scopes[ix.projectRoot(f.path)]
		if ix.guardedByConfiguration(f.path) {
			scope = &jvmScope{guarded: true, apiPrefix: scopeAPIPrefix(scope)}
		}
		for _, c := range nestScan(f.code, 0, len(f.code)) {
			for _, h := range jvmOwnershipClass(f, c, scope) {
				key := fmt.Sprintf("%s:%d", f.path, h.line)
				if reported[key] {
					continue
				}
				if h.refutedBy == "" && dynamic[ix.moduleRoot(f.path)] {
					h.refutedBy = "authorization is decided per URL in this module (a security metadata source, authorization manager or access-decision voter)"
				}
				if h.refutedBy != "" {
					res.refuted = append(res.refuted, pyRefutation{f.path, h.line, h.refutedBy})
					continue
				}
				reported[key] = true
				if h.parent != "" {
					res.findings = append(res.findings, buildFinding(findingData{
						framework: h.framework, method: h.method, path: h.path, authn: h.authn, sink: h.sink,
						routeFile: f.path, routeLine: h.routeLine, handlerFile: f.path, line: h.line,
						function: h.function, parent: h.parent,
					}))
				}
				res.leads = append(res.leads, Lead{Method: h.method, Path: h.path, FilePath: f.path, Line: h.line, IDSource: idSources(h.sink.idFrom)})
			}
		}
	}
	return res
}

type jvmOwnershipHit struct {
	framework, method, path, authn, function string
	routeLine, line                          int
	sink                                     sinkHit
	refutedBy                                string
	// parent is the parent id a nested child lookup is never tied to (see
	// jvmnested.go); such a hit is a finding, not only a lead.
	parent string
}

// jvmController is one Spring or JAX-RS controller class: how its routes are
// read, its own path prefixes, what its annotations say about callers, and
// where its body ends.
type jvmController struct {
	reader, framework string
	prefixes          jvmPrefixes
	ev                jvmEvidence
	end               int
}

// jvmControllerOf reads c as a controller, or reports false when it is not
// one (or its paths cannot be read).
func jvmControllerOf(f *jvmFile, c nestMember, scope *jvmScope) (jvmController, bool) {
	if c.body < 0 || jvmClassRe.FindStringSubmatch(f.code[c.start:c.body]) == nil {
		return jvmController{}, false
	}
	end := matchClose(f.code, c.body)
	if end < 0 {
		return jvmController{}, false
	}
	var controller bool
	var mapping, path *nestDecorator
	ctl := jvmController{reader: ReaderSpring, framework: "spring", end: end}
	for i := range c.decos {
		switch jvmAnnotationName(c.decos[i]) {
		case "RestController", "Controller":
			controller = f.spring
		case "RequestMapping":
			mapping = &c.decos[i]
		case "Path":
			path = &c.decos[i]
		}
		jvmApplyAnnotation(f, c.decos[i], &ctl.ev)
	}
	switch {
	case controller:
		ctl.prefixes = springPrefixes(f, mapping)
	case path != nil && f.jaxrs:
		paths, ok := jvmPaths(f, *path)
		ctl.prefixes = withAPIPrefix(paths, scope)
		ctl.prefixes.ok = ok
		ctl.reader, ctl.framework = ReaderJAXRS, "jaxrs"
	default:
		return jvmController{}, false
	}
	return ctl, ctl.prefixes.ok
}

func jvmOwnershipClass(f *jvmFile, c nestMember, scope *jvmScope) []jvmOwnershipHit {
	ctl, ok := jvmControllerOf(f, c, scope)
	if !ok {
		return nil
	}
	reader, framework, prefixes, classEv, end := ctl.reader, ctl.framework, ctl.prefixes, ctl.ev, ctl.end
	classAuthz := jvmAuthorizes(f, c.decos)
	var out []jvmOwnershipHit
	for _, m := range nestScan(f.code, c.body+1, end) {
		verbs, own, ev := jvmMethodAnnotations(f, m, reader)
		if len(verbs) == 0 || !own.ok || m.body < 0 {
			continue
		}
		if !ev.any() {
			ev = classEv
		}
		if ev.public {
			continue
		}
		h, ok := jvmOwnershipMethod(f, m, reader, scope, ev)
		if !ok {
			continue
		}
		h.framework, h.method, h.routeLine = framework, verbs[0].method, lineAt(f.lineStarts, verbs[0].at)
		h.path = jvmJoin(prefixes.paths[0], own.paths[0])
		if h.refutedBy == "" {
			if a := jvmAuthorizes(f, m.decos); a != "" {
				h.refutedBy = "the handler carries an authorization annotation (" + a + ")"
			} else if classAuthz != "" {
				h.refutedBy = "the controller carries an authorization annotation (" + classAuthz + ")"
			}
		}
		out = append(out, h)
	}
	return out
}

// jvmOwnershipMethod reads one handler: its id parameters, the first data
// call they reach, and the counterexamples its own text shows. ok is false
// when there is no claim to make or refute.
func jvmOwnershipMethod(f *jvmFile, m nestMember, reader string, scope *jvmScope, ev jvmEvidence) (jvmOwnershipHit, bool) {
	rel := strings.IndexByte(f.code[m.start:m.body], '(')
	if rel < 0 {
		return jvmOwnershipHit{}, false
	}
	open := m.start + rel
	closeAt := matchClose(f.code, open)
	if closeAt < 0 || closeAt > m.body {
		return jvmOwnershipHit{}, false
	}
	params := jvmParseParams(f.code, f.sans, open, closeAt)
	ids := map[string]label{}
	var scopes []string
	callerParam := false
	for _, p := range params {
		if l := p.idSource(reader); l != 0 {
			ids[p.name] = l
		}
		if jvmPrincipalParamRe.MatchString(p.text) {
			callerParam = true
		} else if p.scopeObject() {
			scopes = append(scopes, p.name)
		}
	}
	if len(ids) == 0 {
		return jvmOwnershipHit{}, false
	}
	authn := ev.authn
	if authn == "" && scope != nil && scope.guarded {
		authn = "the application's security configuration, which authenticates every request it does not exempt"
	}
	bodyEnd := matchClose(f.code, m.body)
	if bodyEnd < 0 {
		return jvmOwnershipHit{}, false
	}
	body := f.code[m.body:bodyEnd]
	if authn == "" && !jvmCallerReadRe.MatchString(body) {
		return jvmOwnershipHit{}, false // AUTHN-001's question, not this one
	}
	if authn == "" {
		authn = inlineAuthLabel
	}
	paramIDs := make(map[string]label, len(ids))
	for k, v := range ids {
		paramIDs[k] = v
	}
	// A local assigned from an expression naming an id carries it.
	for _, a := range jvmAssignRe.FindAllStringSubmatch(body, -1) {
		for id, l := range ids {
			if hasWord(a[2], id) && ids[a[1]] == 0 {
				ids[a[1]] = l
			}
		}
	}
	h := jvmOwnershipHit{authn: authn, function: jvmMethodName(f.code[m.start:open])}
	found := false
	for _, loc := range jvmCallRe.FindAllStringSubmatchIndex(body, -1) {
		recv, name := body[loc[2]:loc[3]], body[loc[4]:loc[5]]
		if !jvmDataVerbRe.MatchString(name) {
			continue
		}
		argOpen := m.body + loc[1] - 1
		argEnd := matchClose(f.code, argOpen)
		if argEnd < 0 {
			continue
		}
		args := f.code[argOpen+1 : argEnd]
		var from label
		for id, l := range ids {
			if hasWord(args, id) {
				from |= l
			}
		}
		if from == 0 {
			continue
		}
		h.sink = sinkHit{off: m.body + loc[4], method: recv + "." + name, idFrom: from}
		h.line = lineAt(f.lineStarts, h.sink.off)
		for _, s := range scopes {
			if hasWord(args, s) {
				h.refutedBy = "a request-scoped object (" + s + ") is handed to the lookup, which may scope it"
			}
		}
		found = true
		break
	}
	if !found {
		return jvmOwnershipHit{}, false
	}
	if n, ok := jvmNestedChild(f, m.body, body, params, paramIDs); ok {
		h.sink, h.parent = n.sink, n.parent
		h.line = lineAt(f.lineStarts, n.sink.off)
		// The general sink's counterexamples were about another lookup; only
		// a request-scoped object handed to this one can scope it.
		h.refutedBy = jvmScopedLookup(f.code, n.sink.off, scopes)
		return h, true
	}
	switch {
	case h.refutedBy != "":
	case callerParam:
		h.refutedBy = "the handler takes the caller as a parameter"
	case jvmCallerReadRe.MatchString(f.sans[m.body:bodyEnd]):
		h.refutedBy = "the handler reads or forwards the caller, which this reader does not follow into the service"
	case jvmCheckRe.MatchString(body):
		h.refutedBy = "the handler checks access, ownership, a role or a permission"
	}
	return h, true
}

// jvmScopedLookup names the request-scoped object handed to the call whose
// name starts at off, or "".
func jvmScopedLookup(code string, off int, scopes []string) string {
	open := strings.IndexByte(code[off:], '(')
	if open < 0 {
		return ""
	}
	closeAt := matchClose(code, off+open)
	if closeAt < 0 {
		return ""
	}
	for _, s := range scopes {
		if hasWord(code[off+open+1:closeAt], s) {
			return "a request-scoped object (" + s + ") is handed to the lookup, which may scope it"
		}
	}
	return ""
}

// jvmMethodName is the last identifier before a signature's parenthesis.
func jvmMethodName(sig string) string {
	sig = strings.TrimRight(sig, " \t\n")
	i := len(sig)
	for i > 0 && (isIdentByte(sig[i-1])) {
		i--
	}
	return sig[i:]
}
