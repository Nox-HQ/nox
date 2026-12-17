package authz

import (
	"fmt"
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

const springSecurityPom = "<project><dependencies><dependency><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>\n"

// springApp is a Spring Boot project whose security starter authenticates
// every request, with one controller.
func springApp(controller string, extra ...string) map[string]string {
	files := map[string]string{
		"pom.xml": springSecurityPom,
		"src/main/java/app/OrderController.java": siteSpringHead +
			"@RestController\n@RequestMapping(\"/orders\")\npublic class OrderController {\n" + controller + "}\n",
	}
	for i := 0; i+1 < len(extra); i += 2 {
		files[extra[i]] = extra[i+1]
	}
	return files
}

// idorLines returns "file:line" for every AUTHZ-001 finding.
func idorLines(fs []findings.Finding) []string {
	var out []string
	for _, f := range fs {
		if f.RuleID == RuleID {
			out = append(out, fmt.Sprintf("%s:%d", f.Location.FilePath, f.Location.StartLine))
		}
	}
	slices.Sort(out)
	return out
}

// ownershipLeads lists the object-level authorization leads the last scan held.
func ownershipLeads(a *Analyzer) []string {
	var out []string
	for _, l := range a.Leads() {
		if l.RuleID == "" {
			out = append(out, fmt.Sprintf("%s:%d", l.FilePath, l.Line))
		}
	}
	slices.Sort(out)
	return out
}

// assertSpringLeads checks the Spring claim is held as leads, never findings:
// measured on RealVuln dev it cost F3 (+10 TP, +404 FP) as findings.
func assertSpringLeads(t *testing.T, a *Analyzer, fs []findings.Finding, want []string) {
	t.Helper()
	if got := idorLines(fs); len(got) != 0 {
		t.Errorf("Spring ownership reported as findings %q; it is a lead", got)
	}
	if got := ownershipLeads(a); !slices.Equal(got, want) {
		t.Errorf("leads %q, want %q", got, want)
	}
}

const ctl = "src/main/java/app/OrderController.java"

func TestSpringOwnershipClaims(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"path variable reaches a service lookup", springApp(
			"  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n"),
			[]string{ctl + ":8"}},
		{"request parameter ids reach a delete", springApp(
			"  @DeleteMapping\n  public void delete(@RequestParam(\"ids\") String ids) {\n    orderService.removeByIds(Arrays.asList(ids.split(\",\")));\n  }\n"),
			[]string{ctl + ":8"}},
		{"an unannotated scalar parameter is a request parameter", springApp(
			"  @PostMapping(\"/read\")\n  public void markRead(Long noticeId) {\n    noticeService.markRead(noticeId);\n  }\n"),
			[]string{ctl + ":8"}},
		{"an id copied into a local first", springApp(
			"  @GetMapping(\"/{orderId}\")\n  public Order get(@PathVariable(\"orderId\") Long orderId) {\n    Long key = orderId;\n    return orderMapper.selectByPrimaryKey(key);\n  }\n"),
			[]string{ctl + ":9"}},
		{"isAuthenticated() authenticates, it does not authorize", springApp(
			"  @PreAuthorize(\"isAuthenticated()\")\n  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n"),
			[]string{ctl + ":9"}},
		{"a login check is not an authorization check", springApp(
			"  @SaCheckLogin\n  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n"),
			[]string{ctl + ":9"}},
		{"a check named for login only authenticates", springApp(
			"  @CheckLogin\n  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n"),
			[]string{ctl + ":9"}},
		{"kotlin", map[string]string{
			"build.gradle.kts":                       "dependencies { implementation(\"org.springframework.boot:spring-boot-starter-security\") }\n",
			"src/main/kotlin/app/OrderController.kt": "package app\nimport org.springframework.web.bind.annotation.*\n@RestController\n@RequestMapping(\"/orders\")\nclass OrderController(private val orders: OrderRepository) {\n  @GetMapping(\"/{id}\")\n  fun get(@PathVariable id: Long): Order {\n    return orders.findById(id).orElseThrow()\n  }\n}\n"},
			[]string{"src/main/kotlin/app/OrderController.kt:8"}},
		{"jax-rs behind a request filter", map[string]string{
			"src/main/java/app/OrderResource.java": "package app;\nimport javax.ws.rs.*;\n@Path(\"/orders\")\npublic class OrderResource {\n  @GET\n  @Path(\"/{id}\")\n  public Order get(@PathParam(\"id\") Long id) {\n    return dao.find(id);\n  }\n}\n",
			"src/main/java/app/AuthFilter.java":    "package app;\nimport javax.ws.rs.container.*;\npublic class AuthFilter implements ContainerRequestFilter {\n  public void filter(ContainerRequestContext c) {}\n}\n"},
			[]string{"src/main/java/app/OrderResource.java:8"}},

		// Counterexamples: each removes the claim.
		{"a role check on the method", springApp(
			"  @PreAuthorize(\"hasRole('ADMIN')\")\n  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n"), nil},
		{"a permission annotation on the class", map[string]string{
			"pom.xml": springSecurityPom,
			ctl:       siteSpringHead + "@RestController\n@RequiresPermissions(\"order:read\")\npublic class OrderController {\n  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n}\n"}, nil},
		{"a custom decision annotation", springApp(
			"  @RequiresDecision(resource = \"orders\", action = \"read\")\n  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n"), nil},
		{"the caller as a parameter", springApp(
			"  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id, @AuthenticationPrincipal UserDetails me) {\n    return orderService.getForUser(id, me.getUsername());\n  }\n"), nil},
		{"the caller read in the handler", springApp(
			"  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    Long uid = SecurityUtils.getUserId();\n    return orderService.getForUser(id, uid);\n  }\n"), nil},
		{"an access check on the record", springApp(
			"  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    Order o = orderService.getById(id);\n    accessGuard.requireOrderAccess(o);\n    return o;\n  }\n"), nil},
		{"a 403", springApp(
			"  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    Order o = orderService.getById(id);\n    if (!o.isShared()) throw new AccessDeniedException(\"no\");\n    return o;\n  }\n"), nil},
		{"no authentication anywhere is AUTHN-001's question", map[string]string{
			ctl: siteSpringHead + "@RestController\npublic class OrderController {\n  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n}\n"}, nil},
		{"public on purpose", springApp(
			"  @PermitAll\n  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n"), nil},
		{"a key that is not an id", springApp(
			"  @GetMapping(\"/{slug}\")\n  public Order get(@PathVariable String slug) {\n    return orderService.findBySlug(slug);\n  }\n"), nil},
		{"an id that reaches no lookup", springApp(
			"  @GetMapping(\"/{id}\")\n  public String get(@PathVariable Long id) {\n    log.info(\"seen {}\", id);\n    return \"ok\";\n  }\n"), nil},
		{"an id handed to a call that is no lookup", springApp(
			"  @GetMapping(\"/{id}\")\n  public String get(@PathVariable Long id) {\n    return linkBuilder.build(id);\n  }\n"), nil},
		{"an id-named parameter that is no scalar id", springApp(
			"  @GetMapping(\"/status/{statusId}\")\n  public List<Order> list(@PathVariable OrderStatus statusId) {\n    return orderService.findByStatus(statusId);\n  }\n"), nil},
		{"a controller in an example directory", map[string]string{
			"pom.xml": springSecurityPom,
			"examples/src/main/java/app/OrderController.java": siteSpringHead + "@RestController\npublic class OrderController {\n  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n}\n"}, nil},
		{"authorization decided per URL in the module", springApp(
			"  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n",
			"src/main/java/app/DynamicSource.java", "package app;\npublic class DynamicSource implements FilterInvocationSecurityMetadataSource {\n}\n"), nil},
		{"a request-scoped object handed to the lookup", springApp(
			"  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id, MerchantStore store) {\n    return orderFacade.getById(id, store);\n  }\n"), nil},
		{"the caller's session forwarded to the API that decides", springApp(
			"  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return api.get(CurrentSession.token(), \"/api/orders/\" + id);\n  }\n"), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, fs := scanFiles(t, tc.files, RuleID)
			assertSpringLeads(t, a, fs, tc.want)
		})
	}
}

// A module's URL-level authorization does not reach another module.
func TestSpringDynamicAuthorizationIsPerModule(t *testing.T) {
	files := map[string]string{
		"pom.xml":       springSecurityPom,
		"admin/pom.xml": "<project/>\n",
		"admin/src/main/java/app/DynamicSource.java": "package app;\npublic class DynamicSource implements FilterInvocationSecurityMetadataSource {\n}\n",
		"portal/pom.xml": "<project/>\n",
		"portal/src/main/java/app/OrderController.java": siteSpringHead +
			"@RestController\npublic class OrderController {\n  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n}\n",
	}
	a, fs := scanFiles(t, files, RuleID)
	assertSpringLeads(t, a, fs, []string{"portal/src/main/java/app/OrderController.java:7"})
}

// With AUTHZ-001 disabled every reader's routes are leads, Spring's included.
func TestSpringOwnershipLeadsWhenDisabled(t *testing.T) {
	a, fs := scanFiles(t, springApp(
		"  @GetMapping(\"/{id}\")\n  public Order get(@PathVariable Long id) {\n    return orderService.getById(id);\n  }\n"))
	assertSpringLeads(t, a, fs, []string{ctl + ":8"})
}
