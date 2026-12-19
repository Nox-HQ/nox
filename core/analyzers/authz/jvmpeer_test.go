package authz

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

const peerCtl = "src/main/java/app/RoleController.java"

// peerApp is a Spring controller whose first handler (its mapping annotation
// on line 8, after its two fields) is the subject and whose remaining handlers are its siblings.
func peerApp(classAnns, subject string, siblings ...string) map[string]string {
	return map[string]string{
		"pom.xml": springSecurityPom,
		peerCtl: siteSpringHead + classAnns + "@RestController\n@RequestMapping(\"/system/role\")\npublic class RoleController {\n  private final RoleService roleService;\n  private final ApiClient api;\n" +
			subject + strings.Join(siblings, "") + "}\n",
	}
}

// guarded is a sibling handler carrying ann.
func guarded(ann, verb, path, call string) string {
	return "  " + ann + "\n  @" + verb + "Mapping(\"" + path + "\")\n  public Object h" + strings.NewReplacer("/", "", "{", "", "}", "").Replace(path) +
		"(@RequestBody Object body) {\n    return roleService." + call + "(body);\n  }\n"
}

func threeGuarded(ann string) []string {
	return []string{
		guarded(ann, "Post", "/add", "insertRole"),
		guarded(ann, "Put", "/edit", "updateRole"),
		guarded(ann, "Delete", "/remove", "deleteRole"),
	}
}

const (
	hasAuthority = "@PreAuthorize(\"@ss.hasPermi('system:role:edit')\")"
	unguardedGet = "  @GetMapping(\"/{roleId}\")\n  public Object getInfo(@PathVariable Long roleId) {\n    return roleService.selectRoleById(roleId);\n  }\n"
)

func peerLines(fs []findings.Finding) []string {
	var out []string
	for _, f := range fs {
		if f.RuleID == PeerGapRuleID {
			out = append(out, f.Location.FilePath+":"+itoa(f.Location.StartLine))
		}
	}
	slices.Sort(out)
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// A handler that skips the authorization annotation every other handler of
// its controller carries is reachable by any signed-in caller: the controller
// says these operations are restricted, and this one is not (CWE-862).
func TestHandlerMissingItsSiblingsAuthorization(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"Spring method security on every sibling", peerApp("", unguardedGet, threeGuarded(hasAuthority)...), []string{peerCtl + ":8"}},
		{"Shiro permissions on every sibling", peerApp("", unguardedGet, threeGuarded("@RequiresPermissions(\"system:role:edit\")")...), []string{peerCtl + ":8"}},
		{"Sa-Token permissions on every sibling", peerApp("", unguardedGet, threeGuarded("@SaCheckPermission(\"system:role:edit\")")...), []string{peerCtl + ":8"}},
		{"two of three siblings is still a majority", peerApp("", unguardedGet,
			guarded(hasAuthority, "Post", "/add", "insertRole"), guarded(hasAuthority, "Put", "/edit", "updateRole"),
		), []string{peerCtl + ":8"}},
		{"a list read through the service's page call", peerApp("",
			"  @GetMapping(\"/list\")\n  public Object list(Role role) {\n    return roleService.page(role);\n  }\n", threeGuarded(hasAuthority)...), []string{peerCtl + ":8"}},
		{"JAX-RS roles on every sibling", map[string]string{
			"pom.xml": springSecurityPom,
			"src/main/java/app/RoleResource.java": "package app;\nimport jakarta.ws.rs.*;\n@Path(\"/roles\")\npublic class RoleResource {\n  @Inject RoleService roleService;\n" +
				"  @DELETE\n  @Path(\"/{id}\")\n  public void remove(@PathParam(\"id\") Long id) {\n    roleService.deleteRole(id);\n  }\n" +
				"  @RolesAllowed(\"admin\")\n  @POST\n  public void add(Role r) {\n    roleService.insertRole(r);\n  }\n" +
				"  @RolesAllowed(\"admin\")\n  @PUT\n  public void edit(Role r) {\n    roleService.updateRole(r);\n  }\n}\n",
		}, []string{"src/main/java/app/RoleResource.java:6"}},
		{"a route named by a constant", peerApp("",
			"  @GetMapping(Routes.ROLE_INFO)\n  public Object getInfo(Long roleId) {\n    return roleService.selectRoleById(roleId);\n  }\n", threeGuarded(hasAuthority)...), []string{peerCtl + ":8"}},
		{"kotlin", map[string]string{
			"build.gradle.kts": "dependencies { implementation(\"org.springframework.boot:spring-boot-starter-security\") }\n",
			"src/main/kotlin/app/RoleController.kt": "package app\nimport org.springframework.web.bind.annotation.*\n@RestController\n@RequestMapping(\"/roles\")\nclass RoleController(private val roles: RoleService) {\n" +
				"  @DeleteMapping(\"/{id}\")\n  fun remove(@PathVariable id: Long) {\n    roles.deleteRole(id)\n  }\n" +
				"  @PreAuthorize(\"hasRole('ADMIN')\")\n  @PostMapping\n  fun add(@RequestBody r: Role) {\n    roles.insertRole(r)\n  }\n" +
				"  @PreAuthorize(\"hasRole('ADMIN')\")\n  @PutMapping\n  fun edit(@RequestBody r: Role) {\n    roles.updateRole(r)\n  }\n}\n",
		}, []string{"src/main/kotlin/app/RoleController.kt:6"}},

		// Counterexamples.
		{"only one sibling is annotated", peerApp("", unguardedGet,
			guarded(hasAuthority, "Post", "/add", "insertRole"), guarded("", "Put", "/edit", "updateRole"), guarded("", "Delete", "/remove", "deleteRole"),
		), nil},
		{"exactly half the handlers are annotated", peerApp("", unguardedGet,
			guarded(hasAuthority, "Post", "/add", "insertRole"), guarded(hasAuthority, "Put", "/edit", "updateRole"), guarded("", "Delete", "/remove", "deleteRole"),
		), nil},
		{"one annotated sibling is not a pattern", peerApp("", unguardedGet, guarded(hasAuthority, "Post", "/add", "insertRole")), nil},
		{"the controller itself is annotated", peerApp(hasAuthority+"\n", unguardedGet, threeGuarded(hasAuthority)...), nil},
		{"siblings that only authenticate", peerApp("", unguardedGet, threeGuarded("@PreAuthorize(\"isAuthenticated()\")")...), nil},
		{"the handler is declared public", peerApp("", "  @PermitAll\n"+unguardedGet, threeGuarded(hasAuthority)...), nil},
		{"a sign-in route", peerApp("",
			"  @PostMapping(\"/login\")\n  public Object login(@RequestBody Object body) {\n    return loginService.findUser(body);\n  }\n", threeGuarded(hasAuthority)...), nil},
		{"a route named for the caller's own record", peerApp("",
			"  @GetMapping(\"/profile\")\n  public Object profile(Long id) {\n    return roleService.selectRoleById(id);\n  }\n", threeGuarded(hasAuthority)...), nil},
		{"the handler reads the caller", peerApp("",
			"  @GetMapping(\"/{roleId}\")\n  public Object getInfo(@PathVariable Long roleId) {\n    return roleService.selectRoleById(roleId, SecurityUtils.getUserId());\n  }\n", threeGuarded(hasAuthority)...), nil},
		{"the handler takes the caller", peerApp("",
			"  @GetMapping(\"/{roleId}\")\n  public Object getInfo(@PathVariable Long roleId, @AuthenticationPrincipal User me) {\n    return roleService.selectRoleById(roleId);\n  }\n", threeGuarded(hasAuthority)...), nil},
		{"the handler checks a permission itself", peerApp("",
			"  @GetMapping(\"/{roleId}\")\n  public Object getInfo(@PathVariable Long roleId) {\n    permissionService.checkRolePermission(roleId);\n    return roleService.selectRoleById(roleId);\n  }\n", threeGuarded(hasAuthority)...), nil},
		{"the handler touches no data", peerApp("",
			"  @GetMapping(\"/\")\n  public String root() {\n    return \"redirect:/system/role/list\";\n  }\n", threeGuarded(hasAuthority)...), nil},
		{"the handler reads the caller through a holder", peerApp("",
			"  @GetMapping(\"/{roleId}\")\n  public Object getInfo(@PathVariable Long roleId) {\n    return roleService.selectRoleById(roleId, CurrentUser.get());\n  }\n", threeGuarded(hasAuthority)...), nil},
		{"the handler only fills the view model", peerApp("",
			"  @GetMapping(\"/{roleId}\")\n  public String getInfo(@PathVariable Long roleId, Model m) {\n    m.addAttribute(\"roleId\", roleId);\n    return \"role\";\n  }\n", threeGuarded(hasAuthority)...), nil},
		{"a data call on a local the handler built", peerApp("",
			"  @GetMapping(\"/list\")\n  public Object list() {\n    Page<Role> page = new Page<>();\n    page.setSize(10);\n    return page;\n  }\n", threeGuarded(hasAuthority)...), nil},
		{"the handler forwards to an API that decides", peerApp("",
			"  @GetMapping(\"/{roleId}\")\n  public Object getInfo(@PathVariable Long roleId, HttpSession s) {\n    return api.get(\"/internal/roles/\" + roleId, s);\n  }\n", threeGuarded(hasAuthority)...), nil},
		{"a controller in a demo directory", map[string]string{
			"pom.xml": springSecurityPom,
			"src/main/java/demo/RoleController.java": siteSpringHead + "@RestController\n@RequestMapping(\"/system/role\")\npublic class RoleController {\n  private final RoleService roleService;\n" +
				unguardedGet + strings.Join(threeGuarded(hasAuthority), "") + "}\n",
		}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, fs := scanFiles(t, tc.files)
			if got := peerLines(fs); !slices.Equal(got, tc.want) {
				t.Errorf("findings %q, want %q", got, tc.want)
			}
		})
	}
}

// The finding names what the siblings carry and how many carry it, so a
// reviewer can see the claim without opening the controller.
func TestPeerGapFindingNamesTheSiblingsAnnotation(t *testing.T) {
	_, fs := scanFiles(t, peerApp("", unguardedGet, threeGuarded(hasAuthority)...))
	var got *findings.Finding
	for i := range fs {
		if fs[i].RuleID == PeerGapRuleID {
			got = &fs[i]
		}
	}
	if got == nil {
		t.Fatal("no finding")
	}
	for _, want := range []string{"getInfo", "3 of 4", "@PreAuthorize"} {
		if !strings.Contains(got.Message, want) {
			t.Errorf("message %q does not name %q", got.Message, want)
		}
	}
	if got.Metadata["cwe"] != "CWE-862" {
		t.Errorf("cwe = %q, want CWE-862", got.Metadata["cwe"])
	}
}
