package authz

import (
	"slices"
	"testing"
)

// nestedApp is a Spring Boot project with one controller mounted under a
// parent record: /matters/{matterId}/documents. The controller body starts on
// line 6.
func nestedApp(controller string) map[string]string {
	return map[string]string{
		"pom.xml": springSecurityPom,
		"src/main/java/app/DocumentController.java": siteSpringHead +
			"@RestController\n@RequestMapping(\"/matters/{matterId}/documents\")\npublic class DocumentController {\n" + controller + "}\n",
	}
}

const nestedCtl = "src/main/java/app/DocumentController.java"

// A handler that authorizes the parent record and then loads a child by the
// child's own id, never tying the child to that parent, lets any caller with
// access to one parent read every child: the parent check is a key to all of
// them. These are findings, unlike the Spring reader's other claims, which
// stay leads.
func TestSpringNestedRecordNotBoundToParent(t *testing.T) {
	const parentCheck = "    User user = currentUser.get();\n    Matter matter = matterAccess.assertCanAccess(matterId, user);\n"
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"the parent is checked, the child is loaded by its own id", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    return documentRepository.findById(docId).orElseThrow();\n  }\n"),
			[]string{nestedCtl + ":10"}},
		{"a redirect naming both ids relates nothing", nestedApp(
			"  @PostMapping(\"/{docId}/archive\")\n  public String archive(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    Document doc = documentRepository.findById(docId).orElseThrow();\n    doc.setArchived(true);\n    return \"redirect:/matters/\" + matterId + \"/documents/\" + docId;\n  }\n"),
			[]string{nestedCtl + ":10"}},
		{"the child forwarded to a service with the caller but not the parent", nestedApp(
			"  @PostMapping(\"/{docId}/approve\")\n  public void approve(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    Document doc = documentRepository.findById(docId).orElseThrow();\n    documentService.approve(doc, user);\n  }\n"),
			[]string{nestedCtl + ":10"}},
		{"the parent checked by a lookup that takes the caller", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n    Matter matter = matterService.getForUser(matterId, SecurityUtils.getUserId());\n" +
				"    return documentRepository.findById(docId).orElseThrow();\n  }\n"),
			[]string{nestedCtl + ":9"}},
		{"the caller as a parameter, handed to the parent lookup", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId, @AuthenticationPrincipal User me) {\n    Matter matter = matterService.getForUser(matterId, me);\n" +
				"    return documentRepository.findById(docId).orElseThrow();\n  }\n"),
			[]string{nestedCtl + ":9"}},
		{"a check that reads the caller itself", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n    matterAccess.requireMatterAccess(matterId);\n" +
				"    return documentRepository.findById(docId).orElseThrow();\n  }\n"),
			[]string{nestedCtl + ":9"}},
		{"the parent checked by the controller's own helper", nestedApp(
			"  @PostMapping(\"/{docId}/verify\")\n  public Document verify(@PathVariable Long matterId, @PathVariable Long docId, @AuthenticationPrincipal User user) {\n    requireBranchOfficer(matterId, user);\n" +
				"    Document doc = documentRepository.findById(docId).orElseThrow();\n    return documentService.verify(doc, user.getId());\n  }\n"),
			[]string{nestedCtl + ":9"}},
		{"a null guard on the child's id and the caller is no check", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    if (docId == null || user == null) throw new BadRequestException();\n    return documentRepository.findById(docId).orElseThrow();\n  }\n"),
			[]string{nestedCtl + ":11"}},
		{"a record built from the child's id and the caller is no check", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    AuditEntry entry = new AuditEntry(docId, user);\n    return documentRepository.findById(docId).orElseThrow();\n  }\n"),
			[]string{nestedCtl + ":11"}},
		{"a 403 on whether the child exists ties nothing", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public void touch(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    if (documentRepository.findById(docId).isEmpty()) throw new AccessDeniedException(\"no\");\n  }\n"),
			[]string{nestedCtl + ":10"}},
		{"a request-scoped object on the parent lookup only", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId, MerchantStore store) {\n    Matter matter = matterService.getForUser(matterId, SecurityUtils.getUserId(), store);\n" +
				"    return documentRepository.findById(docId).orElseThrow();\n  }\n"),
			[]string{nestedCtl + ":9"}},
		{"a 403 when the child is missing ties nothing", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    return documentRepository.findById(docId).orElseThrow(() -> new AccessDeniedException(\"no\"));\n  }\n"),
			[]string{nestedCtl + ":10"}},
		{"kotlin", map[string]string{
			"build.gradle.kts": "dependencies { implementation(\"org.springframework.boot:spring-boot-starter-security\") }\n",
			"src/main/kotlin/app/DocumentController.kt": "package app\nimport org.springframework.web.bind.annotation.*\n@RestController\n@RequestMapping(\"/matters/{matterId}/documents\")\n" +
				"class DocumentController(private val documents: DocumentRepository, private val access: MatterAccess) {\n" +
				"  @GetMapping(\"/{docId}\")\n  fun get(@PathVariable matterId: Long, @PathVariable docId: Long): Document {\n" +
				"    access.assertCanAccess(matterId, currentUser())\n    return documents.findById(docId).orElseThrow()\n  }\n}\n"},
			[]string{"src/main/kotlin/app/DocumentController.kt:9"}},

		// Counterexamples: the child is tied to the parent or to the caller.
		{"the child's parent compared with the parent id", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    Document doc = documentRepository.findById(docId).orElseThrow();\n    if (!doc.getMatterId().equals(matterId)) throw new NotFoundException();\n    return doc;\n  }\n"), nil},
		{"the child's parent compared with the parent record", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    Document doc = documentRepository.findById(docId).orElseThrow();\n    if (!doc.getMatter().getId().equals(matter.getId())) throw new NotFoundException();\n    return doc;\n  }\n"), nil},
		{"the lookup takes the parent id", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    return documentRepository.findByIdAndMatterId(docId, matterId).orElseThrow();\n  }\n"), nil},
		{"the lookup takes the parent record", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    return documentService.find(matter, docId);\n  }\n"), nil},
		{"a check on the child", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    Document doc = documentRepository.findById(docId).orElseThrow();\n    documentAccess.requireDocumentAccess(doc, user);\n    return doc;\n  }\n"), nil},
		{"one call receives the child and the parent", nestedApp(
			"  @PostMapping(\"/{docId}/file\")\n  public void file(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    Document doc = documentRepository.findById(docId).orElseThrow();\n    filingService.file(matter, doc, user);\n  }\n"), nil},
		{"the child compared with the caller", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    Document doc = documentRepository.findById(docId).orElseThrow();\n    if (!doc.getOwnerId().equals(user.getId())) throw new NotFoundException();\n    return doc;\n  }\n"), nil},
		{"the child handed to a service with the parent record", nestedApp(
			"  @PostMapping(\"/{docId}/approve\")\n  public void approve(@PathVariable Long matterId, @PathVariable Long docId) {\n    Matter matter = matterService.getForUser(matterId, SecurityUtils.getUserId());\n" +
				"    Document doc = documentRepository.findById(docId).orElseThrow();\n    documentService.approve(doc, matter);\n  }\n"), nil},
		{"the lookup takes the caller", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    return documentRepository.findByIdAndOwner(docId, user).orElseThrow();\n  }\n"), nil},
		{"the child's id checked before the load", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    documentAccess.requireDocumentAccess(docId, user);\n    return documentRepository.findById(docId).orElseThrow();\n  }\n"), nil},
		{"a 403 on the child", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    Document doc = documentRepository.findById(docId).orElseThrow();\n    if (!doc.isShared()) throw new AccessDeniedException(\"no\");\n    return doc;\n  }\n"), nil},
		{"a request-scoped object handed to the child lookup", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId, MerchantStore store) {\n" + parentCheck +
				"    return documentFacade.getById(docId, store);\n  }\n"), nil},
		{"the child looked up for the caller first", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    documentService.getForUser(docId, user);\n    return documentRepository.findById(docId).orElseThrow();\n  }\n"), nil},
		{"kotlin, the child compared with the parent on its own line", map[string]string{
			"build.gradle.kts": "dependencies { implementation(\"org.springframework.boot:spring-boot-starter-security\") }\n",
			"src/main/kotlin/app/DocumentController.kt": "package app\nimport org.springframework.web.bind.annotation.*\n@RestController\n@RequestMapping(\"/matters/{matterId}/documents\")\n" +
				"class DocumentController(private val documents: DocumentRepository, private val access: MatterAccess) {\n" +
				"  @GetMapping(\"/{docId}\")\n  fun get(@PathVariable matterId: Long, @PathVariable docId: Long): Document {\n" +
				"    access.assertCanAccess(matterId, currentUser())\n    val doc = documents.findById(docId).orElseThrow()\n    if (doc.matterId != matterId) throw NotFoundException()\n    return doc\n  }\n}\n"}, nil},
		{"a role annotation", nestedApp(
			"  @PreAuthorize(\"hasRole('ADMIN')\")\n  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n" + parentCheck +
				"    return documentRepository.findById(docId).orElseThrow();\n  }\n"), nil},
		{"the parent id is never checked", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Document get(@PathVariable Long matterId, @PathVariable Long docId) {\n    log.info(\"matter {}\", matterId);\n" +
				"    return documentRepository.findById(docId).orElseThrow();\n  }\n"), nil},
		{"the parent record itself is loaded", nestedApp(
			"  @GetMapping(\"/{docId}\")\n  public Matter get(@PathVariable Long matterId, @PathVariable Long docId) {\n    User user = currentUser.get();\n" +
				"    return matterRepository.findById(matterId).orElseThrow();\n  }\n"), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, fs := scanFiles(t, tc.files, RuleID)
			if got := idorLines(fs); !slices.Equal(got, tc.want) {
				t.Errorf("findings %q, want %q", got, tc.want)
			}
		})
	}
}
