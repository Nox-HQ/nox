// Package remediate turns an assessment into a plan of changes, and a rerun of
// the checks into a report of what those changes did.
//
// It answers the question that follows every assessment -- "can you fix
// these?" -- in two halves. Plan says which fixes nox can prepare, which need a
// person's review, and which nox cannot make at all and what it would need to.
// Verify, after anything was changed, runs the checks that produced the
// findings again and reports, per change, whether the finding is gone.
//
// Nothing here applies a change. Applying runs package managers and writes
// files, so it stays in the CLI, where a human asked for it. This package only
// decides and checks, which is what lets the CLI, the MCP fix_plan tool and the
// LSP show one plan: a second planner would be a second answer to "what would
// nox do".
//
// It reuses core/assess for the issues (so plan item 3 is assessment issue 3)
// and core/fix for what can be applied.
package remediate

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/assess"
	"github.com/nox-hq/nox/core/catalog"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/fix"
	"github.com/nox-hq/nox/core/npmtree"
	"github.com/nox-hq/nox/core/pypipin"
	"github.com/nox-hq/nox/core/rules"
)

// Class says what a person has to do before a change happens.
type Class string

// The three classes.
const (
	// ClassSafe changes can be applied without a decision: a published fix on
	// the same major version, a pin that leaves the version alone.
	ClassSafe Class = "safe_to_apply"
	// ClassReview changes nox can prepare but a person should look at first,
	// because they can change behaviour nox cannot see.
	ClassReview Class = "needs_review"
	// ClassInfo issues nox cannot fix on its own. The item says what is missing.
	ClassInfo Class = "needs_information"
)

// Kind says what sort of change an item is.
type Kind string

// The kinds.
const (
	KindUpgrade       Kind = "upgrade"
	KindMajorUpgrade  Kind = "major_upgrade"
	KindActionsPin    Kind = "actions_pin"
	KindContentPatch  Kind = "content_patch"
	KindManualUpgrade Kind = "manual_upgrade"
	// KindHeldUpgrade is a fix for a transitive package that a parent's declared
	// version range keeps out of reach. nox fix apply cannot make it; the item
	// says which parent holds it and what entry would force it.
	KindHeldUpgrade Kind = "held_upgrade"
	KindNoFix       Kind = "no_fix"
	KindCode        Kind = "code"
)

// Item is one thing the assessment listed, and what can be done about it.
type Item struct {
	// N is the item's number in the assessment, so "item 3" names the same
	// issue in both.
	N     int   `json:"n"`
	Class Class `json:"class"`
	Kind  Kind  `json:"kind"`
	// Title says what the issue is and what resolves it.
	Title string `json:"title"`
	// Why says why the item has its class.
	Why string `json:"why,omitempty"`
	// Needs says exactly what is missing, for a needs_information item.
	Needs string `json:"needs,omitempty"`
	// Command is how a person applies the change by hand.
	Command  string            `json:"command,omitempty"`
	Severity findings.Severity `json:"severity"`
	// Findings is how many findings the item stands for.
	Findings int `json:"findings"`
	// Attention is set when the item needs attention now rather than being a
	// lower-priority observation (assess.NeedsAttention).
	Attention    bool     `json:"needs_attention"`
	Fingerprints []string `json:"fingerprints"`
	Rules        []string `json:"rules"`
	// Upgrade is the dependency move, for the upgrade kinds.
	Upgrade *fix.UpgradeAction `json:"upgrade,omitempty"`
	// Patches are the line edits, for a content patch.
	Patches []fix.Patch `json:"patches,omitempty"`
	// ParentUpgrades, for a held upgrade, are the releases of packages the
	// project lists that let it move. Named only when the plan was built with
	// a Registry.
	ParentUpgrades []npmtree.ParentUpgrade `json:"parent_upgrades,omitempty"`
}

// Actionable reports whether nox can prepare a change for the item.
func (it *Item) Actionable() bool { return it.Class != ClassInfo }

// Plan is everything the assessment showed, classified.
type Plan struct {
	Items        []Item `json:"items"`
	FindingCount int    `json:"finding_count"`
	Safe         int    `json:"safe_to_apply"`
	Review       int    `json:"needs_review"`
	Info         int    `json:"needs_information"`
	// Attention counts the items that need attention now (assess.NeedsAttention);
	// the rest are lower-priority observations. Every item stays in Items.
	Attention int `json:"needs_attention"`
}

// Annotation is what a plan says about one finding, for surfaces that show a
// finding on its own (an editor diagnostic) rather than the whole plan.
type Annotation struct {
	N       int    `json:"n"`
	Class   Class  `json:"class"`
	Kind    Kind   `json:"kind"`
	Text    string `json:"text"`
	Command string `json:"command,omitempty"`
}

// AnnotationFor finds the item a finding belongs to. The text is the item's own
// reason, so an editor and the CLI cannot tell different stories.
func (p Plan) AnnotationFor(fingerprint string) (Annotation, bool) {
	for i := range p.Items {
		it := &p.Items[i]
		for _, fp := range it.Fingerprints {
			if fp != fingerprint {
				continue
			}
			text := classHeadline[it.Class]
			if it.Why != "" {
				text += " " + it.Why
			}
			if it.Needs != "" {
				text += " Needed: " + it.Needs
			}
			return Annotation{N: it.N, Class: it.Class, Kind: it.Kind, Text: text, Command: it.Command}, true
		}
	}
	return Annotation{}, false
}

var classHeadline = map[Class]string{
	ClassSafe:   "nox can apply this fix as it is.",
	ClassReview: "nox can prepare this fix, but it needs your review.",
	ClassInfo:   "nox cannot fix this automatically.",
}

// Input is what a plan is built from.
type Input struct {
	// Findings are the active findings, as the assessment received them.
	Findings []findings.Finding
	// Rules resolves rule IDs for titles and remediation text. Nil uses the
	// built-in rules.
	Rules *rules.RuleSet
	// Root is the directory finding paths are relative to. Content patches are
	// computed against the files there; with no Root none are.
	Root string
	// Targets, when set, checks each upgrade target against the advisory
	// source (see fix.Checker). Nil plans from the findings alone.
	Targets fix.Checker
	// Registry, when set, is asked for the release history of the packages
	// that hold a transitive npm fix, so a held upgrade names the parent
	// release that frees it. Nil keeps the plan offline: the same findings and
	// the same files then give the same plan.
	Registry npmtree.Registry
	// Ctx bounds the Registry's requests; nil is context.Background().
	Ctx context.Context //nolint:containedctx // an input to one Build call
}

// BuiltinRules is the rule set of every built-in analyzer, for callers that
// hold findings but no scan result (findings.json read back from disk).
func BuiltinRules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	for _, r := range catalog.Rules() {
		rs.Add(r)
	}
	return rs
}

// Build classifies every issue the assessment would list. Deterministic: the
// same findings and the same files give the same plan.
func Build(in Input) Plan {
	if in.Rules == nil {
		in.Rules = BuiltinRules()
	}
	report := assess.Build(assess.Input{Findings: in.Findings, Rules: in.Rules, Targets: in.Targets})
	reader := newFileReader(in.Root)

	plan := Plan{FindingCount: report.FindingCount, Items: []Item{}}
	for i := range report.Issues {
		it := classify(&report.Issues[i], in, reader)
		it.N = i + 1
		if it.Attention {
			plan.Attention++
		}
		plan.Items = append(plan.Items, it)
	}
	if in.Registry != nil && in.Root != "" {
		ctx := in.Ctx
		if ctx == nil {
			ctx = context.Background()
		}
		nameParentUpgrades(ctx, &plan, in.Root, in.Registry)
	}
	for i := range plan.Items {
		it := &plan.Items[i]
		switch it.Class {
		case ClassSafe:
			plan.Safe++
		case ClassReview:
			plan.Review++
		default:
			plan.Info++
		}
	}
	return plan
}

func classify(is *assess.Issue, in Input, reader *fileReader) Item {
	it := Item{
		Title:        is.Summary,
		Severity:     is.Severity,
		Attention:    is.Attention,
		Findings:     is.Findings,
		Fingerprints: is.Fingerprints,
		Rules:        ruleIDs(in.Findings, is.Fingerprints),
	}
	switch is.Kind {
	case assess.KindUpgrade:
		classifyUpgrade(&it, is, in.Root)
	case assess.KindMajorUpgrade:
		classifyMajor(&it, is, in.Root)
	case assess.KindNoFix:
		classifyNoFix(&it, is)
	default:
		classifyCode(&it, is, in, reader)
	}
	return it
}

func classifyUpgrade(it *Item, is *assess.Issue, root string) {
	a := is.Upgrade
	it.Class, it.Kind, it.Upgrade, it.Command = ClassSafe, KindUpgrade, a, a.CommandIn(root)
	it.Why = "The fix is published and stays on the same major version (" + versionStep(a) +
		"), so it should not change how your code uses the package."
	if manualPyPI(it, a, root) {
		return
	}
	if transitiveNPM(root, a) && !holdTransitive(it, a, root, false) {
		it.Why += " It is not a package you list yourself; the packages that use it allow the fixed version, " +
			"so nox asks npm to move it within their ranges."
	}
}

// holdTransitive marks it held when a is a transitive npm upgrade that a
// parent's declared range keeps below the fix, and reports whether it did. It
// reports false, leaving it unchanged, for a package the project lists itself
// and for one every parent allows; the caller's own wording then stands.
//
// A transitive package moves only as far as every package that needs it
// allows, whatever the size of the step. Promising a move for one a parent pins
// is a plan apply cannot keep, so the lockfile decides: for a minor fix and a
// major one alike.
func holdTransitive(it *Item, a *fix.UpgradeAction, root string, major bool) bool {
	if !transitiveNPM(root, a) {
		return false
	}
	reach := npmtree.ReachAtOf(filepath.Join(root, filepath.Dir(a.Manifest)), a.Package, a.From, a.To)
	if reach.Movable() {
		return false
	}
	if !reach.Established {
		// nox cannot tell beforehand. The command is offered, as the finding
		// and apply offer it, for a person to look at first: apply reads the
		// lockfile back and reports a copy a parent kept below the fix.
		it.Class = ClassReview
		it.Why = uncertainReason(upgradePlan{pkg: a.Package, step: versionStep(a), to: a.To, major: major}, reach)
		return true
	}
	it.Class, it.Kind, it.Command = ClassReview, KindHeldUpgrade, ""
	it.Why = heldReason(upgradePlan{pkg: a.Package, step: versionStep(a), to: a.To, major: major}, reach)
	return true
}

// manualPyPI marks it manual when a is a Python fix nox does not make itself
// (a range, hashes, a lockfile: core/pypipin), and reports whether it did.
func manualPyPI(it *Item, a *fix.UpgradeAction, root string) bool {
	if a.Ecosystem != "pypi" || root == "" {
		return false
	}
	adv := pypipin.AdviceFor(filepath.Join(root, a.Manifest), a.Package, a.From, a.To)
	if adv.Command != "" {
		return false
	}
	it.Class, it.Kind, it.Command = ClassInfo, KindManualUpgrade, ""
	it.Needs = adv.Manual
	return true
}

// transitiveNPM reports whether an npm upgrade targets a package the project's
// package.json does not list. False when that cannot be read: nothing is
// claimed about a manifest nox did not see.
func transitiveNPM(root string, a *fix.UpgradeAction) bool {
	if root == "" || a.Ecosystem != "npm" {
		return false
	}
	return npmtree.Transitive(filepath.Join(root, filepath.Dir(a.Manifest)), a.Package)
}

func classifyMajor(it *Item, is *assess.Issue, root string) {
	a := is.Upgrade
	it.Class, it.Kind, it.Upgrade, it.Command = ClassReview, KindMajorUpgrade, a, a.CommandIn(root)
	it.Title = strings.TrimSuffix(it.Title, assess.MajorNote)
	if manualPyPI(it, a, root) || holdTransitive(it, a, root, true) {
		return
	}
	it.Why = "The fix is a new major version (" + versionStep(a) +
		"). A major release is allowed to break code that uses the package, so check its release notes and run your tests."
}

func versionStep(a *fix.UpgradeAction) string {
	from := a.From
	if from == "" {
		from = "installed"
	}
	return from + " -> " + fix.SpelledLike(a.From, a.To)
}

func classifyNoFix(it *Item, is *assess.Issue) {
	pkg := strings.TrimSpace(is.Package + " " + is.Version)
	if pkg == "" {
		pkg = "this package"
	}
	if is.FixedIn != "" {
		it.Class, it.Kind = ClassInfo, KindManualUpgrade
		if _, ok := fix.SupportedEcosystem(is.Ecosystem); !ok {
			it.Needs = "You to upgrade " + pkg + " to " + is.FixedIn + " or later by hand: nox fix does not drive " +
				ecosystemName(is.Ecosystem) + " (it does not edit build files). Change the version in your build file, " +
				"then re-run nox scan to confirm."
			return
		}
		it.Needs = "A version nox can move forward to. " + is.FixedIn + " fixes it, but nox could not establish that it is " +
			"newer than the installed " + pkg + " (the installed version is unknown or not comparable). Check the version your lockfile " +
			"resolves, upgrade with your package manager, and re-run nox scan."
		return
	}
	it.Class, it.Kind = ClassInfo, KindNoFix
	it.Needs = "A fixed version of " + pkg + ", and none has been published, so there is nothing to upgrade to. " +
		"Choose one: apply a workaround from the advisory, replace the package, or record the accepted risk as a reviewed " +
		"waiver (nox vex init). Re-run nox scan when a fix is published."
}

// ecosystemName says an ecosystem in words, "this ecosystem" when the finding
// did not name one.
func ecosystemName(eco string) string {
	switch eco {
	case "maven":
		return "Maven"
	case "gradle":
		return "Gradle"
	case "":
		return "this ecosystem"
	}
	return eco
}

func classifyCode(it *Item, is *assess.Issue, in Input, reader *fileReader) {
	switch {
	case fix.ActionsPinRules[is.RuleID]:
		it.Class, it.Kind = ClassSafe, KindActionsPin
		it.Command = "nox fix apply"
		it.Why = "Pins each GitHub Action to the commit its tag points at, on the same major version, so the " +
			"workflow runs the same code but a moved tag can no longer change it. Looking the commits up reaches GitHub; a GITHUB_TOKEN avoids its anonymous rate limit."
	case hasContentFix(is.RuleID):
		classifyPatch(it, is, in, reader)
	default:
		it.Class, it.Kind = ClassInfo, KindCode
		it.Needs = needsFor(is, in.Rules)
	}
}

func hasContentFix(rule string) bool { _, ok := fix.ContentFixes[rule]; return ok }

func classifyPatch(it *Item, is *assess.Issue, in Input, reader *fileReader) {
	byFP := map[string]*findings.Finding{}
	for i := range in.Findings {
		byFP[in.Findings[i].Fingerprint] = &in.Findings[i]
	}
	var reviews []string
	for _, fp := range is.Fingerprints {
		f := byFP[fp]
		if f == nil {
			continue
		}
		lines, ok := reader.lines(f.Location.FilePath)
		if !ok {
			continue
		}
		if p, ok := fix.PlanPatch(f, lines); ok {
			it.Patches = append(it.Patches, p)
			if p.Review != "" {
				reviews = appendUnique(reviews, p.Review)
			}
		}
	}
	sort.SliceStable(it.Patches, func(i, j int) bool {
		a, b := it.Patches[i], it.Patches[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	it.Kind = KindContentPatch
	it.Command = "nox fix apply --include-review"
	if reader.root == "" {
		// No files to read (an adapter holding findings only): the class still
		// follows from the rule, and the lines are computed when it is applied.
		if r := fix.ContentFixes[is.RuleID].Review; r != "" {
			reviews = append(reviews, r)
		}
	}
	switch {
	case len(it.Patches) == 0 && reader.root != "":
		it.Class, it.Kind, it.Command = ClassInfo, KindCode, ""
		it.Needs = "A fresh scan: the lines this fix would change are not there any more (already changed, or the " +
			"files moved since findings.json was written). Run nox scan again and plan from the new findings."
	case len(reviews) == 0:
		it.Class = ClassSafe
		it.Command = "nox fix apply"
		it.Why = "A one-line change to a single setting, with one correct value. It changes what the pipeline reports, not what is deployed."
	default:
		it.Class = ClassReview
		it.Why = "A one-line change to a single setting, but it changes how your deployed system behaves: " +
			strings.Join(reviews, "; ") + "."
	}
}

// needsFor says what a person has to supply for an issue nox has no
// deterministic fix for. It never says "unknown", and it never gives the same
// sentence to unrelated rules: every answer names the specific thing nox is
// missing and how to supply it. The order is the most specific source first: a
// rule's own entry, the taint class, then the rule family's missing piece
// joined to the rule's remediation guidance.
func needsFor(is *assess.Issue, rs *rules.RuleSet) string {
	if is.ValueClass == findings.ValueClassPublishedExample {
		return needsPublishedExample
	}
	if n, ok := needsByRule[is.RuleID]; ok {
		return n
	}
	if n, ok := needsByClass[is.VulnClass]; ok {
		return n
	}
	family := catalog.Family(is.RuleID).Key
	missing := needsByFamily[family]
	if missing == "" {
		missing = "Whether this is deliberate: the code alone does not say, and nox does not guess intent."
	}
	if rs != nil {
		if r, ok := rs.ByID(is.RuleID); ok {
			if family == "secrets" && r.Severity == findings.SeverityInfo {
				missing = needsNoCredential
			}
			if guidance := strings.TrimSpace(r.Remediation); guidance != "" {
				return missing + " To supply it: " + guidance
			}
		}
	}
	return missing + " To supply it: open the flagged location and run nox explain " + is.RuleID +
		" for what the rule looks for."
}

// needsNoCredential is what nox is missing for a rule in the secrets family
// that reports something other than a credential: a resource identifier, a
// public key. Every such rule is declared at info severity. The family's own
// sentence tells the reader to treat the value as compromised and rotate it,
// which is work that does not exist when nothing secret was exposed.
const needsNoCredential = "A decision about whether this value belongs in the file. " +
	"It is not a credential, so nothing was exposed and there is nothing to rotate."

// needsPublishedExample is what nox is missing for a value its vendor prints in
// documentation. The rule that matched is a credential rule, and its guidance
// (rotate, treat as compromised) describes a leak that did not happen.
const needsPublishedExample = "A decision about whether the example stays in the file. " +
	"The vendor publishes this value in its documentation and it authenticates nothing, " +
	"so nothing was exposed and there is nothing to rotate. " +
	"To stop it being reported, replace it with a placeholder such as <your-key>, or add it to the baseline."

// needsByFamily is what nox is missing for a rule that has no entry of its own,
// by rule family. Each states the information, not the edit.
var needsByFamily = map[string]string{
	"secrets":                "A replacement secret and the place it should be read from. Treat the exposed value as compromised: rotate it at its provider first, then load the new one from an environment variable or a secret store.",
	"privacy":                "A decision about this data: whether it has to be collected, stored or logged at all, and for how long.",
	"infrastructure":         "The value that is right for your environment, which the file does not state.",
	"containers":             "The image, user or setting that is right for your build, which the Dockerfile does not state.",
	"dependencies":           "A decision about this package: a fixed version, a replacement, or an accepted risk.",
	"provenance":             "Where this artifact is meant to come from, and a way to verify it (a digest, a signature or a pinned source).",
	"license":                "Your license policy for this dependency; nox cannot decide what your project may include.",
	"slopsquatting":          "Confirmation that this is the package you meant. Check its registry page, publisher and age, and remove it if you did not choose it.",
	"mcp-hardening":          "How much this MCP server is allowed to do for you, and the pinned version or address you trust.",
	"agent-config":           "How much this agent is allowed to do, and which tools and data it may reach.",
	"ai":                     "A decision about how this AI feature may use, store or expose prompts, models and responses.",
	"ai-agent-lattice":       "Which of the capabilities this agent combines it is meant to hold together.",
	"ai-embedding":           "Which data may be embedded and who may query it.",
	"ai-prompt-injection":    "What this input may do once it reaches the model.",
	"weak-crypto":            "Which algorithm or key size your stored data and peers can move to; changing it can make existing data unreadable.",
	"transport-security":     "Which protocol versions and certificates your clients support.",
	"template-output":        "Whether the printed value can hold anything a user wrote, or only HTML the application built from fixed markup.",
	"app-config":             "Which origins, keys and settings the deployment actually uses, which the source writes down only as a literal.",
	"file-permissions":       "Which account should own and access this file.",
	"memory-safety":          "The size or bound that is right for this buffer, which the code does not state.",
	"prototype-pollution":    "Whether this merge ever receives parsed or request data, which its callers decide.",
	"sensitive-logging":      "Which fields your log lines need to tell events apart (ids, outcomes), so credentials, headers and request bodies can be left out; who reads the logs and how long they are kept.",
	"file-upload":            "Which file types this endpoint should accept, how large they may be, and where on the server they may be stored outside the web root; the code does not state them.",
	"response-disclosure":    "Which clients need to know the secret exists (return whether it is set and its last four characters) and which need its value, which is only its owner, once, when it is created; and which channel proves ownership for a reset token or code (e-mail, SMS) so the response can say the same thing whether or not the account exists.",
	"resource-exhaustion":    "Which counts a caller may choose (page size, horizon, repeat count, number of items to create), the largest value each one needs, and where that maximum is enforced, so that one request cannot decide how much CPU, memory, database work or outbound mail it costs.",
	"file-name-control":      "Whether callers may name the stored file at all, and if so which characters and which directory a name may resolve to; the code joins the name onto its base directory without saying.",
	"code-injection":         "Which operations a stored formula or rule may use: whether it can be a small expression language the code defines (arithmetic, comparisons, named fields) instead of the host language, and who may write it; the code evaluates the text as code without saying.",
	"unsafe-deserialization": "Which bytes this code reads back and who can supply them: whether the stored or received object can be a plain data format (JSON into a declared type), and if a native format stays, which classes it may build and how the bytes are signed; the code deserializes without saying.",
	"sql-injection":          "Which values a query may receive and how: each value bound as a parameter, and each identifier (a column, a sort order, a table) chosen from an allowlist in the code; the code splices them into the SQL text without saying.",
	"xml-external-entity":    "Whether the documents this parser reads may declare a DTD or entities at all; if not, the factory or parser should refuse them (disallow-doctype-decl, noent false), and the code builds the parser without saying.",
	"path-traversal":         "Which files a name may select: whether the name is limited to an allowlist or a basename, and whether the joined path is checked to stay inside its directory; the code joins the name onto the directory and reads the result without saying.",
	"csv-injection":          "Which exported cells can hold text a person typed, who opens the file, and whether a program also reads it: a cell starting with =, +, - or @ needs a leading single quote for a spreadsheet, and that quote reaches any program that imports the file. The code writes the cells as they are.",
	"archive-extraction":     "Where the archives this code extracts come from, and whether each entry must stay inside the destination: the code creates files, directories or links at paths built from the entries' own names without confining them to the destination directory.",
	"server-side-request":    "Which destinations the feature may call: whether a saved or submitted URL is limited to an allowlist of hosts and checked against private and metadata addresses when it is saved and when it is used; the code requests it without saying.",
	"command-injection":      "Which values the command may receive and in what form: whether a format, a path or an id is restricted to an allowlist, a number or a server-generated name before it reaches the shell; the code interpolates it into a shell command without saying.",
	"audit-trail":            "Which changes the audit trail must record (deleting records, changing roles, status, access flags, permissions or ownership), who acted, on which record, what changed before and after, and whether the entry is written in the same transaction as the change.",
	"error-disclosure":       "Which messages the client may see: a fixed text with a correlation id for unexpected errors, and the messages of your own exception types for the rest. Write the exception itself to the server log under that id.",
	"agentic-dataflow":       "Which data this agent step may receive from, and pass to, the next one, and who vouches for it.",
	"taint-flow":             "Where this input is validated before it is used, and what it is checked against; the flow is real but the safe boundary depends on your feature.",
	"cve-variants":           "Whether the library version you run has the vulnerable behaviour: check the advisory for the affected versions, then upgrade or confirm it does not apply.",
	"webhook-verification":   "The signing secret for this provider's endpoint, and where the handler should read it from; only you can obtain it from the provider's dashboard.",
	"authorization":          "Who is meant to be allowed to call this, which the code does not state.",
}

// needsByRule is for rules whose missing piece is specific enough to name: a
// value only the owner knows, a decision, or a test rather than an edit.
var needsByRule = map[string]string{
	"CONT-002": "The version to pin. nox cannot know which tag of this image you have tested; pick it from the image's " +
		"registry (a specific tag, or better a digest) and write it in the FROM line.",
	"IAC-031": "The version to pin. nox cannot know which tag of this image you have tested; use the tag or digest " +
		"your deployment has been verified with, and set it on the image field.",
	"IAC-004": "The address ranges that really need access. Replace 0.0.0.0/0 with your office, VPN or VPC ranges; " +
		"only you know which clients must reach this resource.",
	"IAC-137": "The CPU and memory limits for this container. The numbers depend on its real usage, which the manifest " +
		"does not show: read them from your monitoring (or load-test), then set resources.limits.",
	"IAC-138": "The CPU and memory this container needs to be scheduled. Read its typical usage from your monitoring and " +
		"set resources.requests (usually at or below the limits).",
	"IAC-139": "The endpoint or command that proves this process is alive, and how long it needs to start. Only the application " +
		"knows that; set livenessProbe with it.",
	"IAC-140": "The endpoint or command that proves this process is ready to take traffic. Only the application knows " +
		"when that is; set readinessProbe with it.",
	"IAC-121": "A command that proves the service is healthy (for example an HTTP check on its health endpoint) and which " +
		"tool the image has to run it. Add it as a HEALTHCHECK line.",
	"IAC-122": "The unprivileged user to run as, and which files it must own. Create that user in the image and add a USER " +
		"line after the steps that need root.",
	"IAC-123": "The non-root user the image should run as, and which copied paths that user must write. " +
		"Add a USER line; give --chown=user:group only to the writable paths, and leave binaries and configuration owned by root.",
	"IAC-124": "A contact for this image: the person or team to name as maintainer. Add it as a LABEL.",
	"IAC-131": "Which traffic this workload should accept and send. List its callers and the services it calls, then write " +
		"a NetworkPolicy that allows only those.",
	"IAC-132": "How many replicas may be down at once during a node drain. That is an availability decision for this " +
		"service; set minAvailable or maxUnavailable in a PodDisruptionBudget.",
	"IAC-135": "Whether the workload needs system calls the default seccomp profile blocks. If not, set " +
		"seccompProfile type RuntimeDefault in the pod security context; if unsure, test it in staging first.",
	"IAC-142": "How the replicas should spread (across nodes or zones) and how many you run. Add podAntiAffinity " +
		"for the topology you want; with a single replica there is nothing to spread.",
	"IAC-167": "Which resources hold data you cannot recreate. Mark those with lifecycle { prevent_destroy = true }; " +
		"nox cannot tell a database from a scratch bucket.",
	"AI-006": "A decision about what may be logged of a prompt or response. Redact or truncate the content (or log only " +
		"identifiers and sizes) before it reaches the logger.",
	"ATTACK-001": "Which of these endpoints are meant to be public. Nothing is wrong yet: confirm each one's audience, " +
		"and require authentication on those that are not.",
	"ATTACK-003": "Whether this admin or debug route is meant to be reachable in production, and by whom. " +
		"Remove it, disable it outside development, or put authentication and an allow-list in front of it.",
	"AUTHZ-001": "A two-account test. Create two users, have each own one record, then request the first user's " +
		"record while signed in as the second. If it comes back, the endpoint lacks an ownership check. " +
		"A static scan cannot see who owns a record, so only that test settles it.",
	"AUTHN-001": "A call with no credentials. Request the route without a token or session; a 2xx answer with data " +
		"means anyone can reach it. A static scan cannot see a gateway or middleware that authenticates before " +
		"the application, so only that call settles it.",
	"AUTHN-002": "Whether a proxy, gateway or WAF in front of this application already limits attempts on this route, " +
		"and what limit fits it. Send 50 wrong passwords for one account in a minute: if every attempt is answered and " +
		"none is refused or delayed, add a limiter and per-account lockout in the application.",
	"AUTHN-004": "Which CSRF defence fits the application: a synchronizer token (Flask-WTF CSRFProtect, csrf-csrf) " +
		"in every form and fetch, or SameSite=Lax on the session cookie if no flow needs a cross-site POST. Submit a form to the " +
		"route from another origin while signed in: if it succeeds, add the defence.",
	"AUTHZ-002": "Where the privilege should come from: the session, a token's verified claims, or the user record loaded by id. " +
		"Send the request with the header, cookie or parameter set to the privileged literal and no credentials: if the " +
		"privileged branch runs, decide from the server's own record instead.",
	"AUTHN-005": "Which answer the login and reset paths should give for an unknown account: the same message, status and " +
		"timing as for a known one. Send the request for a registered address and an unregistered one: if the answers " +
		"differ, make them the same.",
	"AUTHN-006": "How this application ends a session or token: delete the user's sessions and refresh tokens, bump a " +
		"token version every check compares, or record passwordChangedAt and reject older tokens. Sign in twice, change " +
		"the password in one, and check the other can no longer make requests: if it can, add the invalidation " +
		"(Django: update_session_auth_hash keeps only the current session).",
	"AUTHN-007": "Where this account's password should come from instead: the environment or a secret store at deploy " +
		"time, a random password per account, or no usable password and a set-password link. Sign in to the seeded or " +
		"imported account with the literal: if it works wherever this code ran, change that password and remove the literal.",
	"AUTHN-008": "Whether anything renews the session id around this sign-in: the function that calls it, a filter, or the " +
		"framework's own login. Note the session cookie's value, sign in, and compare: if it did not change, renew the " +
		"session (changeSessionId, req.session.regenerate, cycle_key, session_regenerate_id) before writing the user into it.",
	"APPCFG-013": "Whether anything else ends this token's life: a server-side session or revocation list with its own TTL, " +
		"or a gateway that enforces a maximum age. Take a token this code issued, wait past the intended lifetime and call an " +
		"authenticated route: if it still works, add exp (expiresIn, setExpiration, withExpiresAt) to the token and stop " +
		"disabling the expiry check when verifying.",
	"APPCFG-014": "Whether this lifetime is the session's or a refresh or remember-me token's, and whether anything else " +
		"forces re-authentication sooner (a gateway, an identity provider session, a step-up check). Sign in, leave the " +
		"session idle for more than an hour and make an authenticated request; then try it again after 24 hours of use: " +
		"if either still works, lower the idle timeout to at most 1 hour and the absolute lifetime to at most 24 hours.",
	"AUTHN-003": "Whether a proxy, gateway or WAF in front of this application already throttles this route, and how " +
		"many accounts or messages per client and per address are acceptable. Send 50 requests in a minute: if every " +
		"one creates an account or sends a message, add a limit in the application.",
}

// needsByClass says what the code's owner has to decide, per taint class.
var needsByClass = map[string]string{
	"prompt_injection": "A decision from you: what this input may do once it reaches the model. Keep it out of the " +
		"system prompt, validate its shape and length, and limit the tools the model can call on its behalf. " +
		"The right boundary depends on your feature, so nox does not guess it.",
	"sql_injection":          "A change to the query: pass the input as a bound parameter instead of building the SQL string. Which query layer you use decides the exact edit.",
	"command_injection":      "A change to the call: pass arguments as a list instead of a shell string, or drop the shell. Which command you mean to run decides the exact edit.",
	"code_injection":         "A change to the code: remove the evaluation, or restrict it to a fixed set of choices you list.",
	"xss":                    "A change to the output: escape the value for the place it is written (HTML, attribute, script). Which templating you use decides the exact edit.",
	"ssti":                   "A change to the template: pass the input as data to the template, never as template source.",
	"path_traversal":         "A change to the path handling: resolve the path and check it stays inside the directory you intend to serve.",
	"ssrf":                   "A decision from you: which hosts this server may fetch. List them and reject everything else.",
	"unsafe_deserialization": "A change to the format: use one that carries data only (JSON), or verify a signature before loading.",
	"open_redirect":          "A decision from you: which addresses a redirect may go to. List them and reject the rest.",
	"xpath_injection":        "A change to the query: pass the input as a bound variable rather than building the XPath string.",
	"ldap_injection":         "A change to the query: escape the input for LDAP filters, or use the library's parameter form.",
	"xxe":                    "A change to the parser setup: turn off external entities and DTD loading.",
	"trust_boundary":         "A decision from you: where this input is validated before it is trusted, and what it is checked against.",
	"argument_injection":     "A change to the call: put a literal \"--\" before the value so the program reads it as an operand, or validate that it does not start with \"-\".",
	"log_injection":          "A change to the log call: strip or encode CR and LF in the value, or use a structured (JSON) log format that escapes them.",
	"mass_assignment":        "A change to the write: copy only the fields the caller may set (an allowlist or a DTO with exactly those fields), never the whole request object.",
}

func ruleIDs(ff []findings.Finding, fps []string) []string {
	want := map[string]bool{}
	for _, fp := range fps {
		want[fp] = true
	}
	var out []string
	for i := range ff {
		if want[ff[i].Fingerprint] {
			out = appendUnique(out, ff[i].RuleID)
		}
	}
	sort.Strings(out)
	return out
}

func appendUnique(ss []string, s string) []string {
	for _, x := range ss {
		if x == s {
			return ss
		}
	}
	return append(ss, s)
}

// fileReader reads each file once, resolving finding paths against a root.
type fileReader struct {
	root  string
	cache map[string][]string
}

func newFileReader(root string) *fileReader {
	return &fileReader{root: root, cache: map[string][]string{}}
}

func (r *fileReader) lines(path string) ([]string, bool) {
	if r.root == "" {
		return nil, false
	}
	if l, ok := r.cache[path]; ok {
		return l, l != nil
	}
	full := path
	if !filepath.IsAbs(path) {
		full = filepath.Join(r.root, path)
	}
	data, err := os.ReadFile(full)
	if err != nil {
		r.cache[path] = nil
		return nil, false
	}
	l := strings.Split(string(data), "\n")
	r.cache[path] = l
	return l, true
}
