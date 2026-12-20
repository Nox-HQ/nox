package fix

import (
	"context"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/npmtree"
	"github.com/nox-hq/nox/core/pypipin"
)

// fixRuleID is the finding rule that carries dependency-upgrade metadata.
const fixRuleID = "VULN-001"

// ecosystemCommands maps an ecosystem to the base package-manager verb nox uses
// to apply an upgrade. An ecosystem absent from this map is one nox fix cannot
// drive: its findings are counted as skipped rather than dressed up with a
// command the applier will not run. That honesty is the point — a plan must not
// claim actionable where the tool does nothing.
//
// maven and gradle are deliberately absent: nox does not edit build files, so a
// maven vuln is skipped, not shown as a fake "upgrade in your build file" step.
var ecosystemCommands = map[string]string{
	"go":       "go get",
	"npm":      "npm install",
	"pypi":     "pip install",
	"cargo":    "cargo update",
	"rubygems": "bundle update",
	"composer": "composer update",
	"nuget":    "dotnet add package",
}

// SupportedEcosystem returns the base command for an ecosystem nox fix can
// drive, and whether it is supported at all.
func SupportedEcosystem(eco string) (baseCommand string, ok bool) {
	cmd, ok := ecosystemCommands[eco]
	return cmd, ok
}

// UpgradeAction is one package the planner decided to move. It carries what both
// the display (the operator-runnable Command) and the applier (Package, To,
// Ecosystem, Manifest) need, so neither adapter re-derives it.
type UpgradeAction struct {
	// RuleID is the finding rule (always VULN-001 today).
	RuleID string `json:"rule_id"`
	// Package is the vulnerable package.
	Package string `json:"package"`
	// From is the installed version, possibly empty when the scanner omitted it.
	From string `json:"from"`
	// To is the version to move to — the highest fix that clears every advisory.
	To string `json:"to"`
	// Ecosystem is the package ecosystem (go, npm, ...).
	Ecosystem string `json:"ecosystem"`
	// Manifest is the repo-relative file the finding was reported against. It
	// decides where the package manager runs; without it a monorepo gets
	// upgraded at its root, a directory no dependency lives in.
	Manifest string `json:"manifest,omitempty"`
	// PolicyTarget is set on a held move that exists only because no version
	// inside the allowed upgrade policy clears every advisory: the highest
	// in-policy version considered, and Remaining the advisories that would
	// still affect it. To then names the version that clears them, which needs
	// IncludeMajor.
	PolicyTarget string   `json:"policy_target,omitempty"`
	Remaining    []string `json:"remaining,omitempty"`
	// Unverified is set when the target was not checked against the advisory
	// source (it was unreachable), so To is only what the findings name.
	Unverified bool `json:"unverified,omitempty"`
	// Findings are the positions, in the slice PlanUpgrades was given, of the
	// findings this move resolves: every advisory for the package in its
	// manifest directory, since the move goes to the highest fix. It lets a
	// summary say "one upgrade fixes 33 advisories" without re-deriving the
	// planner's grouping. Not serialised: it indexes a caller's slice.
	Findings []int `json:"-"`
}

// Command returns the operator-runnable upgrade command for the action, the
// generic form shown in a plan. The CLI applier may run a directory-aware
// variant (npm in the manifest's directory); this is the canonical display and
// the exact command the MCP fix_plan tool surfaces.
func (a UpgradeAction) Command() string { return UpgradeCommand(a.Ecosystem, a.Package, a.To) }

// CommandIn is the command for this upgrade in the project at root. For npm it
// is what nox fix apply runs there (core/npmtree): the workspace's package
// manager, and `npm update` for a package package.json does not list; empty
// when the lockfile shows a parent's range holds the package below the fix.
// For pypi it is the pin edit in the file the finding names, or empty when the
// fix is manual (core/pypipin). Without a root, or for other ecosystems, it is
// Command.
func (a UpgradeAction) CommandIn(root string) string {
	if root == "" {
		return a.Command()
	}
	switch a.Ecosystem {
	case "npm":
		return npmtree.AdviceAtFor(filepath.Join(root, filepath.Dir(a.Manifest)), a.Package, a.From, a.To).Command
	case "pypi":
		return pypipin.AdviceFor(filepath.Join(root, a.Manifest), a.Package, a.From, a.To).Command
	}
	return a.Command()
}

// UpgradeCommand is the command that moves pkg to version, as a shell line:
// for every ecosystem nox fix drives, exactly what apply runs (Invocation).
// npm is the exception only without a workspace to read; CommandIn reads it.
// Findings, plans and the MCP server all print from here.
func UpgradeCommand(ecosystem, pkg, version string) string {
	v := strings.TrimPrefix(version, "v")
	switch ecosystem {
	case "npm":
		return "npm install " + pkg + "@" + v
	case "maven", "gradle":
		return "upgrade " + pkg + " to " + v + " in your build file"
	case "pypi":
		// What apply does, without the file to name: CommandIn names it, or
		// says the fix is manual.
		return "set " + pkg + "==" + v + " in its requirements file"
	}
	if tool, args, ok := Invocation(ecosystem, pkg, version); ok {
		return tool + " " + strings.Join(args, " ")
	}
	return ""
}

// Invocation is the command nox fix apply runs to move pkg to version, for
// every ecosystem but npm (whose command depends on the workspace:
// core/npmtree.Command) and pypi (a pin edit in the file the finding names,
// or manual: core/pypipin), which run no command. Each form is chosen so that applying a fix resolves
// and records versions without running any dependency's code.
func Invocation(ecosystem, pkg, version string) (tool string, args []string, ok bool) {
	v := strings.TrimPrefix(version, "v")
	switch ecosystem {
	case "go":
		if pkg == "stdlib" {
			// The standard library moves with the toolchain directive (#1270),
			// written by `go mod edit` (#1312). `go get toolchain@goX`
			// resolves the module's whole requirement graph, so a module whose
			// requirements do not resolve could not take a one-line fix, and
			// it lowers a go line above X (go 1.27.0 => 1.26.12). go mod edit
			// writes the directive, touches nothing else and fetches nothing.
			return "go", []string{"mod", "edit", "-toolchain=go" + v}, true
		}
		return "go", []string{"get", pkg + "@v" + v}, true
	case "cargo":
		// Resolves and rewrites Cargo.lock; no crate is built, so no build.rs.
		return "cargo", []string{"update", "-p", pkg, "--precise", v}, true
	case "rubygems":
		// Not `bundle update`, which installs the gems and so compiles native
		// extensions (extconf.rb is arbitrary Ruby). `bundle lock` resolves
		// and rewrites Gemfile.lock only, within the Gemfile's constraint.
		return "bundle", []string{"lock", "--update", pkg, "--conservative"}, true
	case "composer":
		// Scripts (post-update-cmd and friends) and plugins are code the
		// project or its dependencies supply, and both run during an update.
		return "composer", []string{"update", pkg, "--with-dependencies", "--no-scripts", "--no-plugins"}, true
	case "nuget":
		// Rewrites the PackageReference and stops: restore pulls MSBuild
		// props and targets out of the new package, which are executed.
		return "dotnet", []string{"add", "package", pkg, "--version", v, "--no-restore"}, true
	}
	return "", nil, false
}

// Options control planning.
type Options struct {
	// IncludeMajor allows upgrades that cross a major-version boundary. Off by
	// default, because a major bump can break the build and a security PR is the
	// wrong place to force one.
	IncludeMajor bool
	// Checker, when set, is asked what each candidate target is still
	// vulnerable to, so the plan names a version that clears every known
	// advisory and not merely every advisory the installed version has. Nil
	// plans from the findings alone.
	Checker Checker
}

// Plan is the result of planning upgrades over a finding set.
type Plan struct {
	// Actions are the upgrades to apply, one per package per manifest directory,
	// in discovery order.
	Actions []UpgradeAction
	// VulnCount is how many VULN-001 findings were considered.
	VulnCount int
	// Skipped counts findings dropped for missing metadata, an unsupported
	// ecosystem, or failing the upgrade-safety guard.
	Skipped int
	// MajorSkipped counts upgrades held back only because they cross a major
	// boundary and IncludeMajor was not set.
	MajorSkipped int
	// Held are the upgrades counted in MajorSkipped, as the moves they would
	// be with IncludeMajor, so a summary can name them instead of a count.
	Held []UpgradeAction
	// Unplanned are the positions of the VULN-001 findings no action and no
	// held action resolves: no fixed version, an ecosystem nox fix cannot
	// drive, or a fix that is not a forward upgrade. Each is counted in
	// Skipped; this names them, in input order.
	Unplanned []int
}

// PlanUpgrades decides which packages to move from a finding set. It is the one
// planner behind both `nox fix` and the MCP fix_plan tool, so the plan an agent
// is shown is exactly the plan the CLI would apply.
//
// The pipeline, in order — each step a rule that must hold identically on both
// surfaces:
//
//  1. Consider only VULN-001 findings with fixed_in, a package, and an
//     ecosystem nox can drive. Everything else is skipped, not faked.
//  2. Aggregate all advisories for a package IN ITS MANIFEST DIRECTORY before
//     deciding. One package with several fixed_in values yields one move, to the
//     highest fix (BestFix) — not several conflicting actions. Two workspaces on
//     the same vulnerable version are two distinct upgrades.
//  3. Refuse a move that is not a genuine forward upgrade (IsUpgrade): no
//     downgrades, no sideways moves, no stable-to-prerelease jumps.
//  4. Hold back a major-boundary bump unless IncludeMajor.
func PlanUpgrades(items []findings.Finding, opts Options) Plan {
	return PlanUpgradesContext(context.Background(), items, opts)
}

// PlanUpgradesContext is PlanUpgrades bounded by ctx. A target the Checker has
// not confirmed when ctx ends is planned from the findings alone and marked
// Unverified, so a caller that cannot wait gets an honest plan, not a hang.
func PlanUpgradesContext(ctx context.Context, items []findings.Finding, opts Options) Plan {
	var plan Plan

	type candidate struct {
		ruleID    string
		from      string
		ecosystem string
		manifest  string
		pkg       string
		fixes     []string
		findings  []int
	}
	order := []string{}
	byPkg := map[string]*candidate{}

	for i := range items {
		f := &items[i]
		if f.RuleID != fixRuleID {
			continue
		}
		plan.VulnCount++
		fixed := f.Metadata["fixed_in"]
		eco := f.Metadata["ecosystem"]
		pkg := f.Metadata["package"]
		from := f.Metadata["version"]
		// A fix the scan marked manual (a base image, a compiled binary's
		// standard library) is one no package-manager command makes.
		if fixed == "" || pkg == "" || f.Metadata["remediation_action"] == "manual" {
			plan.Skipped++
			plan.Unplanned = append(plan.Unplanned, i)
			continue
		}
		if _, ok := ecosystemCommands[eco]; !ok {
			plan.Skipped++
			plan.Unplanned = append(plan.Unplanned, i)
			continue
		}
		// Keyed by directory as well as package: two workspaces on the same
		// vulnerable version are two upgrades, and collapsing them leaves one
		// vulnerable.
		key := filepath.Dir(f.Location.FilePath) + "|" + eco + ":" + pkg
		c, seen := byPkg[key]
		if !seen {
			c = &candidate{ruleID: f.RuleID, from: from, ecosystem: eco, manifest: f.Location.FilePath, pkg: pkg}
			byPkg[key] = c
			order = append(order, key)
		}
		c.fixes = append(c.fixes, fixed)
		c.findings = append(c.findings, i)
	}

	var queries []targetQuery
	for _, key := range order {
		c := byPkg[key]
		if target := BestFix(c.fixes); target != "" && IsUpgrade(c.from, target) {
			queries = append(queries, targetQuery{ecosystem: c.ecosystem, pkg: c.pkg, from: c.from, initial: target})
		}
	}
	resolved := resolveTargets(ctx, opts.Checker, queries)

	for _, key := range order {
		c := byPkg[key]
		target := BestFix(c.fixes)
		if target == "" || !IsUpgrade(c.from, target) {
			plan.Skipped++
			plan.Unplanned = append(plan.Unplanned, c.findings...)
			continue
		}
		res := resolved[targetQuery{ecosystem: c.ecosystem, pkg: c.pkg, from: c.from, initial: target}]
		target = res.Target
		action := UpgradeAction{
			RuleID:     c.ruleID,
			Package:    c.pkg,
			From:       c.from,
			To:         target,
			Unverified: res.Unverified,
			Remaining:  res.Remaining,
			Ecosystem:  c.ecosystem,
			Manifest:   c.manifest,
			Findings:   c.findings,
		}
		if !opts.IncludeMajor && IsMajorBump(c.from, target) {
			if res.PolicyTarget != "" {
				action.PolicyTarget, action.Remaining = res.PolicyTarget, res.PolicyRemaining
			}
			plan.MajorSkipped++
			plan.Held = append(plan.Held, action)
			continue
		}
		plan.Actions = append(plan.Actions, action)
	}
	sort.Ints(plan.Unplanned)
	return plan
}
