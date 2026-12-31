#!/usr/bin/env python3
"""Dependency-CVE audit verdict.

Reads a nox scan (findings.json) and the plan `nox fix --dry-run
--include-major` made from the same findings, and fails only on an advisory
nox would actually upgrade.

It used to fail on any VULN-001 carrying a fixed_in. nox fix refuses some of
those: a fixed_in that is a pre-release when the installed version is stable
(grpc 1.84.0's fix exists only as a 1.85.0-dev pseudo-version), or one that
would be a downgrade. The audit then demanded a fix the fixer would not make,
and the weekly job stayed red with nothing anyone could apply. The planner is
the one place that decides what is applicable, so the audit asks it.

An audit that did not look, or has no plan, fails too: an advisory source that
is down must not read as "no known problems".

Usage: deps-audit.py FINDINGS_JSON FIX_PLAN_TXT
"""

import json
import re
import sys

# `plan: <command> <package> -> <version>  (VULN-001) in <dir>`
PLAN_LINE = re.compile(r"^plan: \S+(?: \S+)* (\S+) -> (\S+)\s+\(VULN-001\)")


def planned_packages(plan_text):
    out = set()
    for line in plan_text.splitlines():
        m = PLAN_LINE.match(line)
        if m:
            out.add(m.group(1))
    return out


# What a plan that was made says: an upgrade (planned, held back, left to hand or
# without a directory to run in), or that there is none.
PLAN_MADE = re.compile(r"^(?:(?:plan|held|manual|skip): |nox fix: no eligible upgrades found)", re.M)


def gaps(meta):
    """What the scan did not check although it should have."""
    out = []
    lookup = meta.get("advisory_lookup")
    if lookup:
        out.append(f"the advisory lookup was {lookup}")
    for d in meta.get("degradations") or []:
        # A waiver that matches nothing leaves nothing unchecked.
        if not d.get("advisory") and d.get("kind") != "suppression":
            out.append(f"incomplete scan — {d.get('kind')}: {d.get('detail')}")
    return out


def main(findings_path, plan_path):
    try:
        with open(findings_path) as f:
            report = json.load(f)
        meta, findings = report["meta"], report["findings"] or []
    except (OSError, ValueError, KeyError, TypeError) as err:
        print(f"::error::cannot read the scan report: {err!r}")
        return 1
    try:
        with open(plan_path) as f:
            plan = f.read()
    except (OSError, ValueError) as err:
        print(f"::error::cannot read the fix plan: {err!r}")
        return 1
    missing = gaps(meta)
    if not PLAN_MADE.search(plan):
        missing.append("nox fix made no plan: " + " | ".join(plan.split("\n")[:3]))
    cves = [f for f in findings
            if f.get("RuleID") == "VULN-001"
            and f.get("Status", "new") in ("new", "")]
    planned = planned_packages(plan)

    fixable, not_applicable, unfixable = [], [], []
    for f in cves:
        meta = f.get("Metadata", {}) or {}
        if not meta.get("fixed_in"):
            unfixable.append(f)
        elif meta.get("package") in planned:
            fixable.append(f)
        else:
            not_applicable.append(f)

    for f in unfixable:
        print("::warning::no fix available — " + f.get("Message", ""))
    for f in not_applicable:
        print("::warning::fixed_in exists but nox fix will not apply it "
              "(see the plan's skip lines) — " + f.get("Message", ""))
    for f in fixable:
        print("::error::fix available — " + f.get("Message", ""))
    print(f"dependency CVEs: {len(fixable)} fixable, "
          f"{len(not_applicable)} fix not applicable, {len(unfixable)} awaiting-fix")
    if fixable:
        print("Run `nox fix --input findings.json` to apply the planned upgrades.")
    for m in missing:
        print("::error::" + " ".join(m.split()))
    return 1 if fixable or missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
