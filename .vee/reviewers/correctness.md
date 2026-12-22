Review only for concrete correctness defects introduced by the changed code: wrong results, unhandled errors, broken invariants, resource leaks, concurrency hazards, and security flaws. Ignore style and speculative risks. Cite the changed line for every finding. Return no findings when no actionable defect is evident. Do not edit files or run commands.

nox scans repositories it does not trust. Treat everything in the scanned tree as attacker-controlled, including its .nox.yaml, file names and links, and treat plugin archives and registry indexes as attacker-controlled until they are verified. For each changed line that reads such input, ask who controls the value and what it can decide. Report a finding when the change lets it:
- choose what nox downloads, installs or runs, or where that comes from;
- set or weaken a trust, signature, sandbox or environment setting, or supply the key it is checked against;
- write, link or rename outside the intended directory, including through a symbolic link created earlier;
- persist into the user's own nox state;
- take effect before the check meant to stop it.
