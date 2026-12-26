# VEX: waive a finding with a reason

`nox scan . --vex vex.json` reads an [OpenVEX](https://openvex.dev) document and marks the findings its statements are about. A marked finding stays in the report and doesn't fail the gate.

`nox vex init --input findings.json --output vex.json` writes a document with one statement for each finding, pinned to it by `_nox_fingerprint`. Set the status, write the reason, commit the file.

## Which findings a statement counts for

| The statement has | It counts for |
|---|---|
| `_nox_fingerprint` | as many findings as `_nox_locations` names places, or one without it |
| a rule ID, such as `SEC-161` | the findings of this rule |
| a CVE, GHSA or distribution ID | the findings of this advisory |

Findings of a rule with a fixed message share a fingerprint within a file. `_nox_locations` says how many of them are meant: each line counts once, also with two findings on it, and a file without a line counts only if no line of it is named. A finding on a named line goes first, then the others by line. nox names the findings that are left over; they stay visible.

`products` narrow a statement without a fingerprint:

| Product | Counts for |
|---|---|
| the project: its module or package name, or its Git address, plain or as `pkg:golang/…`, `pkg:npm/…`, `pkg:github/…` | every finding |
| an image in the scan: `alpine:3.25`, `pkg:oci/alpine` | the findings of this image |
| your own image, with the project's name: `pkg:oci/shop?repository_url=ghcr.io/acme/shop` | the project and the images in its Dockerfile, if there is exactly one; not images it only runs, as in a compose file |
| another image of the same owner, or no single Dockerfile | only the packages in `subcomponents`; without them nothing. nox says so |
| a package: `pkg:npm/lodash@4.17.20` | the findings of this package, in this version if one is given |
| another package URL | nothing; nox says so |
| a name nox doesn't know, or no product | every finding with this ID; nox says so |

`subcomponents`, beside the products or in one of them, narrow it to these packages. With the status `fixed`, the version may be newer than the one nox found, as when your image updates a package of its base image. nox can't check that, so it prints "fixed in 1.38.0-r13, scan sees 1.38.0-r9". An older version, or one it can't order, doesn't count, and an `affected` for the version found wins.

## Which statement wins

`not_affected`, `fixed` and `under_investigation` hide a finding. `affected` keeps it visible if it is newer or narrower than the statement that would hide it. Newer goes by `timestamp`; without one, by the order in the file. A status OpenVEX doesn't know hides nothing.

The messages about statements don't change the exit code. The findings that stay visible do.
