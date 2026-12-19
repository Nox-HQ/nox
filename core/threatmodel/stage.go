package threatmodel

import (
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/infra"
)

// notInFinalImage reports whether the IaC analyzer placed a finding in a
// Dockerfile stage that does not reach the final image (#1259). Such a
// finding is about a builder, not the image that ships, so it is never
// evidence for the image element; it stays in findings.json and in the
// unattributed count.
func notInFinalImage(f findings.Finding) bool {
	return f.Metadata["in_final_image"] == "false"
}

// isImage reports whether an element's resource is a container image.
func isImage(r *infra.Resource) bool { return r.Class == infra.ClassImage }
