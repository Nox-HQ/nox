package threatmodel

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/infra"
)

// #1259: kiln's model showed its container image with an open Elevation of
// privilege cell from lines in the build stage, which does not ship. A finding
// the IaC analyzer marked in_final_image=false is not about the image element.
// Confidence is part of the evidence, so a low-confidence finding reads as one.
func TestBuildStageFindingsDoNotAttachToTheImage(t *testing.T) {
	inv := &infra.Inventory{Resources: []infra.Resource{{
		Kind: "Dockerfile", Name: "Dockerfile", File: "Dockerfile", Class: infra.ClassImage, Line: 10, EndLine: 14,
		Properties: map[string]string{"user": "root (no USER)", "image_pin": "tag"},
	}}}
	inv.Normalize()
	build := findings.Finding{
		RuleID: "IAC-123", Severity: findings.SeverityLow, Confidence: findings.ConfidenceLow,
		Location: findings.Location{FilePath: "Dockerfile", StartLine: 3}, Message: "COPY without --chown",
		Metadata: map[string]string{"cwe": "CWE-732", "dockerfile_stage": "build", "in_final_image": "false"},
	}
	final := build
	final.Location.StartLine = 12
	final.Metadata = map[string]string{"cwe": "CWE-732"}

	var img string
	m := Build(inputWith(inv, build, final))
	for _, e := range m.Elements {
		if e.Attributes["class"] == infra.ClassImage {
			img = e.ID
		}
	}
	if img == "" {
		t.Fatalf("no image element: %v", elementIDs(m))
	}
	c := cell(t, m, img, ElevationOfPrivilege)
	if len(c.Evidence) != 1 || c.Evidence[0].Ref != "Dockerfile:12" || c.Evidence[0].Count != 1 {
		t.Fatalf("image E cell evidence = %+v, want only the final stage's line 12", c.Evidence)
	}
	if c.Evidence[0].Confidence != "low" {
		t.Errorf("confidence %q, want low", c.Evidence[0].Confidence)
	}
	if md := m.Markdown(false); !strings.Contains(md, "low confidence") {
		t.Error("the rendered model does not say the finding is low confidence")
	}
	for _, e := range m.Elements {
		for _, ev := range e.Evidence {
			if ev.Ref == "Dockerfile:3" && e.ID == img {
				t.Errorf("the build stage's line 3 is cited as evidence for the image")
			}
		}
	}
}
