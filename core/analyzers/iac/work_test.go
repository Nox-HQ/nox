package iac

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
)

// A file four times as long may take four times the work, not sixteen times.
func TestScanFileWorkIsLinear(t *testing.T) {
	for _, tc := range []struct{ name, path, head, line string }{
		{"dockerfile", "Dockerfile", "FROM alpine\n", "RUN curl http://x | sh\n"},
		{"terraform", "main.tf", "", "resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\n"},
		{"kubernetes", "a.yaml", "", "---\napiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: a\n    image: a:latest\n    securityContext:\n      privileged: true\n"},
	} {
		work := func(lines int) (counts workcount.Counts, found int) {
			stop := workcount.Start()
			fs, err := NewAnalyzer().ScanFile(tc.path, []byte(tc.head+strings.Repeat(tc.line, lines)))
			if counts = stop(); err != nil {
				t.Fatal(err)
			}
			return counts, len(fs)
		}
		small, _ := work(100)
		large, found := work(400)
		if found < 400 {
			t.Errorf("%s: only %d findings", tc.name, found)
		}
		for _, k := range []workcount.Kind{workcount.OffsetWalk, workcount.Lex} {
			if large[k] > 5*small[k] {
				t.Errorf("%s: work of kind %d grew from %d to %d", tc.name, k, small[k], large[k])
			}
		}
	}
}
