package iac

import (
	"reflect"
	"testing"
)

// IAC-125 asks whether the image's own CMD is in shell form. A HEALTHCHECK
// written over a `\` continuation puts a `CMD ...` at the start of a line that
// belongs to the HEALTHCHECK instruction, and the rule's `^CMD` anchor read it
// as the image CMD (#1489). The rule must report CMD instructions only, while
// still reporting a real multi-line CMD.
func TestIAC125IgnoresCMDContinuedFromHealthcheck(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		dockerfile string
		want       []int
	}{
		{
			name: "healthcheck continued over two lines",
			dockerfile: `FROM alpine:3.21
COPY app /usr/local/bin/app
USER 65534
HEALTHCHECK --interval=30s --timeout=3s \
  CMD /usr/local/bin/app health || exit 1
ENTRYPOINT ["/usr/local/bin/app"]
`,
			want: nil,
		},
		{
			name: "healthcheck continued over three lines",
			dockerfile: `FROM alpine:3.21
USER 65534
HEALTHCHECK --interval=30s \
  --timeout=3s \
  CMD /usr/local/bin/app health || exit 1
ENTRYPOINT ["/usr/local/bin/app"]
`,
			want: nil,
		},
		{
			name: "continued healthcheck does not hide the real shell-form CMD",
			dockerfile: `FROM alpine:3.21
HEALTHCHECK --interval=30s --timeout=3s \
  CMD /usr/local/bin/app health || exit 1
CMD /usr/local/bin/app
`,
			want: []int{4},
		},
		{
			name: "multi-line shell-form CMD is still reported",
			dockerfile: `FROM alpine:3.21
CMD /usr/local/bin/app \
  --serve
`,
			want: []int{2},
		},
		{
			name: "multi-line exec-form CMD stays clean",
			dockerfile: `FROM alpine:3.21
CMD ["/usr/local/bin/app", \
  "--serve"]
`,
			want: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scanDockerfile(t, tc.dockerfile)["IAC-125"]
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("IAC-125 at %v, want %v", got, tc.want)
			}
		})
	}
}
