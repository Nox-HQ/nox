package iac

import "testing"

// #1257: a reusable workflow called at a mutable ref is the same supply-chain
// risk as an action at one. The pattern allowed only owner/repo@ref, so
// owner/repo/.github/workflows/f.yml@ref (and any action in a subdirectory)
// never matched.
func TestIAC013MatchesReusableWorkflowRefs(t *testing.T) {
	tests := []struct {
		name, uses string
		want       bool
	}{
		{"reusable workflow on a branch", "someone-else/shared/.github/workflows/x.yml@main", true},
		{"reusable workflow on a tag", "someone-else/shared/.github/workflows/x.yml@v1", true},
		{"reusable workflow pinned to a SHA", "someone-else/shared/.github/workflows/x.yml@0123456789abcdef0123456789abcdef01234567", false},
		{"action in a subdirectory on a tag", "someone-else/actions/setup@v2", true},
		{"quoted reference", `"someone-else/shared/.github/workflows/x.yml@main"`, true},
		{"first-party subdirectory stays allowlisted", "github/codeql-action/init@v3", false},
		// Upstream requires a tag: a SHA pin breaks the builder's own check.
		{"SLSA generator must be called by tag", "slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@v2.1.0", false},
		{"SLSA builder by tag", "slsa-framework/slsa-github-generator/.github/workflows/builder_go_slsa3.yml@v2.1.0", false},
		{"SLSA generator on a branch", "slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@main", true},
		{"SLSA generator at a major tag, which moves", "slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@v2", true},
		{"a SLSA builder in a comment", "outsider/setup@main # uses: slsa-framework/slsa-github-generator/.github/workflows/builder_go_slsa3.yml@v2.1.0", true},
		{"a SLSA builder in a mapping in a comment", "outsider/setup@main # {uses: slsa-framework/slsa-github-generator/.github/workflows/builder_go_slsa3.yml@v2.1.0}", true},
		{"another workflow of slsa-framework", "slsa-framework/other/.github/workflows/x.yml@v1.0.0", true},
		{"an action of slsa-framework", "slsa-framework/slsa-verifier/actions/installer@main", true},
		{"local reusable workflow", "./.github/workflows/x.yml", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content := []byte("on: push\njobs:\n  call:\n    uses: " + tt.uses + "\n    secrets: inherit\n")
			results, err := NewAnalyzer().ScanFile(".github/workflows/ci.yml", content)
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, f := range results {
				if f.RuleID == "IAC-013" {
					got = true
				}
			}
			if got != tt.want {
				t.Errorf("IAC-013 on uses: %s = %v, want %v", tt.uses, got, tt.want)
			}
		})
	}
}

// #1257: `secrets: inherit` hands every repository secret to the called
// workflow. When that workflow is named at a ref its owner can move, whoever
// moves the ref chooses the code that receives them. IAC-508 reports it at
// the secrets line, and only for a job that calls a remote reusable workflow
// not pinned to a commit.
func TestIAC508SecretsInheritedByMutableReusableWorkflow(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	tests := []struct {
		name, workflow string
		wantLine       int // 0: no finding
	}{
		{"branch-pinned call inherits secrets",
			"on: push\njobs:\n  call:\n    uses: org/shared/.github/workflows/x.yml@main\n    secrets: inherit\n", 5},
		{"tag-pinned call inherits secrets",
			"on: push\njobs:\n  call:\n    uses: 'org/shared/.github/workflows/x.yml@v1'\n    secrets: inherit\n", 5},
		{"secrets line before uses",
			"on: push\njobs:\n  call:\n    secrets: inherit\n    uses: org/shared/.github/workflows/x.yml@release\n", 4},
		{"SHA-pinned call",
			"on: push\njobs:\n  call:\n    uses: org/shared/.github/workflows/x.yml@" + sha + "\n    secrets: inherit\n", 0},
		{"local reusable workflow is this commit's code",
			"on: push\njobs:\n  call:\n    uses: ./.github/workflows/x.yml\n    secrets: inherit\n", 0},
		{"named secrets are not inherit",
			"on: push\njobs:\n  call:\n    uses: org/shared/.github/workflows/x.yml@main\n    secrets:\n      token: ${{ secrets.T }}\n", 0},
		{"inherit in one job, mutable call in another",
			"on: push\njobs:\n  a:\n    uses: org/shared/.github/workflows/x.yml@" + sha + "\n    secrets: inherit\n  b:\n    uses: org/shared/.github/workflows/y.yml@main\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results, err := NewAnalyzer().ScanFile(".github/workflows/ci.yml", []byte(tt.workflow))
			if err != nil {
				t.Fatal(err)
			}
			var lines []int
			for _, f := range results {
				if f.RuleID == "IAC-508" {
					lines = append(lines, f.Location.StartLine)
				}
			}
			switch {
			case tt.wantLine == 0 && len(lines) != 0:
				t.Errorf("IAC-508 at %v, want none", lines)
			case tt.wantLine != 0 && (len(lines) != 1 || lines[0] != tt.wantLine):
				t.Errorf("IAC-508 at %v, want line %d", lines, tt.wantLine)
			}
		})
	}
}

// Jobs can be written on one line too, and each call is judged by itself.
func TestCallsInAMappingOnOneLine(t *testing.T) {
	const head = "on: push\npermissions: {}\njobs:\n  "
	const builder = "slsa-framework/slsa-github-generator/.github/workflows/builder_go_slsa3.yml@"
	for jobs, want := range map[string]int{
		"a: {uses: " + builder + "v2.1.0}":                                                      0,
		"a: { uses: '" + builder + "v2.1.0' }":                                                  0,
		"a: {uses: " + builder + "v2.1.0, with: {a: b}}":                                        0,
		"a: {uses: '" + builder + "v2.1.0,dev'}":                                                1,
		"a:\n    uses: " + builder + "v2.1.0,dev":                                               1,
		"a:\n    uses: " + builder + "v2.1.0#dev":                                               1,
		"a:\n    uses: " + builder + "v2.1.0 # release":                                         0,
		"a: {\n    uses: " + builder + "v2.1.0,\n    with: {a: b}\n  }":                         0,
		"a:\n    name: Build {\n    uses: " + builder + "v2.1.0,dev":                            1,
		"a: {uses: '" + builder + "v2.1.0''dev'}":                                               1,
		"a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: " + builder + "v2.1.0":       1, // a folder of that name
		"a: { # call\n    name: x,\n\n    uses: " + builder + "v2.1.0\n  }":                     0,
		"a: {uses: " + builder + "main}":                                                        1,
		"{a: {uses: other/x/.github/workflows/x.yml@main}, b: {uses: '" + builder + "v2.1.0'}}": 1,
		"{a: {uses: '" + builder + "v2.1.0'}, b: {uses: other/x/.github/workflows/x.yml@main}}": 1,
	} {
		if n := countRule(t, ".github/workflows/a.yml", head+jobs+"\n", "IAC-013"); n != want {
			t.Errorf("%s: IAC-013 %d times, want %d", jobs, n, want)
		}
	}
}
