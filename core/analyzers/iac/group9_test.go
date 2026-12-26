package iac

import (
	"slices"
	"strings"
	"testing"
)

func linesWith(t *testing.T, rule, path, src string) []int {
	t.Helper()
	found, err := NewAnalyzer().ScanFile(path, []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, f := range found {
		if f.RuleID == rule {
			lines = append(lines, f.Location.StartLine)
		}
	}
	slices.Sort(lines)
	return lines
}

// A name that ends in what it is about holds no credential (#1474).
func TestTheHostOfACredentialIsNone(t *testing.T) {
	for env, want := range map[string]bool{
		"{name: SHOP_REGISTRY_CREDENTIAL_HOST, value: registry.example.test}": false,
		"{name: TOKEN_HOSTNAME, value: registry.example.test}":                false,
		"{name: SECRET_STORE_PORT, value: \"82000001\"}":                      false,
		"{name: SHOP_REGISTRY_CREDENTIAL, value: fixture.example.test}":       true,
		"{name: HOST_PASSWORD, value: fixture-pw-1}":                          true,
	} {
		src := "apiVersion: v1\nkind: Pod\nmetadata: {name: shop}\nspec:\n  containers:\n    - name: shop\n      env:\n        - " + env + "\n"
		if got := len(linesWith(t, "IAC-502", "pod.yaml", src)) > 0; got != want {
			t.Errorf("%s: reported %v, want %v", env, got, want)
		}
	}
}

// A line that goes on with an instruction begins none (#1489).
func TestAContinuedLineIsNoInstruction(t *testing.T) {
	for src, want := range map[string][]int{
		"FROM a\nHEALTHCHECK --interval=30s \\\n  CMD /app health || exit 1\nENTRYPOINT [\"/app\"]\n":          nil,
		"FROM a\nHEALTHCHECK --interval=30s \\\n  # why\n  --timeout=3s \\\n  CMD /app health\nCMD /app run\n": {6},
		"FROM a\nHEALTHCHECK CMD /app health\nCMD /app run\n":                                                  {3},
		"FROM a\n\n# text\nCMD /app run\n":                                                                     {4},
		"FROM a\nCMD /app \\\n  run\n":                                                                         {2},
	} {
		if got := linesWith(t, "IAC-125", "Dockerfile", src); !slices.Equal(got, want) {
			t.Errorf("%q: lines %v, want %v", src, got, want)
		}
	}
	if got := linesWith(t, "IAC-023", "Dockerfile", "FROM a\nRUN true \\\n  && curl https://a.b/x | sh\n"); !slices.Equal(got, []int{3}) {
		t.Errorf("a rule about the command itself: lines %v", got)
	}
	if got := linesWith(t, "IAC-128", "Dockerfile", "FROM a\nRUN echo \\\n  EXPOSE 22\n"); got != nil {
		t.Errorf("EXPOSE in a message: lines %v", got)
	}
}

// GitLab reads GIT_STRATEGY under variables: (#1510).
func TestGitStrategyIsAVariable(t *testing.T) {
	for src, want := range map[string][]int{
		"check:\n  variables:\n    GIT_STRATEGY: none\n  script:\n    - echo hi\n":                             {3},
		"variables:\n  GIT_DEPTH: 1\n\n  # why\n  \"GIT_STRATEGY\": \"none\"\n":                                {5},
		"variables: # all jobs\n  GIT_STRATEGY: none\n":                                                        {2},
		"variables: &all\r\n  GIT_STRATEGY: none\r\n":                                                          {2},
		"check:\n  variables: {A: b, GIT_STRATEGY: none}\n":                                                    {2},
		"check:\n  rules:\n    - if: $X\n      variables:\n        GIT_STRATEGY: none\n":                       {5},
		"check:\n  script:\n    - |\n      git x ||\n        echo \"no checkout (GIT_STRATEGY: none?)\"\n":     nil,
		"check:\n  script:\n    - |\n      cat <<E\n      GIT_STRATEGY: none\n      E\n":                       nil,
		"variables:\n# why\n  GIT_STRATEGY: none\n":                                                            {3},
		"variables:\n  NOTE: \"GIT_STRATEGY: none\"\n":                                                         nil,
		".vars: &vars\n  GIT_STRATEGY: none\nvariables: *vars\n":                                               {2},
		".vars: &vars # all\r\n  GIT_DEPTH: 1\r\n  GIT_STRATEGY: none\r\nvariables:\r\n  <<: *vars\r\n":        {3},
		".vars:\n  &vars\n  GIT_STRATEGY: none\nvariables: *vars\n":                                            {3},
		".vars: &vars {GIT_STRATEGY: none}\nvariables: *vars\n":                                                {1},
		".vars: &vars {\n  GIT_STRATEGY: none}\nvariables: *vars\n":                                            {2},
		"variables:\n  <<: {GIT_STRATEGY: none}\n":                                                             {2},
		"variables:\n  {GIT_STRATEGY: none}\n":                                                                 {2},
		"variables: {\n  GIT_STRATEGY: none }\n":                                                               {2},
		"check:\n  variables: {\n    A: b, GIT_STRATEGY: none\n  }\n":                                          {3},
		"variables: {\n  A: \"${X}\",\nGIT_STRATEGY: none }\n":                                                 {3},
		"variables: {A: \"${X}\", GIT_STRATEGY: none}\n":                                                       {1},
		"check:\n  variables: {A: b}\n  script:\n    - |\n      x\n        GIT_STRATEGY: none\n":               nil,
		"check:\n  variables: {\n    A: \"{\"\n  }\n  script:\n    - |\n      x\n        GIT_STRATEGY: none\n": nil,
		".vars:\n  &vars {GIT_STRATEGY: none}\nvariables: *vars\n":                                             {2},
		"check:\n  variables: {A: b}\n  script: [\"echo GIT_STRATEGY: none\"]\n":                               nil,
		".other:\n  GIT_STRATEGY: none\n":                                                                      nil,
		"check:\n  script: &x |\n    GIT_STRATEGY: none\n":                                                     nil,
		"check:\n  script:\n    - echo GIT_STRATEGY:none\n":                                                    nil,
	} {
		if got := linesWith(t, "IAC-354", ".gitlab-ci.yml", src+"job:\n  script:\n    - echo hi\n"); !slices.Equal(got, want) {
			t.Errorf("%s: lines %v, want %v", strings.ReplaceAll(src, "\n", " | "), got, want)
		}
	}
}
