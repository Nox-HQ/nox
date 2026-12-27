package iac

import (
	"strings"
	"testing"
)

const isolatedApp = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
  namespace: team
spec:
  template:
    metadata:
      labels: { app: app, tier: web }
    spec:
      containers: [{ name: app, image: "x@sha256:00" }]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: isolate-app
  namespace: team
spec:
  podSelector:
    matchLabels: { app: app }
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector: {}
`

// A workload whose NetworkPolicy is in the same file needs no hint to look for one (#1538).
func TestAWorkloadWithItsNetworkPolicy(t *testing.T) {
	for name, tc := range map[string]struct {
		change []string // old, new
		want   int      // IAC-131 findings
	}{
		"selected":                     {nil, 0},
		"every pod of the namespace":   {[]string{"    matchLabels: { app: app }\n  policy", "    matchLabels: {}\n  policy"}, 0},
		"an empty selector":            {[]string{"podSelector:\n    matchLabels: { app: app }", "podSelector: {}"}, 0},
		"both without a namespace":     {[]string{"  namespace: team\n", ""}, 0},
		"denies everything":            {[]string{"  ingress:\n    - from:\n        - podSelector: {}\n", ""}, 0},
		"no policyTypes":               {[]string{"  policyTypes: [Ingress]\n", ""}, 0},
		"one port for everyone":        {[]string{"    - from:\n        - podSelector: {}\n", "    - ports: [{ port: 443 }]\n"}, 0},
		"a stateful set":               {[]string{"kind: Deployment", "kind: StatefulSet"}, 0},
		"matchExpressions that fit":    {[]string{"matchLabels: { app: app }\n  policy", "matchExpressions: [{ key: tier, operator: In, values: [web, api] }]\n  policy"}, 0},
		"another label":                {[]string{"matchLabels: { app: app }\n  policy", "matchLabels: { app: db }\n  policy"}, 1},
		"one of two labels":            {[]string{"matchLabels: { app: app }\n  policy", "matchLabels: { app: app, tier: db }\n  policy"}, 1},
		"matchExpressions that do not": {[]string{"matchLabels: { app: app }\n  policy", "matchExpressions: [{ key: tier, operator: NotIn, values: [web] }]\n  policy"}, 1},
		"an operator nobody knows":     {[]string{"matchLabels: { app: app }\n  policy", "matchExpressions: [{ key: tier, operator: Like, values: [web] }]\n  policy"}, 1},
		"another namespace":            {[]string{"name: isolate-app\n  namespace: team", "name: isolate-app\n  namespace: other"}, 1},
		"a namespace on one side only": {[]string{"name: isolate-app\n  namespace: team", "name: isolate-app"}, 1},
		"no selector at all":           {[]string{"  podSelector:\n    matchLabels: { app: app }\n", ""}, 1},
		"open to everyone":             {[]string{"    - from:\n        - podSelector: {}\n", "    - {}\n"}, 1},
		"an empty list of senders":     {[]string{"    - from:\n        - podSelector: {}\n", "    - from: []\n"}, 1},
		"of another API":               {[]string{"networking.k8s.io/v1", "example.com/v1"}, 1},
		"only a comment":               {[]string{"---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy", "---\n# kind: NetworkPolicy\napiVersion: v1\nkind: ConfigMap"}, 1},
		"a file that does not parse":   {[]string{"  policyTypes: [Ingress]", "  policyTypes: [Ingress"}, 1},
		"a second workload":            {[]string{"---\n", "---\napiVersion: apps/v1\nkind: DaemonSet\nmetadata: { name: b, namespace: team }\nspec: { template: { metadata: { labels: { app: b } } } }\n---\n"}, 1},
	} {
		src := isolatedApp
		if tc.change != nil {
			if !strings.Contains(src, tc.change[0]) {
				t.Fatalf("%s changes nothing", name)
			}
			src = strings.ReplaceAll(src, tc.change[0], tc.change[1])
		}
		found, err := NewAnalyzer().ScanFile("app.yaml", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, f := range found {
			if f.RuleID == "IAC-131" {
				n++
			}
		}
		if n != tc.want {
			t.Errorf("%s: %d findings, want %d", name, n, tc.want)
		}
	}
}
