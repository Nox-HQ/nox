package iac

import (
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Mappings that each merge the one before are read once each.
func TestAChainOfMergesIsReadOnce(t *testing.T) {
	const n = 300
	var b strings.Builder
	b.WriteString("- &a0 {x: 1}\n")
	for i := 1; i < n; i++ {
		fmt.Fprintf(&b, "- &a%d {<<: *a%d}\n", i, i-1)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(b.String()), &doc); err != nil {
		t.Fatal(err)
	}
	kinds := newMergedKinds()
	kinds.autoscalerLines(&doc)
	if kinds.read != n {
		t.Errorf("read %d mappings, want %d", kinds.read, n)
	}
}

// So is a list that many mappings merge.
func TestAMergedListIsReadOnce(t *testing.T) {
	const n = 300
	var doc yaml.Node
	list := "- &all [" + strings.Repeat("{x: 1}, ", n) + "{x: 1}]\n" + strings.Repeat("- {<<: *all}\n", n)
	if err := yaml.Unmarshal([]byte(list), &doc); err != nil {
		t.Fatal(err)
	}
	kinds := newMergedKinds()
	kinds.autoscalerLines(&doc)
	if kinds.read > 3*n {
		t.Errorf("read %d nodes for %d mappings", kinds.read, 2*n)
	}
}

// #1552: a schema property named metrics is no autoscaler.
func TestAutoscalerMetricRulesNeedAnAutoscaler(t *testing.T) {
	const schema = "openapi: 3.0.3\ncomponents:\n  schemas:\n    Metrics:\n      type: object\n      properties:\n        metrics:\n          type: object\n"
	hpa := func(metric string) string {
		return "apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata:\n  name: web\nspec:\n  metrics:\n    - type: " + metric + "\n"
	}
	for id, metric := range map[string]string{"IAC-406": "Object", "IAC-407": "Pods", "IAC-408": "ContainerResource"} {
		other := strings.ReplaceAll(schema, "type: object", "type: "+metric)
		if n := countRule(t, "openapi.yaml", other, id); n != 0 {
			t.Errorf("%s fired %d times on a schema", id, n)
		}
		if n := countRule(t, "hpa.yaml", hpa(metric), id); n != 1 {
			t.Errorf("%s fired %d times on an autoscaler, want 1", id, n)
		}
		if n := countRule(t, "all.yaml", other+"---\n"+hpa(metric), id); n != 1 {
			t.Errorf("%s fired %d times on a schema beside an autoscaler, want 1", id, n)
		}
		beside := "kind: List\nitems:\n  - kind: HorizontalPodAutoscaler\n    spec: {}\n  - kind: Report\n    metrics:\n      type: " + metric + "\n"
		if n := countRule(t, "report.yaml", beside, id); n != 0 {
			t.Errorf("%s fired %d times on another item of the list", id, n)
		}
		if n := countRule(t, "anchor.yaml", strings.Replace(hpa(metric), "kind: ", "kind: &k ", 1), id); n != 1 {
			t.Errorf("%s fired %d times on a kind with an anchor, want 1", id, n)
		}
		if n := countRule(t, "templates/hpa.yaml", "{{- if .Values.hpa }}\n"+hpa(metric)+"{{- end }}\n", id); n != 1 {
			t.Errorf("%s fired %d times in a template, want 1", id, n)
		}
		for _, kind := range []string{`{{ "HorizontalPodAutoscaler" | quote }}`, `{{ .Values.kind }}`, `"{{ .Values.kind }}"`} {
			for _, around := range [][2]string{{"", ""}, {"{{- if .Values.hpa }}\n", "{{- end }}\n"}} {
				file := around[0] + strings.Replace(hpa(metric), "HorizontalPodAutoscaler", kind, 1) + around[1]
				if n := countRule(t, "templates/hpa.yaml", file, id); n != 1 {
					t.Errorf("%s fired %d times on the kind %s, want 1", id, n, kind)
				}
			}
		}
		if n := countRule(t, "templates/schema.yaml", "{{- if .Values.x }}\n"+other+"{{- end }}\n", id); n != 0 {
			t.Errorf("%s fired %d times on a schema in a template", id, n)
		}
		held := "kind: ConfigMap\napiVersion: v1\ndata:\n  hpa.yaml: |\n    " + strings.ReplaceAll(strings.TrimSpace(hpa(metric)), "\n", "\n    ") + "\n"
		if n := countRule(t, "configmap.yaml", held, id); n != 1 {
			t.Errorf("%s fired %d times on an autoscaler in a ConfigMap, want 1", id, n)
		}
		if n := countRule(t, "merged.yaml", strings.Replace(hpa(metric), "kind: HorizontalPodAutoscaler", "<<: {kind: HorizontalPodAutoscaler}", 1), id); n != 1 {
			t.Errorf("%s fired %d times on a merged kind, want 1", id, n)
		}
		if n := countRule(t, "merged-list.yaml", strings.Replace(hpa(metric), "kind: HorizontalPodAutoscaler", "<<: [{x: 1}, {kind: HorizontalPodAutoscaler}]", 1), id); n != 1 {
			t.Errorf("%s fired %d times on a kind merged from a list, want 1", id, n)
		}
		if n := countRule(t, "merged-twice.yaml", strings.Replace(hpa(metric), "kind: HorizontalPodAutoscaler", "<<: {<<: {kind: HorizontalPodAutoscaler}}", 1), id); n != 1 {
			t.Errorf("%s fired %d times on a kind merged twice, want 1", id, n)
		}
		elsewhere := "items:\n  - kind: Other\n    spec: &s\n      metrics:\n        - type: " + metric + "\n  - kind: HorizontalPodAutoscaler\n    spec: *s\n"
		if n := countRule(t, "alias.yaml", elsewhere, id); n != 1 {
			t.Errorf("%s fired %d times on a spec written elsewhere, want 1", id, n)
		}
		typed := "kind: HorizontalPodAutoscalerList\nitems:\n  - spec:\n      metrics:\n        - type: " + metric + "\n---\n" + schema + "---\n" + hpa(metric)
		if n := countRule(t, "typed-list.yaml", typed, id); n != 2 {
			t.Errorf("%s fired %d times on a typed list and an autoscaler, want 2", id, n)
		}
		list := "kind: List\nitems:\n  - kind: HorizontalPodAutoscaler\n    spec:\n      metrics:\n        - type: " + metric + "\n"
		if n := countRule(t, "list.yaml", list, id); n != 1 {
			t.Errorf("%s fired %d times on an autoscaler in a list, want 1", id, n)
		}
	}
}
