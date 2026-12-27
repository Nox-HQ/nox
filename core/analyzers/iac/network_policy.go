package iac

import (
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/rules/structural"
)

// IAC-131 asks to verify that a workload has a NetworkPolicy. If the policy is in the same
// file, there is nothing left to verify (#1538).

var networkPolicyWorkloads = []string{"Deployment", "StatefulSet", "DaemonSet"}

type objectMeta struct {
	Namespace string            `yaml:"namespace"`
	Labels    map[string]string `yaml:"labels"`
}

type podOwner struct {
	Metadata objectMeta `yaml:"metadata"`
	Spec     struct {
		Template struct {
			Metadata objectMeta `yaml:"metadata"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

type labelSelector struct {
	MatchLabels      map[string]string `yaml:"matchLabels"`
	MatchExpressions []struct {
		Key      string   `yaml:"key"`
		Operator string   `yaml:"operator"`
		Values   []string `yaml:"values"`
	} `yaml:"matchExpressions"`
}

type networkPolicyRule struct {
	From  []yaml.Node `yaml:"from"`
	To    []yaml.Node `yaml:"to"`
	Ports []yaml.Node `yaml:"ports"`
}

type networkPolicy struct {
	APIVersion string     `yaml:"apiVersion"`
	Metadata   objectMeta `yaml:"metadata"`
	Spec       struct {
		PodSelector *labelSelector      `yaml:"podSelector"`
		PolicyTypes []string            `yaml:"policyTypes"`
		Ingress     []networkPolicyRule `yaml:"ingress"`
		Egress      []networkPolicyRule `yaml:"egress"`
	} `yaml:"spec"`
}

// selects reports whether the selector picks a pod with these labels. An empty one picks
// every pod; an operator Kubernetes doesn't have picks none.
func (s *labelSelector) selects(labels map[string]string) bool {
	for k, want := range s.MatchLabels {
		if got, ok := labels[k]; !ok || got != want {
			return false
		}
	}
	for _, e := range s.MatchExpressions {
		got, ok := labels[e.Key]
		in := ok && slices.Contains(e.Values, got)
		switch e.Operator {
		case "In":
			ok = in
		case "NotIn":
			ok = !in
		case "Exists":
		case "DoesNotExist":
			ok = !ok
		default:
			ok = false
		}
		if !ok {
			return false
		}
	}
	return true
}

// restricts reports whether the policy keeps any traffic out or in. A rule without peers
// and ports lets everything through.
func (p *networkPolicy) restricts() bool {
	open := func(r networkPolicyRule) bool { return len(r.From)+len(r.To)+len(r.Ports) == 0 }
	types := p.Spec.PolicyTypes
	if len(types) == 0 {
		if types = []string{"Ingress"}; len(p.Spec.Egress) > 0 {
			types = append(types, "Egress")
		}
	}
	return slices.Contains(types, "Ingress") && !slices.ContainsFunc(p.Spec.Ingress, open) ||
		slices.Contains(types, "Egress") && !slices.ContainsFunc(p.Spec.Egress, open)
}

// isolates reports whether the policy is about the workload's pods. Both have to name the
// same namespace, or both none: with a name on one side only, the file doesn't say.
func (p *networkPolicy) isolates(w *podOwner) bool {
	return strings.HasPrefix(p.APIVersion, "networking.k8s.io/") && p.Spec.PodSelector != nil &&
		p.Metadata.Namespace == w.Metadata.Namespace &&
		p.Spec.PodSelector.selects(w.Spec.Template.Metadata.Labels) && p.restricts()
}

// dropIsolatedWorkloads removes IAC-131 findings on workloads that a NetworkPolicy in the
// same file selects. A file that does not parse keeps every finding.
func dropIsolatedWorkloads(in []findings.Finding, content []byte, drop refuteFunc) []findings.Finding {
	if !slices.ContainsFunc(in, func(f findings.Finding) bool { return f.RuleID == "IAC-131" }) ||
		!strings.Contains(string(content), "NetworkPolicy") {
		return in
	}
	docs, err := structural.Parse(content)
	if err != nil {
		return in
	}
	resources := structural.Resources(docs)
	var policies []networkPolicy
	for _, r := range structural.OfTypes(resources, []string{"NetworkPolicy"}) {
		var p networkPolicy
		if r.Props.Decode(&p) == nil {
			policies = append(policies, p)
		}
	}
	if len(policies) == 0 {
		return in
	}
	kept := in[:0]
	for _, f := range in {
		if f.RuleID == "IAC-131" {
			// A line belongs to the last resource declared at or before it.
			at := sort.Search(len(resources), func(i int) bool { return resources[i].Line > f.Location.StartLine }) - 1
			var w podOwner
			if at >= 0 && slices.Contains(networkPolicyWorkloads, resources[at].Type) && resources[at].Props.Decode(&w) == nil &&
				slices.ContainsFunc(policies, func(p networkPolicy) bool { return p.isolates(&w) }) {
				drop(f, "a NetworkPolicy in the same file and namespace selects this workload's pods")
				continue
			}
		}
		kept = append(kept, f)
	}
	return kept
}
