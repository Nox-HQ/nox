package iac

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/rules/structural"
	"gopkg.in/yaml.v3"
)

// IAC-155 is about a workflow someone starts by hand and that can do harm
// without anyone else agreeing. Both halves are properties of a JOB: what its
// token may write, which secrets it is given, whether an `environment:` holds
// it back. The trigger's line alone shows neither (#1528).
//
// So the trigger is reported when one job that a manual start runs
//
//   - can write `contents`, `packages` or `id-token`, or deploy (`deployments`,
//     `pages`, a self-hosted runner), or is handed a secret other than
//     GITHUB_TOKEN, and
//   - has no `environment:` and does not wait for a job that has one.
//
// Without `permissions:` the repository's setting decides, which nox cannot
// see: that counts as able to write. A file that does not parse stays reported.

const manualDispatchRuleID = "IAC-155"

// harmfulScopes are the token permissions that publish, deploy or sign.
var harmfulScopes = []string{"contents", "packages", "id-token", "deployments", "pages"}

// decideManualDispatch keeps one IAC-155 per workflow, on its trigger, and only
// where unapprovedHarm names a job.
func decideManualDispatch(in []findings.Finding, content []byte, drop refuteFunc) []findings.Finding {
	if !hasAnyRule(in, manualDispatchRuleID) {
		return in
	}
	wf, ok := readDispatchWorkflow(content)
	var job, harm string
	if ok {
		job, harm = wf.unapprovedHarm()
	}
	reported := false
	out := in[:0]
	for _, f := range in {
		switch {
		case f.RuleID != manualDispatchRuleID:
		case reported:
			drop(f, "the workflow's manual trigger is already reported")
			continue
		case !ok:
			reported = true
		case f.Location.StartLine != wf.triggerLine:
			drop(f, "the words are not the workflow's trigger")
			continue
		case harm == "":
			drop(f, "no job a manual start runs can write contents, packages or id-token, deploy, or read a secret without an environment")
			continue
		default:
			reported = true
			f.Metadata = withMeta(f.Metadata, "job", job)
			f.Metadata = withMeta(f.Metadata, "reason", harm)
		}
		out = append(out, f)
	}
	return out
}

// dispatchWorkflow is a workflow as decideManualDispatch reads it.
type dispatchWorkflow struct {
	triggerLine int
	permissions *yaml.Node
	env         *yaml.Node
	inputs      *yaml.Node // of a manual start
	names       []string
	jobs        map[string]*yaml.Node
}

// readDispatchWorkflow parses content; ok is false when it is not one YAML
// document with events as keys under `on:`, and jobs. triggerLine is 0 when
// none of the events is a manual start.
func readDispatchWorkflow(content []byte) (dispatchWorkflow, bool) {
	docs, err := structural.Parse(content)
	if err != nil || len(docs) != 1 {
		return dispatchWorkflow{}, false
	}
	wf := dispatchWorkflow{
		permissions: mappingValue(docs[0], "permissions"),
		env:         mappingValue(docs[0], "env"),
		jobs:        map[string]*yaml.Node{},
	}
	on := resolved(mappingValue(docs[0], "on"))
	if on == nil || on.Kind != yaml.MappingNode {
		return dispatchWorkflow{}, false
	}
	for i := 0; i+1 < len(on.Content); i += 2 {
		if on.Content[i].Value == "workflow_dispatch" {
			wf.triggerLine = on.Content[i].Line
			wf.inputs = resolved(mappingValue(resolved(on.Content[i+1]), "inputs"))
		}
	}
	jobs := resolved(mappingValue(docs[0], "jobs"))
	if jobs == nil || jobs.Kind != yaml.MappingNode || len(jobs.Content) == 0 {
		return dispatchWorkflow{}, false
	}
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		name := jobs.Content[i].Value
		wf.names = append(wf.names, name)
		wf.jobs[name] = resolved(jobs.Content[i+1])
	}
	return wf, true
}

// unapprovedHarm returns the first job that can do harm without an approval,
// and what it can do; "" when there is none.
func (wf dispatchWorkflow) unapprovedHarm() (job, harm string) {
	approved, skipped := map[string]bool{}, map[string]bool{}
	secretForAll := readsSecret(wf.env, map[*yaml.Node]bool{})
	for _, name := range wf.names {
		j := wf.jobs[name]
		if wf.skipped(name, skipped) || wf.approved(name, approved) {
			continue
		}
		if why := wf.harm(j, secretForAll); why != "" {
			return name, why
		}
	}
	return "", ""
}

// skipped reports whether a manual start leaves the job out: by its own if:, or
// because it waits for a job that is left out. known is as in approved.
func (wf dispatchWorkflow) skipped(name string, known map[string]bool) bool {
	if answer, ok := known[name]; ok {
		return answer
	}
	known[name] = false
	j := wf.jobs[name]
	if j == nil {
		return false
	}
	cond := scalar(mappingValue(j, "if"))
	known[name] = skippedOnDispatch(cond) || waitsForNeeds(cond) &&
		slices.ContainsFunc(scalars(mappingValue(j, "needs")), func(need string) bool { return wf.skipped(need, known) })
	return known[name]
}

// approved reports whether the job starts only after an environment let it, its
// own or that of a job it needs. A job whose if: calls a status function can run
// also when the job it needs was refused.
//
// known holds the answers so far. A job whose answer is still being worked out
// is in it as false, which ends a circle.
func (wf dispatchWorkflow) approved(name string, known map[string]bool) bool {
	if answer, ok := known[name]; ok {
		return answer
	}
	known[name] = false
	j := wf.jobs[name]
	switch {
	case j == nil:
		return false
	case wf.hasEnvironment(j):
		known[name] = true
	case waitsForNeeds(scalar(mappingValue(j, "if"))):
		known[name] = slices.ContainsFunc(scalars(mappingValue(j, "needs")), func(need string) bool {
			return wf.approved(need, known)
		})
	}
	return known[name]
}

var (
	statusFunctionRe = regexp.MustCompile(`(?i)\b(?:always|failure|cancelled|success)\s*\(\s*\)`)
	successRe        = regexp.MustCompile(`(?i)^success\s*\(\s*\)$`)
)

// waitsForNeeds reports whether a job with this if: runs only when the jobs it
// needs have succeeded: it calls no status function, or success() has to hold.
func waitsForNeeds(cond string) bool {
	return !statusFunctionRe.MatchString(cond) || slices.ContainsFunc(terms(cond), successRe.MatchString)
}

// hasEnvironment: `environment: name`, or a mapping with a name. An expression
// can end in an empty text, and then the job has none. It counts where nox can
// read that a manual start gets a name: there is text beside it, it ends in a
// name whatever comes before, it asks for a manual start first, or it is a value
// of the job's matrix or an input that cannot be empty.
func (wf dispatchWorkflow) hasEnvironment(j *yaml.Node) bool {
	n := resolved(mappingValue(j, "environment"))
	if n != nil && n.Kind == yaml.MappingNode {
		n = mappingValue(n, "name")
	}
	name := scalar(n)
	if !strings.HasPrefix(name, "${{") || !strings.HasSuffix(name, "}}") {
		return name != ""
	}
	if m := inputRe.FindStringSubmatch(name); len(m) == 2 {
		return inputIsSet(resolved(mappingValue(wf.inputs, m[1])))
	}
	if m := matrixRe.FindStringSubmatch(name); len(m) == 2 {
		return matrixIsSet(resolved(mappingValue(resolved(mappingValue(j, "strategy")), "matrix")), m[1])
	}
	return namedRe.MatchString(name)
}

var (
	inputRe  = regexp.MustCompile(`^\$\{\{\s*(?:github\.event\.)?inputs\.([\w-]+)\s*\}\}$`)
	matrixRe = regexp.MustCompile(`^\$\{\{\s*matrix\.([\w-]+)\s*\}\}$`)
	namedRe  = regexp.MustCompile(`\|\|\s*'[^']+'\s*\}\}$|` +
		`^\$\{\{\s*github\.event_name\s*==\s*'workflow_dispatch'\s*&&\s*'[^']+'\s*(?:\|\||\}\})`)
)

// inputIsSet: a required input, or a choice. A default can be cleared by whoever
// starts the workflow.
func inputIsSet(input *yaml.Node) bool {
	return scalar(mappingValue(input, "required")) == "true" ||
		scalar(mappingValue(input, "type")) == "choice" && allNamed(mappingValue(input, "options"))
}

// matrixIsSet reports whether every job of the matrix has a text under key:
// each value is one, and so is that of every entry under include. A key that only
// include has reaches every job only where the matrix has nothing else.
func matrixIsSet(matrix *yaml.Node, key string) bool {
	values, include := mappingValue(matrix, key), resolved(mappingValue(matrix, "include"))
	if values != nil && !allNamed(values) || values == nil && (include == nil || len(matrix.Content) > 2) {
		return false
	}
	if include == nil {
		return true
	}
	return include.Kind == yaml.SequenceNode && !slices.ContainsFunc(include.Content, func(entry *yaml.Node) bool {
		entry = resolved(entry)
		own := mappingValue(entry, key)
		// An entry that names no key of the matrix adds to the jobs there are, and
		// they keep their value. Any other can be a job of its own.
		if own == nil && values != nil {
			return namesKeyOf(matrix, entry)
		}
		return !allNamed(own)
	})
}

// namesKeyOf reports whether an entry under include sets a key the matrix has.
func namesKeyOf(matrix, entry *yaml.Node) bool {
	if entry == nil || entry.Kind != yaml.MappingNode {
		return true
	}
	for i := 0; i+1 < len(entry.Content); i += 2 {
		if mappingValue(matrix, entry.Content[i].Value) != nil {
			return true
		}
	}
	return false
}

// allNamed reports whether n is a text, or a list of them, written out.
func allNamed(n *yaml.Node) bool {
	texts := scalars(n)
	return len(texts) > 0 && !slices.ContainsFunc(texts, func(s string) bool { return s == "" || strings.Contains(s, "${{") })
}

// harm says what the job can do, or "" when nothing on the list.
func (wf dispatchWorkflow) harm(j *yaml.Node, secretForAll bool) string {
	perms := mappingValue(j, "permissions")
	if perms == nil {
		perms = wf.permissions
	}
	if why := permissionHarm(resolved(perms)); why != "" {
		return why
	}
	if secretForAll || readsSecret(j, map[*yaml.Node]bool{}) || scalar(mappingValue(j, "secrets")) == "inherit" {
		return "is handed a secret"
	}
	runsOn := resolved(mappingValue(j, "runs-on"))
	if runsOn != nil && runsOn.Kind == yaml.MappingNode {
		runsOn = mappingValue(runsOn, "labels")
	}
	matrix := resolved(mappingValue(resolved(mappingValue(j, "strategy")), "matrix"))
	read := map[string]bool{} // the matrix values already looked at
	if slices.ContainsFunc(scalars(runsOn), func(l string) bool { return selfHosted(l, matrix, read) }) {
		return "runs on a self-hosted runner"
	}
	return ""
}

func permissionHarm(perms *yaml.Node) string {
	const byDefault = "sets no permissions, so the repository's default decides"
	if perms == nil {
		return byDefault
	}
	if perms.Kind != yaml.MappingNode {
		switch strings.ToLower(perms.Value) {
		case "read-all":
			return ""
		case "write-all":
			return "can write everything (write-all)"
		}
		return byDefault
	}
	for _, scope := range harmfulScopes {
		if strings.EqualFold(scalar(mappingValue(perms, scope)), "write") {
			return "can write " + scope
		}
	}
	return ""
}

var (
	textRe    = regexp.MustCompile(`(?:\[\s*)?'[^']*'`)
	secretsRe = regexp.MustCompile(`(?i)(?:^|[^.\w-])secrets\b(?:\s*\.\s*([\w-]+)|\s*\[\s*'([\w-]+)'\s*\])?`)
)

// readsSecret reports whether an expression below n names a secret other than
// GITHUB_TOKEN, whose rights the permissions decide. `secrets` by itself, as in
// toJSON(secrets), is all of them.
//
// read holds the nodes already looked at: an anchor used many times is read once.
func readsSecret(n *yaml.Node, read map[*yaml.Node]bool) bool {
	if n == nil || read[n] {
		return false
	}
	read[n] = true
	if n.Kind == yaml.AliasNode {
		return readsSecret(n.Alias, read)
	}
	for _, expr := range expressions(n.Value) {
		for _, m := range secretsRe.FindAllStringSubmatch(withoutTexts(expr), -1) {
			if !strings.EqualFold(m[1]+m[2], "GITHUB_TOKEN") {
				return true
			}
		}
	}
	return slices.ContainsFunc(n.Content, func(c *yaml.Node) bool { return readsSecret(c, read) })
}

// withoutTexts returns expr without its quoted texts. One in square brackets
// stays: secrets['NAME'] reads that secret.
func withoutTexts(expr string) string {
	return textRe.ReplaceAllStringFunc(expr, func(text string) string {
		if text[0] == '[' {
			return text
		}
		return "''"
	})
}

// expressions returns the text of every ${{ … }} in s. A `}}` inside a quoted
// text does not end one.
func expressions(s string) []string {
	var out []string
	for {
		_, rest, ok := strings.Cut(s, "${{")
		if !ok {
			return out
		}
		end, quoted := len(rest), false
		for i := 0; i < len(rest); i++ {
			if rest[i] == '\'' {
				quoted = !quoted
			}
			if !quoted && strings.HasPrefix(rest[i:], "}}") {
				end = i
				break
			}
		}
		out = append(out, rest[:end])
		s = rest[end:]
	}
}

var eventTermRe = regexp.MustCompile(`(?i)^\(?\s*github\.event_name\s*(==|!=)\s*'([a-z_]+)'\s*\)?$`)

// bracketAround reports whether an && or || stands inside brackets, where the parts
// beside it do not have to hold by themselves: !(a && b).
func bracketAround(cond string) bool {
	depth := 0
	for i := range len(cond) {
		switch cond[i] {
		case '(':
			depth++
		case ')':
			depth--
		case '&', '|':
			if depth > 0 {
				return true
			}
		}
	}
	return false
}

// bare is a condition without the ${{ }} around it.
func bare(cond string) string {
	cond = strings.TrimSpace(cond)
	if strings.HasPrefix(cond, "${{") && strings.HasSuffix(cond, "}}") {
		cond = cond[3 : len(cond)-2]
	}
	return cond
}

// terms returns the parts of a condition that all have to hold, or nil when it
// is not a plain row of them.
func terms(cond string) []string {
	cond = bare(cond)
	if strings.Contains(cond, "||") || strings.Contains(cond, "${{") || bracketAround(cond) {
		return nil
	}
	parts := strings.Split(cond, "&&")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

// skippedOnDispatch reports whether a job's if: rules a manual start out: in each
// of its alternatives, one part that has to hold is false, names another event or
// excludes this one. GitHub compares texts without regard to case.
func skippedOnDispatch(cond string) bool {
	cond = bare(cond)
	if bracketAround(cond) {
		return false
	}
	for _, alternative := range strings.Split(cond, "||") {
		if !slices.ContainsFunc(terms(alternative), func(term string) bool {
			m := eventTermRe.FindStringSubmatch(term)
			if len(m) != 3 {
				return strings.EqualFold(term, "false")
			}
			excludes, names := m[1] == "!=", strings.EqualFold(m[2], "workflow_dispatch")
			return excludes == names
		}) {
			return false
		}
	}
	return true
}

// resolved follows a YAML alias to what it stands for.
func resolved(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i < 8; i++ {
		n = n.Alias
	}
	return n
}

// scalars reads a single text or a list of them.
func scalars(n *yaml.Node) []string {
	n = resolved(n)
	if n == nil || n.Kind != yaml.SequenceNode {
		if s := scalar(n); s != "" {
			return []string{s}
		}
		return nil
	}
	var out []string
	for _, c := range n.Content {
		out = append(out, scalar(c))
	}
	return out
}

// matrixKeyRe is a use of a matrix value, matrix.key or matrix['key'], and the
// field read of it.
var matrixKeyRe = regexp.MustCompile(`\bmatrix\s*(?:\.\s*([\w-]+)|\[\s*'([^']+)'\s*\])(?:\s*\.\s*([\w-]+))?`)

// selfHosted reports whether a runner label is self-hosted, or an expression that
// can become it: by a text written in it, or by a value of the matrix.
func selfHosted(label string, matrix *yaml.Node, read map[string]bool) bool {
	if strings.EqualFold(label, "self-hosted") {
		return true
	}
	for _, expr := range expressions(label) {
		if selfHostedRe.MatchString(expr) {
			return true
		}
		for _, m := range matrixKeyRe.FindAllStringSubmatch(expr, -1) {
			if read[m[0]] {
				continue
			}
			read[m[0]] = true
			if slices.ContainsFunc(matrixTexts(matrix, m[1]+m[2], m[3]), selfHostedRe.MatchString) {
				return true
			}
		}
	}
	return false
}

// selfHostedRe is the label as a whole text, or as one of a list in JSON.
var selfHostedRe = regexp.MustCompile(`(?i)(?:^|['"])self-hosted(?:$|['"])`)

// matrixTexts returns every text the matrix has under key, or under that field of
// the values there.
func matrixTexts(matrix *yaml.Node, key, field string) []string {
	read := map[*yaml.Node]bool{}
	var out []string
	add := func(n *yaml.Node) {
		if n = resolved(n); n == nil {
			return
		}
		if field == "" {
			out = append(out, texts(n, read)...)
			return
		}
		values := []*yaml.Node{n}
		if n.Kind == yaml.SequenceNode {
			values = n.Content
		}
		for _, v := range values {
			out = append(out, texts(mappingValue(resolved(v), field), read)...)
		}
	}
	add(mappingValue(matrix, key))
	if include := resolved(mappingValue(matrix, "include")); include != nil {
		for _, entry := range include.Content {
			add(mappingValue(resolved(entry), key))
		}
	}
	return out
}

// texts returns every text below n, each anchor read once.
func texts(n *yaml.Node, read map[*yaml.Node]bool) []string {
	if n = resolved(n); n == nil || read[n] {
		return nil
	}
	read[n] = true
	var out []string
	if s := scalar(n); s != "" {
		out = append(out, s)
	}
	for _, c := range n.Content {
		out = append(out, texts(c, read)...)
	}
	return out
}
