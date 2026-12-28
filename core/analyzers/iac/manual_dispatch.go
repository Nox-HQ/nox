package iac

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/internal/workcount"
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
//
// What a job does is often decided by an expression. nox reads the plain ones
// named at skippedOnDispatch, waitsForNeeds and hasEnvironment. Any other is taken
// as the case that is reported.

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
	selfHosted  bool                // the file mentions such a runner somewhere
	jobsOpen    bool                // see jobsCanOpen
	secretFree  map[*yaml.Node]bool // read already, and names no secret
	// By their names in lower case, as GitHub compares them.
	given        map[string]bool // the inputs that always have a written value, see isGiven
	environments map[string]bool // those of type environment
}

// readDispatchWorkflow parses content; ok is false when it is not one YAML
// document with events and jobs, or names a manual start in a list. triggerLine is 0 when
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
		selfHosted:  selfHostedRe.Match(content),
		secretFree:  map[*yaml.Node]bool{},
	}
	on := resolved(mappingValue(docs[0], "on"))
	if on == nil || on.Kind != yaml.MappingNode && slices.Contains(scalars(on), "workflow_dispatch") {
		return dispatchWorkflow{}, false
	}
	for i := 0; on.Kind == yaml.MappingNode && i+1 < len(on.Content); i += 2 {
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
	if wf.isTooLarge() {
		return dispatchWorkflow{}, false
	}
	wf.given, wf.environments = givenInputs(wf.inputs)
	wf.jobsOpen = wf.jobsCanOpen()
	return wf, true
}

// maxDispatchText bounds the text read to decide a workflow, each part counted for every
// job that names it: many jobs can share a list by an alias. GitHub's own limit is 256
// jobs of a matrix, so no workflow that runs comes near. What is larger stays reported.
const maxDispatchText = 4 << 20

func (wf dispatchWorkflow) isTooLarge() bool {
	known := map[*yaml.Node]int{}
	inputs := textSize(wf.inputs, known)
	total := 0
	for _, j := range wf.jobs {
		if j == nil {
			continue
		}
		total += len(j.Content) + inputs
		for _, part := range []string{"runs-on", "strategy", "needs", "environment"} {
			total += textSize(mappingValue(j, part), known)
		}
		if total > maxDispatchText {
			return true
		}
	}
	return false
}

// textSize is how much text n holds, what an alias stands for counted each time, up to
// a little over maxDispatchText. known holds the answers so far.
func textSize(n *yaml.Node, known map[*yaml.Node]int) int {
	if n = resolved(n); n == nil {
		return 0
	}
	if size, ok := known[n]; ok {
		return size
	}
	known[n] = 0 // ends a circle
	size := len(n.Value) + 1
	for _, c := range n.Content {
		size = min(size+textSize(c, known), maxDispatchText+1)
	}
	known[n] = size
	return size
}

// unapprovedHarm returns the first job that can do harm without an approval,
// and what it can do; "" when there is none.
func (wf dispatchWorkflow) unapprovedHarm() (job, harm string) {
	approved := map[string]bool{}
	secretForAll := readsSecret(wf.env, wf.secretFree)
	for _, name := range wf.names {
		j := wf.jobs[name]
		if wf.approved(name, approved) {
			continue
		}
		if why := wf.harm(j, secretForAll); why != "" {
			return name, why
		}
	}
	return "", ""
}

// approved reports whether a manual start alone doesn't run the job: an environment has
// to let it, or its condition skips it, or either is so for a job it needs. A job whose if: calls a status function can run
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
	case wf.hasEnvironment(j), skippedOnDispatch(scalar(mappingValue(j, "if"))):
		known[name] = true
	case waitsForNeeds(scalar(mappingValue(j, "if"))):
		known[name] = slices.ContainsFunc(scalars(mappingValue(j, "needs")), func(need string) bool {
			return wf.approved(need, known)
		})
	}
	return known[name]
}

var statusFunctionRe = regexp.MustCompile(`(?i)\b(?:always|failure|cancelled|success)\s*\(`)

// waitsForNeeds reports whether a job with this if: runs only when the jobs it
// needs have succeeded, which a status function can change.
func waitsForNeeds(cond string) bool { return !statusFunctionRe.MatchString(cond) }

// hasEnvironment: `environment: name`, or a mapping with a name, that holds the job back.
// GitHub makes an environment that doesn't exist, without a reviewer, so the name has to
// be one of those written in the file. An expression in it may compare whatever it likes,
// but hand on only written texts and inputs with given values, and not end empty. Any
// other value, also one that is fixed elsewhere (vars, a matrix, another job), counts as
// no environment, and the job stays reported.
func (wf dispatchWorkflow) hasEnvironment(j *yaml.Node) bool {
	n := resolved(mappingValue(j, "environment"))
	if n != nil && n.Kind == yaml.MappingNode {
		n = mappingValue(n, "name")
	}
	name := strings.TrimSpace(scalar(n))
	if namedFirstRe.MatchString(name) && strings.Count(name, "${{") == 1 && strings.HasSuffix(name, "}}") {
		return true
	}
	found := expressions(name)
	if slices.ContainsFunc(found, wf.handsOnUnwritten) {
		return false
	}
	if strings.TrimSpace(expressionRe.ReplaceAllString(name, "")) != "" {
		// With text beside it, an environment chosen from the repository's is another one.
		return !slices.ContainsFunc(found, wf.namesEnvironment)
	}
	if len(found) != 1 {
		return false
	}
	last := strings.TrimSpace(found[0][strings.LastIndex(found[0], "||")+1:])
	last = strings.TrimSpace(strings.TrimPrefix(last, "|"))
	return writtenRe.MatchString(last) || inputValueRe.FindString(last) == last && last != ""
}

// handsOnUnwritten reports whether expression e can end in a text that isn't written in
// the file: a free input, a variable, something of the run or of another job. What it
// only compares or tests doesn't count, and neither does an input with given values.
func (wf dispatchWorkflow) handsOnUnwritten(e string) bool {
	rest := testRe.ReplaceAllString(comparisonRe.ReplaceAllString(e, ""), "")
	rest = inputValueRe.ReplaceAllStringFunc(rest, func(ref string) string {
		if wf.isGiven(inputValueRe.FindStringSubmatch(ref)[1]) {
			return ""
		}
		return ref
	})
	return wordRe.MatchString(textRe.ReplaceAllString(rest, ""))
}

// namesEnvironment reports whether e hands on an input that is one of the repository's
// environments.
func (wf dispatchWorkflow) namesEnvironment(e string) bool {
	return slices.ContainsFunc(inputValueRe.FindAllStringSubmatch(comparisonRe.ReplaceAllString(e, ""), -1), func(m []string) bool {
		return wf.environments[strings.ToLower(m[1])]
	})
}

// isGiven reports whether the input always has a value, and one of those written in the
// file or an environment of the repository.
func (wf dispatchWorkflow) isGiven(name string) bool { return wf.given[strings.ToLower(name)] }

func givenInputs(inputs *yaml.Node) (given, environments map[string]bool) {
	given, environments = map[string]bool{}, map[string]bool{}
	if inputs == nil || inputs.Kind != yaml.MappingNode {
		return given, environments
	}
	for i := 1; i < len(inputs.Content); i += 2 {
		input := resolved(inputs.Content[i])
		name := strings.ToLower(inputs.Content[i-1].Value)
		switch scalar(mappingValue(input, "type")) {
		case "choice":
			given[name] = allNamed(scalars(mappingValue(input, "options")))
		case "environment":
			environments[name] = true
			given[name] = scalar(mappingValue(input, "required")) == "true"
		}
	}
	return given, environments
}

const (
	// valueText is a value by its name: github.ref, matrix['os'], inputs[vars.KEY].
	valueText = `(?:[\w.-]|\[[^\]]*\])+`
	// writtenText is one written into the expression.
	writtenText = `(?:'[^']*'|\b(?:true|false|null|\d+)\b)`
)

var (
	// comparisonRe is a value compared with a written text, or one that only decides whether
	// what follows it counts (inputs.production && …); testRe is a function that only tests.
	comparisonRe = regexp.MustCompile(valueText + `\s*(?:==|!=)\s*` + writtenText + `|` + writtenText + `\s*(?:==|!=)\s*` + valueText + `|` + valueText + `\s*&&`)
	testRe       = regexp.MustCompile(`(?i)\b(?:contains|startsWith|endsWith)\s*\([^()]*\)`)
	inputValueRe = regexp.MustCompile(`(?i)\b(?:github\.event\.)?inputs(?:\.|\[\s*')([\w-]+)(?:'\s*\])?`)
	wordRe       = regexp.MustCompile(`\w`)
	writtenRe    = regexp.MustCompile(`^'[^']+'$`)
)

// isFreeText: an input is a text of one's own, unless its type leaves only given values.
func isFreeText(input *yaml.Node) bool {
	switch scalar(mappingValue(input, "type")) {
	case "choice", "environment", "boolean":
		return false
	}
	return true
}

var (
	// namedFirstRe is the written name a manual start gets, whatever follows for others.
	namedFirstRe = regexp.MustCompile(`^\$\{\{\s*github\.event_name\s*==\s*'workflow_dispatch'\s*&&\s*'[^']+'\s*(?:\|\||\}\})`)
)

func allNamed(texts []string) bool {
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
	if secretForAll || readsSecret(j, wf.secretFree) || scalar(mappingValue(j, "secrets")) == "inherit" {
		return "is handed a secret"
	}
	runsOn := resolved(mappingValue(j, "runs-on"))
	labels := scalars(runsOn)
	if runsOn != nil && runsOn.Kind == yaml.MappingNode {
		labels = append(scalars(mappingValue(runsOn, "labels")), scalars(mappingValue(runsOn, "group"))...)
	}
	if slices.ContainsFunc(labels, func(l string) bool { return strings.Contains(l, "${{") }) {
		// Chosen by an expression: what it can take the label from counts.
		labels = append(labels, matrixValues(j, labels)...)
		names := handedOn(inputNameRe, labels)
		if inputs := wf.inputs; inputs != nil && inputs.Kind == yaml.MappingNode {
			read := map[*yaml.Node]bool{}
			for i := 1; i < len(inputs.Content); i += 2 {
				if !names[anyName] && !names[strings.ToLower(inputs.Content[i-1].Value)] {
					continue
				}
				input := resolved(inputs.Content[i])
				options := mappingValue(input, "options")
				if isFreeText(input) {
					return "runs on a runner that whoever starts it can name"
				}
				labels = append(labels, texts(options, read)...)
				labels = append(labels, texts(mappingValue(input, "default"), read)...)
			}
		}
	}
	if slices.ContainsFunc(labels, func(l string) bool { return selfHostedRe.MatchString(withoutCompared(l)) }) {
		return "runs on a self-hosted runner"
	}
	if slices.ContainsFunc(labels, wf.isUnwrittenRunner) {
		return "runs on a runner that the workflow leaves open"
	}
	return ""
}

// jobValueRe is something of the jobs before: needs.pick.outputs.os, needs.*.outputs.
var jobValueRe = regexp.MustCompile(`(?i)\bneeds(?:\.[\w*-]+|\[[^\]]*\])+`)

// stepValueRe is something that a step of the same job makes.
var stepValueRe = regexp.MustCompile(`(?i)\bsteps(?:\.[\w*-]+|\[[^\]]*\])+`)

// jobsCanOpen reports whether a job before can hand on a runner of one's own. What its
// steps do nox can't read, so this asks the whole file: it mentions a self-hosted runner,
// takes a free text, or has a job whose outputs name something that isn't written in the
// file. Otherwise the job picks among GitHub's own, as one that works out the systems to
// test on does.
func (wf dispatchWorkflow) jobsCanOpen() bool {
	if wf.selfHosted {
		return true
	}
	read := map[*yaml.Node]bool{}
	for _, j := range wf.jobs {
		for _, output := range texts(mappingValue(j, "outputs"), read) {
			if slices.ContainsFunc(expressions(output), func(e string) bool {
				for _, known := range []*regexp.Regexp{stepValueRe, jobValueRe, matrixRe} {
					e = known.ReplaceAllString(e, "")
				}
				return wf.handsOnUnwritten(readValueRe.ReplaceAllString(e, "("))
			}) {
				return true
			}
		}
	}
	if wf.inputs == nil || wf.inputs.Kind != yaml.MappingNode {
		return false
	}
	for i := 1; i < len(wf.inputs.Content); i += 2 {
		if isFreeText(resolved(wf.inputs.Content[i])) {
			return true
		}
	}
	return false
}

// readValueRe are the functions that hand on what they are given. One that puts a text
// together, format or join, makes one that isn't written in the file.
var readValueRe = regexp.MustCompile(`(?i)\b(?:fromJSON|toJSON)\s*\(`)

// isUnwrittenRunner reports whether a label can be a text that isn't written in the
// file, or is put together of parts that can make self-hosted: self-${{ … }}. The values
// of the job's matrix are among the labels already.
func (wf dispatchWorkflow) isUnwrittenRunner(label string) bool {
	if written := expressionRe.Split(label, -1); len(written) > 2 || len(written) == 2 && strings.TrimSpace(strings.Join(written, "")) != "" {
		for i := range written {
			written[i] = regexp.QuoteMeta(strings.TrimSpace(written[i]))
		}
		if regexp.MustCompile("(?i)^" + strings.Join(written, ".*") + "$").MatchString("self-hosted") {
			return true
		}
	}
	return slices.ContainsFunc(expressions(label), func(e string) bool {
		e = matrixRe.ReplaceAllString(readValueRe.ReplaceAllString(e, "("), "")
		if !wf.jobsOpen {
			e = jobValueRe.ReplaceAllString(e, "")
		}
		return wf.handsOnUnwritten(e)
	})
}

// matrixValues are the texts that the matrix of j has for the names the labels can end in.
func matrixValues(j *yaml.Node, labels []string) []string {
	matrix := resolved(mappingValue(resolved(mappingValue(j, "strategy")), "matrix"))
	if matrix == nil {
		return nil
	}
	read := map[*yaml.Node]bool{} // each part once, however often it is named
	names := handedOn(matrixRe, labels)
	if len(names) == 0 {
		return nil
	}
	if matrix.Kind != yaml.MappingNode || names[anyName] {
		return texts(matrix, read)
	}
	var out []string
	take := func(m *yaml.Node) {
		for i := 1; i < len(m.Content); i += 2 {
			if names[strings.ToLower(m.Content[i-1].Value)] {
				out = append(out, texts(m.Content[i], read)...)
			}
		}
	}
	take(matrix)
	include := resolved(mappingValue(matrix, "include"))
	if include == nil || include.Kind != yaml.SequenceNode {
		return append(out, texts(include, read)...)
	}
	for _, entry := range include.Content {
		if entry = resolved(entry); entry != nil && entry.Kind == yaml.MappingNode {
			take(entry)
		}
	}
	return out
}

// References to an input or to a value of the matrix, with what follows them.
var (
	inputNameRe = referenceRe("inputs")
	matrixRe    = referenceRe("matrix")
	// comparedRe ends in a comparison.
	comparedRe = regexp.MustCompile(`(?:==|!=|<|>|<=|>=)\s*(?:github\s*\.\s*event\s*\.\s*)?$`)
	// testsRe ends in a function that only tests its arguments.
	testsRe = regexp.MustCompile(`(?i)\b(?:contains|startsWith|endsWith)\s*\([^()]*$`)
)

// anyName stands for a name that an expression works out, matrix[vars.KEY], or for all of
// them, toJSON(matrix) and matrix.*.
const anyName = "["

func referenceRe(context string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b` + context + `(?:'\s*\])?\s*(?:(?:\.\s*|\[\s*')([\w-]+)(?:'\s*\])?|(\[[^\]]*\]|\.\s*\*)|(\)))` +
		`(?:\s*\.\s*[\w*-]+|\s*\[[^\]]*\])*\s*(==|!=|<|>|&&)?`)
}

// handedOn are the names that re finds in the expressions of texts, in lower case, where
// the expression can end in their text. One that is only compared or tested
// (inputs.size == 'large' && …) chooses and is no value itself.
func handedOn(re *regexp.Regexp, texts []string) map[string]bool {
	names := map[string]bool{}
	for _, s := range texts {
		for _, e := range expressions(s) {
			for _, m := range re.FindAllStringSubmatchIndex(e, -1) {
				before := e[max(0, m[0]-maxTest):m[0]]
				switch {
				case m[8] >= 0 || comparedRe.MatchString(before) || testsRe.MatchString(before):
				case m[4] >= 0 || m[6] >= 0:
					names[anyName] = true
				default:
					names[strings.ToLower(e[m[2]:m[3]])] = true
				}
			}
		}
	}
	return names
}

// maxTest bounds the text read back for such a function.
const maxTest = 256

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
// read holds the nodes already looked at, which named none: one that many jobs share is
// read once.
func readsSecret(n *yaml.Node, read map[*yaml.Node]bool) bool {
	if n == nil || read[n] {
		return false
	}
	read[n] = true
	workcount.Add(workcount.Rescan, 1+len(n.Value))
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

// otherEventFirstRe is a condition that begins with a check for another event, or
// against this one, and has no alternative.
var otherEventFirstRe = regexp.MustCompile(`(?i)^github\.event_name\s*(==|!=)\s*'([a-z_]+)'\s*(?:&&[^|]*)?$`)

// skippedOnDispatch reports whether a job's if: rules a manual start out. GitHub
// compares texts without regard to case.
func skippedOnDispatch(cond string) bool {
	cond = strings.TrimSpace(cond)
	if strings.HasPrefix(cond, "${{") && strings.HasSuffix(cond, "}}") {
		cond = strings.TrimSpace(cond[3 : len(cond)-2])
	}
	m := otherEventFirstRe.FindStringSubmatch(cond)
	return len(m) == 3 && (m[1] == "!=") == strings.EqualFold(m[2], "workflow_dispatch")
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

var (
	expressionRe   = regexp.MustCompile(`\$\{\{(?:'[^']*'|[^'])*?\}\}`)
	comparedTextRe = regexp.MustCompile(`(?:==|!=)\s*'[^']*'|'[^']*'\s*(?:==|!=)`)
)

// withoutCompared is s without the written texts that its expressions only compare with.
// What a script compares with it can also write.
func withoutCompared(s string) string {
	return expressionRe.ReplaceAllStringFunc(s, func(e string) string { return comparedTextRe.ReplaceAllString(e, "") })
}

// selfHostedRe is the label by itself or as a word of an expression.
var selfHostedRe = regexp.MustCompile(`(?i)(?:^|[^\w-])self-hosted(?:[^\w-]|$)`)

// texts returns every text below n, each anchor read once.
func texts(n *yaml.Node, read map[*yaml.Node]bool) []string {
	if n = resolved(n); n == nil || read[n] {
		return nil
	}
	read[n] = true
	workcount.Add(workcount.Rescan, 1+len(n.Value))
	var out []string
	if s := scalar(n); s != "" {
		out = append(out, s)
	}
	for _, c := range n.Content {
		out = append(out, texts(c, read)...)
	}
	return out
}
