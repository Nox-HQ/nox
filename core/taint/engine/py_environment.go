package engine

import (
	"slices"

	"github.com/nox-hq/nox/core/taint"
)

// The environment a Python program is started with is not its command (#1547):
//
//	def execute(command, env=None):
//	    subprocess.run(command, shell=True, env=env)
//
//	execute(hook, env=os.environ.copy())
//
// A value handed over by its parameter's name is followed into the function, but not if it
// only gets into env= there. Handed over by its place, or in one function, it is reported.

// onlyEnvironment reports whether a call that starts a program gets the variable in env=
// and in no other argument.
func onlyEnvironment(lang string, sink *taint.Sink, info taint.SinkArgInfo, name string) bool {
	if lang != "python" || info.Repeated || !argvExec[canonicalSuffix(sink.Call)] || !slices.Contains(info.KeywordVars["env"], name) {
		return false
	}
	for _, slot := range info.PositionalVars {
		if slices.Contains(slot, name) {
			return false
		}
	}
	for keyword, vars := range info.KeywordVars { // in any order: one decides
		if keyword != "env" && slices.Contains(vars, name) {
			return false
		}
	}
	return true
}

// environmentLast puts the variables that a program start only gets in env= behind the
// others: one flow is reported for a call, and it has to be the command's.
func environmentLast(lang string, sink *taint.Sink, info taint.SinkArgInfo, vars []string) []string {
	if lang != "python" || len(info.KeywordVars["env"]) == 0 {
		return vars
	}
	vars = slices.Clone(vars)
	rank := map[string]int{}
	for _, v := range vars {
		if onlyEnvironment(lang, sink, info, v) {
			rank[v] = 1
		}
	}
	slices.SortStableFunc(vars, func(a, b string) int { return rank[a] - rank[b] })
	return vars
}

// handedByName reports whether a call hands over the parameter at an index by its name.
func handedByName(named map[string]string, sum *funcSummary, at int) bool {
	if at >= len(sum.params) {
		return false
	}
	_, ok := named[sum.params[at]]
	return ok
}

// argvExec are the calls that take a program as a list.
var argvExec = map[string]bool{
	"subprocess.run": true, "subprocess.call": true, "subprocess.Popen": true, "subprocess.check_output": true, "subprocess.check_call": true,
}
