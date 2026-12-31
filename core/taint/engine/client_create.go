package engine

import (
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

// givenToURI returns the names that choose where a client goes that is made for one request
// and gets no value itself, RestClient.create().post().uri(at).body(v): those given to uri
// (#1603). It answers only if each client that the statement makes is of this form. In any
// other the address may come from elsewhere, as in create().mutate().baseUrl(v), and the
// whole statement counts.
func givenToURI(sink *taint.Sink, st *taint.Statement, rawCall string) (names []string, ok bool) {
	if sink.Call != "RestClient.create" && sink.Call != "WebClient.create" {
		return nil, false
	}
	clients := len(callsOf(st, []string{rawCall}))
	for _, call := range callsOf(st, st.Calls) {
		rest, behind := strings.CutPrefix(call.name, rawCall+".")
		if !behind {
			continue
		}
		parts := strings.Split(rest, ".")
		switch {
		case len(parts) > 1 && parts[1] != "uri":
			return nil, false
		case len(parts) == 2 && call.args.ArgCount == 0:
			return nil, false
		case len(parts) == 2:
			names = append(names, call.args.TaintedArgVars...)
			clients--
		}
	}
	return names, clients == 0
}
