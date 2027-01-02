package engine

import (
	"bytes"
	"regexp"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// Ruby's require runs a file. The one of Rails' params takes a part of the request:
//
//	@user.update(params.require(:user).permit(:name))

// paramsReads are the places where the name params is read and not given a meaning.
var paramsReads = map[string]bool{
	"argument_list": true, "interpolation": true, "pair": true, "binary": true, "unary": true, "conditional": true,
	"if": true, "unless": true, "if_modifier": true, "unless_modifier": true, "then": true, "else": true, "body_statement": true,
	"block_body": true, "array": true, "hash_splat_argument": true, "parenthesized_statements": true,
}

// plainReceivers are what a call of require may stand behind without being taken for one of
// params: the engine names params[:a].require the same.
var plainReceivers = map[string]bool{"identifier": true, "constant": true, "scope_resolution": true, "call": true, "self": true}

// loadsFile are the methods of Ruby that run a file.
var loadsFile = map[string]bool{"require": true, "require_relative": true, "load": true}

// matchSets finds a match that may set locals: /(?<n>.*)/ =~ v and /(?'n'.*)/ =~ v set n. Which
// ones is not followed: a file with any match, or any group with a name, is left as it was.
var matchSets = regexp.MustCompile(`=~|\(\?(?:<[^=!]|')`)

// attachRailsRequire marks the functions of a Ruby file in which params only ever is the
// request of Rails. A file that lets every field through with permit!, or loads a file by
// anything but its name, is left as it was.
func attachRailsRequire(units []taint.Unit, content []byte) {
	if !bytes.Contains(content, []byte("params")) || !bytes.Contains(content, []byte(".require")) ||
		bytes.Contains(content, []byte("permit!")) || matchSets.Match(content) ||
		!onlyRailsParams(content) {
		return
	}
	for i := range units {
		units[i].RailsRequire = true
	}
}

func onlyRailsParams(content []byte) bool {
	tree := FileSyntaxTree("", lexctx.LangRuby, content)
	if tree == nil {
		return false
	}
	workcount.Add(workcount.UseScan, len(tree.Nodes))
	hasReceiver, ofParams := make([]bool, len(tree.Nodes)), make([]bool, len(tree.Nodes)) // it stands before the method
	loads := make([]bool, len(tree.Nodes))
	for i := range tree.Nodes {
		n := &tree.Nodes[i]
		if n.Parent < 0 || !n.Named {
			continue
		}
		parent := &tree.Nodes[n.Parent]
		if parent.Kind == "call" && n.Field == "receiver" {
			hasReceiver[n.Parent] = true
		}
		text := content[n.Start:n.End]
		if parent.Kind == "argument_list" && loads[parent.Parent] && (n.Kind != "string" || bytes.Contains(text, []byte("#{"))) {
			return false
		}
		switch n.Kind {
		case "identifier":
			if parent.Kind == "call" && n.Field == "method" {
				loads[n.Parent] = loadsFile[string(text)] && !ofParams[n.Parent]
			}
			if string(text) != "params" {
				continue
			}
			ofParams[n.Parent] = parent.Kind == "call" && n.Field == "receiver"
			switch {
			case parent.Kind == "call" && (n.Field == "receiver" || hasReceiver[n.Parent] && parent.Field != "left"), // params.a, request.params
				parent.Kind == "element_reference" && n.Field == "object",
				(parent.Kind == "assignment" || parent.Kind == "operator_assignment") && n.Field == "right",
				paramsReads[parent.Kind]:
			default:
				return false
			}
		case "instance_variable", "class_variable", "global_variable":
			if string(bytes.TrimLeft(text, "@$")) == "params" {
				return false
			}
		case "hash_key_symbol":
			if string(text) == "params" && parent.Kind == "keyword_pattern" {
				return false // in { params: }
			}
		case "simple_symbol", "string":
			// attr_reader :params, define_method("params")
			if parent.Kind == "argument_list" && string(bytes.Trim(text, `:"'`)) == "params" {
				return false
			}
		}
		if parent.Kind == "call" && n.Field == "receiver" && !plainReceivers[n.Kind] && requires(content[n.End:]) {
			return false
		}
	}
	return true
}

// requires reports code that goes on with a call of require.
func requires(rest []byte) bool {
	rest = bytes.TrimLeft(rest, anyBlank)
	rest = bytes.TrimLeft(rest, "&.")
	return bytes.HasPrefix(bytes.TrimLeft(rest, anyBlank), []byte("require"))
}

// takesPart reports the call of Rails' require, which is no sink.
func takesPart(lang, rawCall string, sink *taint.Sink, rails bool) bool {
	return rails && lang == "ruby" && sink.Call == "require" && rawCall == "params.require"
}
