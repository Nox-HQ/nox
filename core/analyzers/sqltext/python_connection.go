package sqltext

import "github.com/nox-hq/nox/core/internal/workcount"

// The connection of sqlite3 runs a query and gives back a cursor, never a text. Where the code
// says that an object is one, its result may go anywhere, as in dict(conn.execute(…)) (#1563).

// sqliteRuns are the methods of sqlite3.Connection that run a text.
var sqliteRuns = map[string]bool{"execute": true, "executemany": true, "executescript": true}

// byConnection reports a query that is run by a parameter which the function declares as a
// sqlite3.Connection and never sets again.
func (p *pyTexts) byConnection(call int32) bool {
	of := p.kids[p.kids[call][0]]
	if len(of) != 2 || p.nodes[of[0]].Kind != "identifier" || !sqliteRuns[p.text(of[1])] {
		return false
	}
	name := pyName{p.scope[of[0]], p.text(of[0])}
	known, ok := p.connections[name]
	if !ok {
		known = p.importsSQLite() && p.isConnection(name)
		p.connections[name] = known
	}
	return known
}

func (p *pyTexts) isConnection(name pyName) bool {
	if p.nodes[name.fn].Kind != "function_definition" {
		return false
	}
	declared := false
	uses := p.within(name.name, int(p.nodes[name.fn].Start), int(p.nodes[name.fn].End))
	workcount.Add(workcount.UseScan, len(uses))
	for _, at := range uses {
		parent := p.nodes[at].Parent
		switch kind := p.nodes[parent].Kind; kind {
		case "typed_parameter", "typed_default_parameter":
			list := p.nodes[parent].Parent
			if p.nodes[list].Parent != name.fn || p.kids[parent][0] != at || p.text(p.kids[parent][1]) != "sqlite3.Connection" {
				return false
			}
			declared = true
		case "attribute":
			method := sqliteRuns[p.text(p.kids[parent][1])]
			if p.kids[parent][0] != at || method && p.nodes[p.nodes[parent].Parent].Kind != "call" {
				return false // another object's, or a method that is set
			}
		case "argument_list":
			if p.called(p.nodes[parent].Parent) == "setattr" {
				return false
			}
		case "with_item":
		default:
			if !pyReads[kind] {
				return false
			}
		}
	}
	return declared
}

// importsSQLite reports a file in which sqlite3 is the module of that name and nothing else:
// imported at the top, and only ever asked for what it holds.
func (p *pyTexts) importsSQLite() bool {
	if p.sqlite == nil {
		yes := p.onlySQLite()
		p.sqlite = &yes
	}
	return *p.sqlite
}

// typeReads are the places where sqlite3.Connection is named and not set.
var typeReads = map[string]bool{"type": true, "call": true, "argument_list": true, "binary_operator": true}

func (p *pyTexts) onlySQLite() bool {
	workcount.Add(workcount.UseScan, len(p.nodes))
	for i := range p.nodes {
		if p.nodes[i].Kind == "wildcard_import" {
			return false // it may bring a name of its own
		}
	}
	imported := false
	for _, at := range p.names["sqlite3"] {
		parent := p.nodes[at].Parent
		up := p.nodes[parent].Parent
		switch p.nodes[parent].Kind {
		case "dotted_name":
			if p.text(parent) != "sqlite3" || p.nodes[up].Kind != "import_statement" || p.nodes[p.nodes[up].Parent].Kind != "module" {
				return false
			}
			imported = true
		case "attribute":
			if p.kids[parent][0] != at || p.text(p.kids[parent][1]) == "Connection" && !typeReads[p.nodes[up].Kind] {
				return false
			}
		default:
			return false
		}
	}
	return imported
}
