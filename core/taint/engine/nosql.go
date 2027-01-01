package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// NoSQL injection (TAINT-015, CWE-943).
//
// A MongoDB filter is a mapping, and its keys may be query operators: a login
// that runs `User.findOne({username: req.body.username, password:
// req.body.password})` matches any account when the body sends
// `{"password": {"$ne": null}}`. The sink is a collection's query method, and
// those methods have the most generic names there are -- `find` is also
// str.find and Array.prototype.find -- so a call is a sink only on a receiver
// this file shows to be a Mongo handle. The catalog names the sinks
// `mongo_collection.<method>`; applyMongoCollections adds that spelling beside
// a call made on such a receiver, the way receiver bindings add theirs.
//
// Which values can carry an operator differs by language, and nosqlReaches
// encodes it:
//
//   - Python: a form field or query-string value is a str, and pymongo reads a
//     non-mapping filter as an _id. Only a JSON body (or a value drawn from
//     one) passed as the filter itself is a mapping the client wrote.
//   - JavaScript: body-parser and Express's query parser both build nested
//     objects (`?user[$ne]=x`), so a request body or query value anywhere in
//     the filter literal can be an operator object. A route parameter, a
//     header and a cookie are strings.
//
// Either way the value must be what the client sent, a request body or
// query; a file's contents or the environment are not.

var (
	// A Python Mongo handle: the client, a database, a collection. montydb's
	// MontyClient serves the same API over a local file.
	pyMongoMaker = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*=\s*(?:await\s+)?(?:[A-Za-z_][\w.]*\.)?` +
		`(MongoClient|AsyncIOMotorClient|MotorClient|AsyncMongoClient|MontyClient|PyMongo)\s*\(`)
	// A local drawn from a handle by attribute, subscript or get_*():
	// `db = client.shop`, `users = db["users"]`, `c = db.get_collection("x")`.
	pyMongoDerived = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*[.\[]`)

	// A file that talks to MongoDB through mongoose or the driver.
	jsMongoImport = regexp.MustCompile(`(?:require\s*\(\s*|from\s+)['"](?:mongoose|mongodb)['"]`)
	// A Mongoose model made in this file: `const User = mongoose.model(...)`,
	// `model(...)` destructured from mongoose.
	jsMongooseModel = regexp.MustCompile(`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:mongoose\s*\.\s*)?model\s*(?:<[^>]*>)?\s*\(`)
	// A model loaded from the project's models directory. A Sequelize or
	// TypeORM model lives there too, so this counts only in a Mongo file.
	jsModelRequire = regexp.MustCompile(`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"][^'"]*\bmodels?\b[^'"]*['"]\s*\)`)
	jsModelImport  = regexp.MustCompile(`import\s+([A-Za-z_$][\w$]*)\s+from\s+['"][^'"]*\bmodels?\b[^'"]*['"]`)
	jsModelNamed   = regexp.MustCompile(`import\s*(?:type\s+)?\{([^}]*)\}\s*from\s+['"][^'"]*\bmodels?\b[^'"]*['"]`)
	// A Mongoose Model typed field or parameter, which NestJS injects:
	// `private readonly userModel: Model<UserDocument>`.
	jsModelTyped = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*:\s*(?:mongoose\s*\.\s*)?Model\s*<`)
	// A driver collection: `const users = db.collection('users')`.
	jsCollectionMade = regexp.MustCompile(`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?[\w$.]*\.collection\s*\(`)
	// Firestore names its collections the same way and is not Mongo.
	jsFirestore = regexp.MustCompile(`firebase|firestore`)
)

// pythonMongoHandles returns the locals that hold a Mongo client, database or
// collection.
func pythonMongoHandles(content []byte) map[string]bool {
	lines := strings.Split(string(content), "\n")
	out := map[string]bool{}
	for _, line := range lines {
		if m := pyMongoMaker.FindStringSubmatch(line); m != nil {
			out[m[1]] = true
		}
	}
	if len(out) == 0 {
		return out
	}
	// A database drawn from a client, then a collection from the database:
	// iterate until nothing new is bound.
	for changed := true; changed; {
		changed = false
		for _, line := range lines {
			m := pyMongoDerived.FindStringSubmatch(line)
			if len(m) == 3 && out[m[2]] && !out[m[1]] {
				out[m[1]] = true
				changed = true
			}
		}
	}
	return out
}

// javascriptMongoHandles returns the locals that hold a Mongoose model or a
// driver collection, and whether an inline `x.collection(...)` is Mongo's.
func javascriptMongoHandles(content []byte) (map[string]bool, bool) {
	out := map[string]bool{}
	for _, m := range jsMongooseModel.FindAllSubmatch(content, -1) {
		if strings.Contains(string(m[0]), "mongoose") || jsMongoImport.Match(content) {
			out[string(m[1])] = true
		}
	}
	if !jsMongoImport.Match(content) || jsFirestore.Match(content) {
		return out, false
	}
	for _, re := range []*regexp.Regexp{jsModelRequire, jsModelImport, jsCollectionMade, jsModelTyped} {
		for _, m := range re.FindAllSubmatch(content, -1) {
			out[string(m[1])] = true
		}
	}
	for _, m := range jsModelNamed.FindAllSubmatch(content, -1) {
		for _, name := range strings.Split(string(m[1]), ",") {
			// `User`, `User as U`: the local is the last word.
			if f := strings.Fields(name); len(f) > 0 {
				out[f[len(f)-1]] = true
			}
		}
	}
	return out, true
}

// applyMongoCollections records `mongo_collection.<method>` beside every call
// made on a Mongo handle, with the call's argument record, so the catalog's
// sinks match it and the gate reads the same arguments.
func applyMongoCollections(drafts []unitDraft, lang lexctx.Lang, content []byte) {
	var handles map[string]bool
	inlineCollection := false
	switch lang {
	case lexctx.LangPython:
		handles = pythonMongoHandles(content)
	case lexctx.LangJavaScript:
		handles, inlineCollection = javascriptMongoHandles(content)
	default:
		return
	}
	isMongo := func(call string) (string, bool) {
		segs := strings.Split(call, ".")
		if len(segs) < 2 {
			return "", false
		}
		method := segs[len(segs)-1]
		if segs[0] == "this" && len(segs) > 2 {
			segs = segs[1:] // a field: this.userModel.findOne
		}
		for i, seg := range segs[:len(segs)-1] {
			switch {
			case i == 0 && handles[seg]:
				return method, true
			case lang == lexctx.LangPython && pyMongoClients[seg]:
				return method, true
			case inlineCollection && seg == "collection" && i == len(segs)-2:
				return method, true
			}
		}
		return "", false
	}
	for i := range drafts {
		for j := range drafts[i].stmts {
			st := &drafts[i].stmts[j]
			for _, call := range st.calls {
				method, ok := isMongo(call)
				if !ok {
					continue
				}
				key := "mongo_collection." + method
				if !slices.Contains(st.calls, key) {
					st.calls = append(st.calls, key)
				}
				if info, has := st.sinkArgs[call]; has {
					if _, exists := st.sinkArgs[key]; !exists {
						st.sinkArgs[key] = info
					}
				}
			}
		}
	}
}

// pyMongoClients are the constructors whose inline chain is a handle:
// `MongoClient(uri).shop.users.find_one(q)`.
var pyMongoClients = map[string]bool{
	"MongoClient": true, "AsyncIOMotorClient": true, "MotorClient": true, "AsyncMongoClient": true, "MontyClient": true,
}

// nosqlReaches reports whether the tainted value v reaches the filter as
// something that can carry an operator. See the package note above.
func nosqlReaches(lang string, unit *taint.Unit, info taint.SinkArgInfo, v string, ti taintInfo) bool {
	if len(info.PositionalArgs) == 0 {
		return false
	}
	inSlot0 := inlineOperandName(0) == v ||
		(len(info.PositionalVars) > 0 && slices.Contains(info.PositionalVars[0], v))
	if !inSlot0 {
		return false
	}
	if (lang == "python" || lang == "py") && inlineOperandName(0) != v && !usedWhole(info.PositionalArgs[0], v) {
		return false // one field of a filter the code builds
	}
	if ti.src.Kind == SourceParameter {
		// A helper's own parameter: whether it holds what the client sent is
		// decided where the helper is called (nosqlValue, interprocSinkFlows).
		return true
	}
	return nosqlValue(lang, unit, ti)
}

// nosqlValue reports whether a value can carry a query operator: what the
// client sent, in a form that can be a mapping. See the package note above.
func nosqlValue(lang string, unit *taint.Unit, ti taintInfo) bool {
	if !fromClient(unit, ti) {
		return false // a file, the environment, argv: not what the client sent
	}
	src := strings.ToLower(ti.src.Call)
	switch lang {
	case "python", "py":
		return ti.whole || strings.Contains(src, "json")
	case "javascript", "js", "typescript", "ts":
		for _, s := range []string{"params", "header", "cookie"} {
			if strings.Contains(src, s) {
				return false
			}
		}
		return true
	}
	return false
}

// parsesRequest matches a parse of the request's raw body:
// `json.loads(request.body)`, `JSON.parse(req.body)`.
var parsesRequest = regexp.MustCompile(`\b(?:request|req|ctx\.request)\s*\.\s*(?:body|data|get_data|rawBody|query)\b`)

// parsedRequestLines are the lines of the statements that parse the request.
func parsedRequestLines(stmts []taint.Statement) map[int]bool {
	lines := map[int]bool{}
	for i := range stmts {
		if parsesRequest.MatchString(stmts[i].Expr) {
			lines[stmts[i].Line] = true
		}
	}
	return lines
}

// fromClient reports whether the value is what the client sent: a request
// body or query, or a deserializer's output when the statement that produced
// it parses the request. A deserializer is a source whatever it reads, so its
// kind alone cannot tell a request body from a seed file.
func fromClient(unit *taint.Unit, ti taintInfo) bool {
	switch ti.src.Kind {
	case taint.SourceHTTPBody, taint.SourceHTTPQuery:
		return true
	case taint.SourceDeserialized:
		if unit == nil || ti.srcFile != "" {
			return false
		}
		if unit.ParsesRequestAt != nil {
			return unit.ParsesRequestAt[ti.srcLine]
		}
		for i := range unit.Stmts {
			workcount.Add(workcount.Rescan, 1)
			if st := &unit.Stmts[i]; st.Line == ti.srcLine && parsesRequest.MatchString(st.Expr) {
				return true
			}
		}
	}
	return false
}
