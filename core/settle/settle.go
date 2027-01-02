// Package settle says how a finding of a rule is settled: the form that nox reads as safe, and the
// line that accepts the finding once somebody has checked it (#1541, #1561, #1579 and others).
//
// A form is only listed if nox is quiet about it: TestEveryFormIsQuiet scans an example of each,
// and one without the form. The mark comes last, as it repairs nothing.
package settle

import (
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// Form is a way to write the code that nox reads as safe.
type Form struct {
	Language string `json:"language"`
	Do       string `json:"do"`
	Code     string `json:"code"`

	lang lexctx.Lang
}

// Advice is how one finding is settled.
type Advice struct {
	// Forms repair the code. Empty if nox knows no safe form for the rule in this language.
	Forms []Form `json:"safe_forms,omitempty"`
	// Mark is the comment that accepts the finding, with a place for the reason. Empty if nox reads
	// no comment in such a file.
	Mark string `json:"mark,omitempty"`
}

const (
	bind    = "bind the value instead of joining it"
	list    = "hand the arguments over as a list, without a shell"
	leaf    = "reduce the name to its last part"
	pick    = "let the value pick an address that is written out in the same file"
	measure = "log the size under a name of its own, not the text"
)

// forms are the safe forms by rule. Each has an example in settle_test.go.
var forms = map[string][]Form{
	"TAINT-001": {
		form(lexctx.LangPython, bind, `execute("SELECT a FROM t WHERE id = ?", (v,))`),
		form(lexctx.LangJavaScript, bind, `db.query("SELECT a FROM t WHERE id = $1", [v])`),
		form(lexctx.LangGo, bind, `db.Query("SELECT a FROM t WHERE id = $1", v)`),
		form(lexctx.LangJava, bind, `prepareStatement("SELECT a FROM t WHERE id = ?")`),
		form(lexctx.LangCSharp, bind, `cmd.Parameters.AddWithValue("@id", v)`),
		form(lexctx.LangRuby, bind, `Item.where("created_at > ?", v)`),
	},
	"SQLI-001": {
		form(lexctx.LangGo, bind, `db.QueryContext(ctx, "SELECT a FROM t WHERE id = $1", v)`),
		form(lexctx.LangGo, "let the driver quote a table name, here or in a function of the package that does nothing else", `pgx.Identifier{schema, "orders"}.Sanitize()`),
		form(lexctx.LangPython, bind, `execute("SELECT a FROM t WHERE id = ?", (v,))`),
		form(lexctx.LangJavaScript, bind, `db.query("SELECT a FROM t WHERE id = $1", [v])`),
		form(lexctx.LangJava, bind, `createNativeQuery("SELECT a FROM t WHERE id = :id").setParameter("id", v)`),
	},
	"TAINT-002": {
		form(lexctx.LangPython, list+", in the function that runs the command", `subprocess.run(["answer-tool", "--topic", topic])`),
		form(lexctx.LangJavaScript, list, `execFile("answer-tool", ["--topic", topic])`),
		form(lexctx.LangGo, list, `exec.Command("answer-tool", "--topic", topic)`),
	},
	"TAINT-004": {
		form(lexctx.LangPython, leaf, `os.path.basename(request.args["name"])`),
		form(lexctx.LangPython, "check the full path in the function that opens it", `if not str(full).startswith(str(ROOT.resolve()) + os.sep): raise ValueError("outside")`),
		form(lexctx.LangJavaScript, leaf, `path.basename(req.query.name)`),
		form(lexctx.LangGo, leaf, `filepath.Base(r.URL.Query().Get("name"))`),
		form(lexctx.LangJava, "check the full path before it is opened", `if (!full.startsWith(Paths.get("/srv/notes"))) {`),
		form(lexctx.LangCSharp, leaf, `Path.GetFileName(name)`),
		form(lexctx.LangRuby, leaf, `File.basename(params[:name])`),
	},
	"TAINT-006": {
		form(lexctx.LangJavaScript, pick, `const url = urls[req.query.name];`),
		form(lexctx.LangPython, pick, `url = URLS.get(request.args["name"])`),
		form(lexctx.LangGo, pick+", with a switch", `case "a": url = "https://a.example.com/x"`),
	},
	"FILEPATH-001": {
		form(lexctx.LangGo, leaf, `filepath.Base(name)`),
		form(lexctx.LangPython, leaf, `os.path.basename(name)`),
		form(lexctx.LangJavaScript, leaf, `path.basename(name)`),
		form(lexctx.LangJava, leaf, `Paths.get(name).getFileName()`),
	},
	"AI-006": {
		form(lexctx.LangPython, measure, `size = len(prompt)`),
		form(lexctx.LangJavaScript, measure, `const size = prompt.length;`),
		form(lexctx.LangGo, measure, `size := len(prompt)`),
	},
}

var names = map[lexctx.Lang]string{
	lexctx.LangPython: "Python", lexctx.LangJavaScript: "JavaScript and TypeScript", lexctx.LangGo: "Go",
	lexctx.LangJava: "Java", lexctx.LangCSharp: "C#", lexctx.LangRuby: "Ruby",
}

func form(lang lexctx.Lang, do, code string) Form {
	return Form{Language: names[lang], Do: do, Code: code, lang: lang}
}

// Has reports whether there is advice for a rule.
func Has(ruleID string) bool { return len(forms[ruleID]) > 0 }

// Forms returns the safe forms of a rule in all languages.
func Forms(ruleID string) []Form { return append([]Form(nil), forms[ruleID]...) }

// For returns the advice for a finding of a rule in a file; nil if there is none.
func For(ruleID, path string) *Advice {
	if !Has(ruleID) {
		return nil
	}
	lang, a := lexctx.LangFromPath(path), &Advice{}
	for _, f := range forms[ruleID] {
		if f.lang == lang {
			a.Forms = append(a.Forms, f)
		}
	}
	if opener := comment(lang); opener != "" {
		a.Mark = opener + " " + Mark(ruleID)
	}
	if a.Mark == "" && len(a.Forms) == 0 {
		return nil
	}
	return a
}

// Mark is the text of the comment that accepts a finding of a rule.
func Mark(ruleID string) string { return "nox:ignore " + ruleID + " -- <why it is safe>" }

// comment returns what opens a comment to the end of the line, if nox reads a mark behind it.
func comment(lang lexctx.Lang) string {
	switch lang {
	case lexctx.LangPython, lexctx.LangRuby, lexctx.LangPerl, lexctx.LangShell, lexctx.LangPowerShell, lexctx.LangElixir:
		return "#"
	case lexctx.LangLua:
		return "--"
	case lexctx.LangUnknown, lexctx.LangClojure: // ; opens no mark
		return ""
	}
	return "//"
}

// Lines are the advice as sentences: the repair first, the mark last.
func (a *Advice) Lines() []string {
	if a == nil {
		return nil
	}
	var out []string
	for _, f := range a.Forms {
		out = append(out, strings.ToUpper(f.Do[:1])+f.Do[1:]+"; nox reads this as safe: "+f.Code)
	}
	if a.Mark != "" {
		out = append(out, "Only if you have checked that the value can do no harm, put this on the line above: "+a.Mark)
	}
	return out
}
