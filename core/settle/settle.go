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
	inside  = "resolve the full path and refuse what is outside the folder, in the function that opens it"
)

// forms are the safe forms by rule. The code is whole: whoever writes it as it is printed, and nothing
// more, is safe. settle_test.go puts exactly this text into a program.
var forms = map[string][]Form{
	"TAINT-001": {
		form(lexctx.LangPython, bind, `cursor.execute("SELECT a FROM t WHERE id = ?", (v,))`),
		form(lexctx.LangJavaScript, bind, `db.query("SELECT a FROM t WHERE id = $1", [v]);`),
		form(lexctx.LangGo, bind, `db.Query("SELECT a FROM t WHERE id = $1", v)`),
		form(lexctx.LangJava, bind, `PreparedStatement st = connection.prepareStatement("SELECT a FROM t WHERE id = ?");`+"\n"+
			`st.setString(1, v);`+"\n"+
			`st.executeQuery();`),
		form(lexctx.LangCSharp, bind, `cmd.CommandText = "SELECT a FROM t WHERE id = @id";`+"\n"+
			`cmd.Parameters.AddWithValue("@id", v);`+"\n"+
			`cmd.ExecuteScalar();`),
		form(lexctx.LangRuby, bind, `Item.where("created_at > ?", v)`),
	},
	"SQLI-001": {
		form(lexctx.LangPython, bind, `cursor.execute("SELECT a FROM t WHERE id = ?", (v,))`),
		form(lexctx.LangJavaScript, bind, `db.query("SELECT a FROM t WHERE id = $1", [v]);`),
		form(lexctx.LangGo, bind, `db.QueryContext(ctx, "SELECT a FROM t WHERE id = $1", v)`),
		// nox:ignore SQLI-001 -- a text that is printed as advice, no query that runs
		form(lexctx.LangGo, "let the driver quote a table name, here or in a function of the package that does nothing else", `db.ExecContext(ctx, fmt.Sprintf("DELETE FROM %s WHERE id = $1", pgx.Identifier{schema, "orders"}.Sanitize()), id)`),
		form(lexctx.LangJava, bind, `em.createNativeQuery("SELECT a FROM t WHERE id = :id")`+"\n"+
			`    .setParameter("id", v).getResultList();`),
	},
	"TAINT-002": {
		form(lexctx.LangPython, list+", in the function that runs the command", `subprocess.run(["answer-tool", "--topic", topic])`),
		form(lexctx.LangJavaScript, list, `execFile("answer-tool", ["--topic", topic]);`),
		form(lexctx.LangGo, list, `exec.Command("answer-tool", "--topic", topic).Run()`),
	},
	"TAINT-004": {
		form(lexctx.LangPython, leaf, `open(os.path.join("/srv/notes", os.path.basename(name)))`),
		form(lexctx.LangPython, inside, `full = (ROOT / name).resolve()`+"\n"+
			`if not str(full).startswith(str(ROOT.resolve()) + os.sep):`+"\n"+
			`    raise ValueError("outside the folder")`+"\n"+
			`open(full)`),
		form(lexctx.LangJavaScript, leaf, `fs.readFileSync(path.join("/srv/notes", path.basename(name)));`),
		form(lexctx.LangGo, leaf, `os.ReadFile(filepath.Join("/srv/notes", filepath.Base(name)))`),
		form(lexctx.LangJava, inside, `Path root = Paths.get("/srv/notes");`+"\n"+
			`Path full = root.resolve(name).normalize();`+"\n"+
			`if (!full.startsWith(root)) {`+"\n"+
			`  throw new SecurityException("outside the folder");`+"\n"+
			`}`+"\n"+
			`Files.readString(full);`),
		form(lexctx.LangCSharp, leaf, `return PhysicalFile(Path.Combine("/srv/notes", Path.GetFileName(name)), "text/csv");`),
		form(lexctx.LangRuby, leaf, `File.read(File.join("/srv/notes", File.basename(name)))`),
	},
	"TAINT-006": {
		form(lexctx.LangPython, pick, `url = "https://a.example.com/x"`+"\n"+
			`if name == "b":`+"\n"+
			`    url = "https://b.example.com/x"`+"\n"+
			`requests.get(url)`),
		form(lexctx.LangJavaScript, pick, `const urls = { a: "https://a.example.com/x", b: "https://b.example.com/x" };`+"\n"+
			`const url = urls[name];`+"\n"+
			`if (!url) return;`+"\n"+
			`await fetch(url);`),
		form(lexctx.LangGo, pick, `url := "https://a.example.com/x"`+"\n"+
			`if name == "b" {`+"\n"+
			`	url = "https://b.example.com/x"`+"\n"+
			`}`+"\n"+
			`http.Get(url)`),
	},
	"FILEPATH-001": {
		form(lexctx.LangPython, leaf, `open(os.path.join("/srv/notes", os.path.basename(name)), "w")`),
		form(lexctx.LangJavaScript, leaf, `fs.writeFileSync(path.join("/srv/notes", path.basename(name)), text);`),
		form(lexctx.LangGo, leaf, `os.WriteFile(filepath.Join("/srv/notes", filepath.Base(name)), text, 0o600)`),
		form(lexctx.LangJava, leaf, `Files.write(base.resolve(Paths.get(name).getFileName()), text);`),
	},
	"AI-006": {
		form(lexctx.LangPython, measure, `size = len(prompt)`+"\n"+
			`logging.info("asked, %d characters", size)`),
		form(lexctx.LangJavaScript, measure, `const size = prompt.length;`+"\n"+
			`console.log("asked, characters:", size);`),
		form(lexctx.LangGo, measure, `size := len(prompt)`+"\n"+
			`log.Printf("asked, %d characters", size)`),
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

// CodeIndent stands before each line of code in Lines.
const CodeIndent = "    "

// Lines are the advice for reading: the repair first, each form with its code on lines of its own,
// and the mark last.
func (a *Advice) Lines() []string {
	if a == nil {
		return nil
	}
	var out []string
	for _, f := range a.Forms {
		out = append(out, strings.ToUpper(f.Do[:1])+f.Do[1:]+". nox reads this as safe:")
		for _, line := range strings.Split(f.Code, "\n") {
			out = append(out, CodeIndent+line)
		}
	}
	if a.Mark != "" {
		out = append(out, "Only if you have checked that the value can do no harm, put this on the line above: "+a.Mark)
	}
	return out
}
