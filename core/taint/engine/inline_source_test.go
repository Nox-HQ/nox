package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

func classesFound(file string, lang lexctx.Lang, src string) string {
	var got []string
	for _, f := range NewStructuralEngine(nil).AnalyzeFile(ExtractUnits(file, lang, []byte(src))) {
		got = append(got, string(f.Sink.VulnClass))
	}
	return strings.Join(got, " ")
}

// A request value written straight into the call is followed like one in a variable
// (#1459, #1504), and requests of an http.Client count.
func TestGoSourceWrittenIntoTheCall(t *testing.T) {
	const src = `package a

import ("database/sql"; "net/http"; "net/url"; "os"; "os/exec"; "fmt"; "strconv")

var shared = &http.Client{}

func h(db *sql.DB, client *http.Client, other *api.Client, w http.ResponseWriter, r *http.Request) {
	u := r.FormValue("u")
	BODY
}

func list(db *sql.DB, c string) { db.Query("SELECT " + c) }
func bound(db *sql.DB, c string) { db.Query("SELECT $1", c) }
`
	const (
		sql     = taint.VulnSQLInjection
		command = taint.VulnCommandInjection
		path    = taint.VulnPathTraversal
		address = taint.VulnSSRF
		xss     = taint.VulnXSS
	)
	for body, want := range map[string]taint.VulnClass{
		`http.Get(r.URL.Query().Get("u"))`:                                       address,
		`http.Get("http://" + r.URL.Query().Get("u"))`:                           address,
		`os.ReadFile(r.URL.Query().Get("p"))`:                                    path,
		`db.Query("SELECT " + r.URL.Query().Get("c"))`:                           sql,
		`db.Query(fmt.Sprintf("SELECT %s", r.URL.Query().Get("c")))`:             sql,
		`exec.Command("sh", "-c", r.URL.Query().Get("c")).Run()`:                 command,
		`fmt.Fprintf(w, "<b>"+r.URL.Query().Get("c")+"</b>")`:                    xss,
		`list(db, r.URL.Query().Get("c"))`:                                       sql,
		`list(db, r.FormValue("c"))`:                                             sql,
		`bound(db, r.URL.Query().Get("c"))`:                                      "",
		`db.Query("SELECT $1", r.URL.Query().Get("c"))`:                          "",
		`http.Get("http://a/?q=" + url.QueryEscape(r.URL.Query().Get("u")))`:     "",
		`os.ReadFile(filepath.Join("d", filepath.Base(r.URL.Query().Get("p"))))`: "",
		`os.ReadFile(settings.Paths().Get("p"))`:                                 "",

		"c := &http.Client{}\n\tc.Get(u)":                              address,
		"c := http.Client{Timeout: 3}\n\tc.Post(u, \"\", nil)":         address,
		"var c http.Client\n\tc.Head(u)":                               address,
		"c := new(http.Client)\n\tc.PostForm(u, nil)":                  address,
		"c := new(sql.DB)\n\tc.Query(\"SELECT \" + u)":                 sql,
		"c := http.DefaultClient\n\tc.Get(u)":                          address,
		`client.Get(u)`:                                                address,
		`shared.Get(u)`:                                                address,
		`http.DefaultClient.Get(u)`:                                    address,
		`http.PostForm(u, nil)`:                                        address,
		`(&http.Client{}).Get(u)`:                                      address,
		`client.Get(r.URL.Query().Get("u"))`:                           address,
		`client.PostForm("http://a/", url.Values{"q": {u}})`:           "",
		`client.Post("http://a/", "text/plain", strings.NewReader(u))`: "",
		`client.Get("http://a/")`:                                      "",
		`(&api.Client{}).Get(u)`:                                       "",
		`other.Get(u)`:                                                 "",
	} {
		t.Run(body, func(t *testing.T) {
			if got := classesFound("a.go", lexctx.LangGo, strings.Replace(src, "BODY", body, 1)); got != string(want) {
				t.Errorf("found %q, want %q", got, want)
			}
		})
	}
}

// std::path::Path is no request's path (#1466).
func TestRustPathOfTheFileSystem(t *testing.T) {
	const run = "    Command::new(%).output();\n}\n"
	for src, want := range map[string]taint.VulnClass{
		"use std::path::Path;\nfn t(root: &str) {\n" + strings.Replace(run, "%", `Path::new(root).join("a")`, 1):                                      "",
		"use std::{fs, path::{self, Path}};\nfn t(root: &str) {\n" + strings.Replace(run, "%", `Path::new(root)`, 1):                                  "",
		"use std::path::Path;\nfn t(p: &Path) {\n" + strings.Replace(run, "%", `p`, 1):                                                                "",
		"use axum::extract::Path;\nasync fn h(Path(id): Path<String>) {\n" + strings.Replace(run, "%", `id`, 1):                                       taint.VulnCommandInjection,
		"use axum::extract::Path;\nasync fn h(Path(id): Path<String>) {\n" + strings.Replace(run, "%", `std::path::Path::new(&id)`, 1):                taint.VulnCommandInjection,
		"use std::path::Path;\nasync fn h(axum::extract::Path(id): axum::extract::Path<String>) {\n" + strings.Replace(run, "%", `Path::new(&id)`, 1): taint.VulnCommandInjection,
		"async fn h(axum::Json(b): axum::Json<String>) {\n" + strings.Replace(run, "%", `b`, 1):                                                       taint.VulnCommandInjection,
		"async fn h(p: actix_web::web::Path<String>) {\n" + strings.Replace(run, "%", `p.into_inner()`, 1):                                            taint.VulnCommandInjection,
		"async fn h(p: web::Path<String>) {\n" + strings.Replace(run, "%", `p.into_inner()`, 1):                                                       taint.VulnCommandInjection,
		"use crate::prelude::*;\nasync fn h(Path(id): Path<String>) {\n" + strings.Replace(run, "%", `Path::new(&id)`, 1):                             taint.VulnCommandInjection,
	} {
		t.Run(src, func(t *testing.T) {
			if got := classesFound("a.rs", lexctx.LangRust, src); got != string(want) {
				t.Errorf("found %q, want %q", got, want)
			}
		})
	}
}

// Only a call with fixed arguments is a request value itself. One that takes a variable
// changes the value, and the finding names that variable.
func TestGoCallThatTakesAVariableIsNoSource(t *testing.T) {
	const src = "package a\n\nfunc h(r *http.Request) {\n\tu := r.FormValue(\"u\")\n\tos.ReadFile(strings.TrimSpace(u).String())\n}\n"
	found := NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.go", lexctx.LangGo, []byte(src)))
	if len(found) != 1 || found[0].SourceVar != "u" {
		t.Errorf("found %+v, want one flow of u", found)
	}
}
