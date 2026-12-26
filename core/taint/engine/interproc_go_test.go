package engine

import "testing"

// TestInterprocGoInlineSourceIntoHelper covers #1504: a user's value passed
// straight into a helper's call — no variable in between — must reach the
// helper's sink just as the variable form does.
func TestInterprocGoInlineSourceIntoHelper(t *testing.T) {
	tests := []struct {
		name   string
		src    string
		wantID string
	}{
		{
			name: "inline URL.Query().Get into helper",
			src: `package h

import (
	"database/sql"
	"net/http"
)

func handle(db *sql.DB, r *http.Request) {
	_, _ = list(db, r.URL.Query().Get("color"))
}

func list(db *sql.DB, c string) (*sql.Rows, error) {
	text := "SELECT id FROM items WHERE color = " + c
	return db.Query(text)
}
`,
			wantID: "TAINT-001",
		},
		{
			name: "variable form (control)",
			src: `package h

import (
	"database/sql"
	"net/http"
)

func handle(db *sql.DB, r *http.Request) {
	color := r.URL.Query().Get("color")
	_, _ = list(db, color)
}

func list(db *sql.DB, c string) (*sql.Rows, error) {
	text := "SELECT id FROM items WHERE color = " + c
	return db.Query(text)
}
`,
			wantID: "TAINT-001",
		},
		{
			name: "inline FormValue into helper",
			src: `package h

import (
	"database/sql"
	"net/http"
)

func handle(db *sql.DB, r *http.Request) {
	_, _ = list(db, r.FormValue("color"))
}

func list(db *sql.DB, c string) (*sql.Rows, error) {
	text := "SELECT id FROM items WHERE color = " + c
	return db.Query(text)
}
`,
			wantID: "TAINT-001",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := analyzeGoFile(t, tt.src); !containsStr(got, tt.wantID) {
				t.Fatalf("ruleIDs = %v, want %s", got, tt.wantID)
			}
		})
	}
}

// TestInterprocGoInlineSourceIntoHelperNoFalsePositives: the inline-source
// path must not invent findings where the value is a literal, the helper binds
// the value as a parameter, or the helper sanitizes it.
func TestInterprocGoInlineSourceIntoHelperNoFalsePositives(t *testing.T) {
	tests := []struct {
		name string
		src  string
	}{
		{
			name: "literal passed to helper",
			src: `package h

import "database/sql"

func handle(db *sql.DB) {
	_, _ = list(db, "red")
}

func list(db *sql.DB, c string) (*sql.Rows, error) {
	text := "SELECT id FROM items WHERE color = " + c
	return db.Query(text)
}
`,
		},
		{
			name: "parameterized query in helper",
			src: `package h

import (
	"database/sql"
	"net/http"
)

func handle(db *sql.DB, r *http.Request) {
	_, _ = list(db, r.URL.Query().Get("color"))
}

func list(db *sql.DB, c string) (*sql.Rows, error) {
	return db.Query("SELECT id FROM items WHERE color = $1", c)
}
`,
		},
		{
			name: "sanitized inline source into helper",
			src: `package h

import (
	"database/sql"
	"net/http"
	"strconv"
)

func handle(db *sql.DB, r *http.Request) {
	_, _ = list(db, strconv.Atoi(r.URL.Query().Get("color")))
}

func list(db *sql.DB, c int) (*sql.Rows, error) {
	text := "SELECT id FROM items WHERE color = " + strconv.Itoa(c)
	return db.Query(text)
}
`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := analyzeGoFile(t, tt.src); len(got) != 0 {
				t.Fatalf("ruleIDs = %v, want none", got)
			}
		})
	}
}
