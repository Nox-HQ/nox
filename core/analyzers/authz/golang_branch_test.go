package authz

import "testing"

// A wrapper assigned on a branch that can be skipped covers the router only
// when every value reaching the serve carries it: an if with no else leaves the
// bare router served when the flag is off (#1328).
func TestGoWrapperAssignedOnOneBranch(t *testing.T) {
	const reg = "mux := http.NewServeMux()\n\tmux.HandleFunc(\"DELETE /users/{id}\", h)\n\tvar handler http.Handler = mux\n\t"
	const serve = "\n\thttp.ListenAndServe(\":80\", handler)"
	cases := []struct {
		name     string
		body     string
		credited bool
	}{
		{"if without else", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t}", false},
		{"if with else, both wrap", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\thandler = otherAuth(mux)\n\t}", true},
		{"if, else if, else, all wrap", "if a {\n\t\thandler = requireAuth(mux)\n\t} else if b {\n\t\thandler = otherAuth(mux)\n\t} else {\n\t\thandler = basicAuth(mux)\n\t}", true},
		{"if, else if, no else", "if a {\n\t\thandler = requireAuth(mux)\n\t} else if b {\n\t\thandler = otherAuth(mux)\n\t}", false},
		{"else leaves it bare", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\thandler = logging(mux)\n\t}", false},
		{"else does not assign", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tlog.Print(\"open\")\n\t}", false},
		{"if with an init statement", "if ok := cfg.Auth; ok {\n\t\thandler = requireAuth(mux)\n\t}", false},
		{"if with an init statement and an else", "if ok := cfg.Auth; ok {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\thandler = otherAuth(mux)\n\t}", true},
		{"else if with a closure in its condition", "if a {\n\t\thandler = requireAuth(mux)\n\t} else if slices.ContainsFunc(xs, func(x string) bool { return x == \"y\" }) {\n\t\thandler = otherAuth(mux)\n\t}", false},
		{"inside a loop", "for _, a := range auths {\n\t\thandler = requireAuth(mux)\n\t}", false},
		{"inside a switch case", "switch cfg.Mode {\n\tcase \"auth\":\n\t\thandler = requireAuth(mux)\n\t}", false},
		{"nested inside a branch of a full if/else", "if a {\n\t\tif b {\n\t\t\thandler = requireAuth(mux)\n\t\t}\n\t} else {\n\t\thandler = otherAuth(mux)\n\t}", false},
		{"else if with a closure in its condition, then else", "if a {\n\t\thandler = requireAuth(mux)\n\t} else if slices.ContainsFunc(xs, func(x string) bool { return x == \"y\" }) {\n\t\thandler = otherAuth(mux)\n\t} else {\n\t\thandler = basicAuth(mux)\n\t}", true},
		{"only the else assigns", "handler = requireAuth(mux)\n\tif a {\n\t\tlog.Print(a)\n\t} else {\n\t\thandler = mux\n\t}", false},
		// A branch that exits never reaches the serve (#1365 review).
		{"else returns", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\treturn\n\t}", true},
		{"else log.Fatal", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tlog.Fatal(\"auth is required\")\n\t}", true},
		{"else os.Exit", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tfmt.Println(\"no auth\")\n\t\tos.Exit(1)\n\t}", true},
		{"else panic", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tpanic(\"no auth\")\n\t}", true},
		{"if exits, else wraps", "if !cfg.Auth {\n\t\tlog.Fatalf(\"no auth\")\n\t} else {\n\t\thandler = requireAuth(mux)\n\t}", true},
		// An exit counts only as the branch's last statement at its own
		// level (#1365 review): these all reach the serve with the bare mux.
		{"else returns only on a nested path", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tif verbose {\n\t\t\treturn\n\t\t}\n\t\tlog.Print(\"open\")\n\t}", false},
		{"else returns inside a deferred recover", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tdefer func() {\n\t\t\tif r := recover(); r != nil {\n\t\t\t\treturn\n\t\t\t}\n\t\t}()\n\t}", false},
		{"else exits in a goroutine", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tgo func() { os.Exit(1) }()\n\t}", false},
		{"else returns inside a loop", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tfor _, x := range xs {\n\t\t\tif x {\n\t\t\t\treturn\n\t\t\t}\n\t\t}\n\t}", false},
		{"else panics in one switch case", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tswitch m {\n\t\tcase 1:\n\t\t\tpanic(1)\n\t\t}\n\t}", false},
		{"else logs the word return", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tlog.Print(\"return\")\n\t}", false},
		{"else ends in a raw string that holds return", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tmsg := `open\nreturn`\n\t}", false},
		{"else exits in a one-line goroutine after a statement", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tgo func() { log.Print(1); os.Exit(1) }()\n\t}", false},
		{"else logs, then returns", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tlog.Print(\"no auth\")\n\t\treturn\n\t}", true},
		{"else returns a multi-line value", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\treturn fmt.Errorf(\n\t\t\t\"no auth: %s\",\n\t\t\tname,\n\t\t)\n\t}", true},
		{"else fatal on one line with a semicolon", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else { log.Print(\"x\"); log.Fatalln(\"auth\") }", true},
		{"else only logs", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tlog.Println(\"open\")\n\t}", false},
		{"else if exits, no final else", "if a {\n\t\thandler = requireAuth(mux)\n\t} else if b {\n\t\treturn\n\t}", false},
		{"unconditional", "handler = requireAuth(mux)", true},
		{"unconditional, then a branch unwraps it", "handler = requireAuth(mux)\n\tif debug {\n\t\thandler = mux\n\t}", false},
		{"unconditional, then a branch rewraps it", "handler = requireAuth(mux)\n\tif strict {\n\t\thandler = otherAuth(mux)\n\t}", true},
		{"a branch, then an unconditional wrap", "if a {\n\t\thandler = mux\n\t}\n\thandler = requireAuth(mux)", true},
		{"unconditional, then unwrapped", "handler = requireAuth(mux)\n\thandler = mux", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := scanFiles(t, goMain(httpHead, reg+c.body+serve))
			var found bool
			for _, r := range a.Routes() {
				if r.Method+" "+r.Path != "DELETE /users/{id}" {
					continue
				}
				found = true
				if got := r.Authn != ""; got != c.credited {
					t.Fatalf("credited = %v (Authn %q), want %v", got, r.Authn, c.credited)
				}
				if !c.credited && !r.AuthnUnseen && len(authnLeads(a)) == 0 {
					t.Fatalf("neither a lead nor opaque")
				}
			}
			if !found {
				t.Fatalf("route not read: %v", routeKeys(a))
			}
		})
	}
}

// The same for the http.Server field: srv.Handler set on one branch serves the
// bare mux when the branch is skipped.
func TestGoServerHandlerFieldOnOneBranch(t *testing.T) {
	const reg = "mux := http.NewServeMux()\n\tmux.HandleFunc(\"DELETE /users/{id}\", h)\n\tsrv := &http.Server{Addr: \":80\", Handler: mux}\n\t"
	cases := []struct {
		name     string
		body     string
		credited bool
	}{
		{"if without else", "if cfg.Auth {\n\t\tsrv.Handler = requireAuth(mux)\n\t}", false},
		{"if with else, both wrap", "if cfg.Auth {\n\t\tsrv.Handler = requireAuth(mux)\n\t} else {\n\t\tsrv.Handler = otherAuth(mux)\n\t}", true},
		{"unconditional", "srv.Handler = requireAuth(mux)", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := scanFiles(t, goMain(httpHead, reg+c.body+"\n\tsrv.ListenAndServe()"))
			rs := a.Routes()
			if len(rs) == 0 {
				t.Fatalf("route not read")
			}
			if got := rs[0].Authn != ""; got != c.credited {
				t.Fatalf("credited = %v (Authn %q), want %v", got, rs[0].Authn, c.credited)
			}
		})
	}
}
