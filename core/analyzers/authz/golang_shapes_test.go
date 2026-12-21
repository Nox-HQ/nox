package authz

import "testing"

// #1374: shapes of a branch-dependent wrapper beyond the if/else chain.
func TestGoWrapperBranchShapes(t *testing.T) {
	const reg = "mux := http.NewServeMux()\n\tmux.HandleFunc(\"DELETE /users/{id}\", h)\n\tvar handler http.Handler = mux\n\t"
	const serve = "\n\thttp.ListenAndServe(\":80\", handler)"
	cases := []struct {
		name     string
		body     string
		credited bool
	}{
		// 1. a switch is exhaustive with a default
		{"switch, every case and the default wrap", "switch cfg.Mode {\n\tcase \"a\":\n\t\thandler = requireAuth(mux)\n\tcase \"b\":\n\t\thandler = otherAuth(mux)\n\tdefault:\n\t\thandler = basicAuth(mux)\n\t}", true},
		{"switch, default exits", "switch cfg.Mode {\n\tcase \"a\":\n\t\thandler = requireAuth(mux)\n\tdefault:\n\t\tlog.Fatal(\"mode\")\n\t}", true},
		{"switch, one case does not assign", "switch cfg.Mode {\n\tcase \"a\":\n\t\thandler = requireAuth(mux)\n\tcase \"b\":\n\t\tlog.Print(\"b\")\n\tdefault:\n\t\thandler = basicAuth(mux)\n\t}", false},
		{"switch with no default", "switch cfg.Mode {\n\tcase \"a\":\n\t\thandler = requireAuth(mux)\n\tcase \"b\":\n\t\thandler = otherAuth(mux)\n\t}", false},
		{"switch with no default, a nested switch's default", "switch cfg.Mode {\n\tcase \"a\":\n\t\thandler = requireAuth(mux)\n\t\tswitch x {\n\t\tdefault:\n\t\t\tlog.Print(x)\n\t\t}\n\t\thandler = otherAuth(mux)\n\t}", false},
		{"else exits only on a nested path", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tif strict {\n\t\t\treturn\n\t\t}\n\t\thandler = mux\n\t}", false},
		// An exit counts only as a branch's last statement at its own level,
		// read with strings masked (#1377 review).
		{"E6: else returns on a nested path, one line", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else { if verbose { return }; log.Print(\"open\") }", false},
		{"else logs the word return", "if cfg.Auth {\n\t\thandler = requireAuth(mux)\n\t} else {\n\t\tlog.Print(\"return\")\n\t}", false},
		{"switch default logs the word panic(", "switch cfg.Mode {\n\tcase \"a\":\n\t\thandler = requireAuth(mux)\n\tdefault:\n\t\tlog.Print(\"x\", `\npanic(`)\n\t}", false},
		{"switch default returns on the label's line", "switch cfg.Mode {\n\tcase \"a\":\n\t\thandler = requireAuth(mux)\n\tdefault: return\n\t}", true},
		{"switch default returns only inside an if", "switch cfg.Mode {\n\tcase \"a\":\n\t\thandler = requireAuth(mux)\n\tdefault:\n\t\tif strict {\n\t\t\treturn\n\t\t}\n\t}", false},
		{"switch default returns, then logs", "switch cfg.Mode {\n\tcase \"a\":\n\t\thandler = requireAuth(mux)\n\tdefault:\n\t\tlog.Print(\"x\")\n\t\tos.Exit(2)\n\t}", true},
		{"select, a := case returns on its label's line", "select {\n\tcase <-ready:\n\t\thandler = requireAuth(mux)\n\tcase err := <-errs: return\n\t}", true},
		// 2. a nested full if/else inside a full if/else
		{"nested if/else wraps on every path", "if a {\n\t\tif b {\n\t\t\thandler = requireAuth(mux)\n\t\t} else {\n\t\t\thandler = otherAuth(mux)\n\t\t}\n\t} else {\n\t\thandler = basicAuth(mux)\n\t}", true},
		{"nested if/else, one inner path bare", "if a {\n\t\tif b {\n\t\t\thandler = requireAuth(mux)\n\t\t} else {\n\t\t\thandler = mux\n\t\t}\n\t} else {\n\t\thandler = basicAuth(mux)\n\t}", false},
		{"three levels, every path wraps", "if a {\n\t\tif b {\n\t\t\tif c {\n\t\t\t\thandler = requireAuth(mux)\n\t\t\t} else {\n\t\t\t\thandler = otherAuth(mux)\n\t\t\t}\n\t\t} else {\n\t\t\thandler = basicAuth(mux)\n\t\t}\n\t} else {\n\t\thandler = tokenAuth(mux)\n\t}", true},
		{"three levels, the middle if has no else", "if a {\n\t\tif b {\n\t\t\tif c {\n\t\t\t\thandler = requireAuth(mux)\n\t\t\t} else {\n\t\t\t\thandler = otherAuth(mux)\n\t\t\t}\n\t\t}\n\t} else {\n\t\thandler = tokenAuth(mux)\n\t}", false},
		// 3. a := shadow inside a branch does not touch the outer handler
		{"shadow in a branch after a wrap", "handler = requireAuth(mux)\n\tif debug {\n\t\thandler := mux\n\t\t_ = handler\n\t}", true},
		// 5. a shadowed wrap in both branches leaves the outer one bare
		{"shadowed wraps in both branches", "if a {\n\t\thandler := requireAuth(mux)\n\t\t_ = handler\n\t} else {\n\t\thandler := otherAuth(mux)\n\t\t_ = handler\n\t}", false},
		// 7. a non-auth wrapper over an auth-wrapped handler keeps it
		{"logging over a wrap", "handler = requireAuth(mux)\n\thandler = logging(handler)", true},
		{"logging over the bare mux", "handler = logging(mux)", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := scanFiles(t, goMain(httpHead, reg+c.body+serve))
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

// 6. a serve call per branch: the bare one decides.
func TestGoServePerBranch(t *testing.T) {
	const reg = "mux := http.NewServeMux()\n\tmux.HandleFunc(\"DELETE /users/{id}\", h)\n\t"
	cases := []struct {
		name     string
		body     string
		credited bool
	}{
		{"wrapped in the if, bare in the else", "if cfg.Auth {\n\t\thttp.ListenAndServe(\":80\", requireAuth(mux))\n\t} else {\n\t\thttp.ListenAndServe(\":80\", mux)\n\t}", false},
		{"wrapped in both", "if cfg.Auth {\n\t\thttp.ListenAndServe(\":80\", requireAuth(mux))\n\t} else {\n\t\thttp.ListenAndServe(\":80\", otherAuth(mux))\n\t}", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := scanFiles(t, goMain(httpHead, reg+c.body))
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

// 4. Use-style middleware added inside an if covers the routes only when
// the if runs.
func TestGoUseInsideABranch(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string]string
		credited bool
	}{
		{"chi Use in an if", goMain(chiHead, "r := chi.NewRouter()\n\tif cfg.Auth {\n\t\tr.Use(RequireAuth)\n\t}\n\tr.Delete(\"/users/{id}\", h)"), false},
		{"gin Use in an if", goMain(ginHead, "r := gin.Default()\n\tif cfg.Auth {\n\t\tr.Use(AuthMiddleware())\n\t}\n\tr.DELETE(\"/users/:id\", h)"), false},
		{"echo Use in an if", goMain(echoHead, "e := echo.New()\n\tif cfg.Auth {\n\t\te.Use(AuthMiddleware())\n\t}\n\te.DELETE(\"/users/:id\", h)"), false},
		{"chi Use in both branches", goMain(chiHead, "r := chi.NewRouter()\n\tif cfg.Auth {\n\t\tr.Use(RequireAuth)\n\t} else {\n\t\tr.Use(BasicAuth)\n\t}\n\tr.Delete(\"/users/{id}\", h)"), true},
		{"gin Use in an if whose else exits", goMain(ginHead, "r := gin.Default()\n\tif cfg.Auth {\n\t\tr.Use(AuthMiddleware())\n\t} else {\n\t\tlog.Fatal(\"auth\")\n\t}\n\tr.DELETE(\"/users/:id\", h)"), true},
		{"chi Use and the route in the same if", goMain(chiHead, "r := chi.NewRouter()\n\tif cfg.Auth {\n\t\tr.Use(RequireAuth)\n\t\tr.Delete(\"/users/{id}\", h)\n\t}"), true},
		{"chi Use in an if, route registered inside a later if", goMain(chiHead, "r := chi.NewRouter()\n\tif cfg.Auth {\n\t\tr.Use(RequireAuth)\n\t}\n\tif cfg.Admin {\n\t\tr.Delete(\"/users/{id}\", h)\n\t}"), false},
		{"chi logging Use in the else", goMain(chiHead, "r := chi.NewRouter()\n\tif cfg.Auth {\n\t\tr.Use(RequireAuth)\n\t} else {\n\t\tr.Use(middleware.Logger)\n\t}\n\tr.Delete(\"/users/{id}\", h)"), false},
		{"echo Use in both branches", goMain(echoHead, "e := echo.New()\n\tif cfg.Auth {\n\t\te.Use(AuthMiddleware())\n\t} else {\n\t\te.Use(BasicAuth())\n\t}\n\te.DELETE(\"/users/:id\", h)"), true},
		{"echo Use in both branches, after the route", goMain(echoHead, "e := echo.New()\n\te.DELETE(\"/users/:id\", h)\n\tif cfg.Auth {\n\t\te.Use(AuthMiddleware())\n\t} else {\n\t\te.Use(BasicAuth())\n\t}"), true},
		{"echo Use in an if, after the route", goMain(echoHead, "e := echo.New()\n\te.DELETE(\"/users/:id\", h)\n\tif cfg.Auth {\n\t\te.Use(AuthMiddleware())\n\t}"), false},
		{"gorilla Use in an if", muxMain("r := mux.NewRouter()\n\tif cfg.Auth {\n\t\tr.Use(AuthMiddleware)\n\t}\n\tr.HandleFunc(\"/users/{id}\", h).Methods(\"DELETE\")"), false},
		{"gorilla Use in an if whose else exits", muxMain("r := mux.NewRouter()\n\tif cfg.Auth {\n\t\tr.Use(AuthMiddleware)\n\t} else {\n\t\tos.Exit(1)\n\t}\n\tr.HandleFunc(\"/users/{id}\", h).Methods(\"DELETE\")"), true},
		{"gin Use in both branches, route on a later group", goMain(ginHead, "r := gin.Default()\n\tif store != nil {\n\t\tr.Use(RequireAuthToken(store))\n\t} else {\n\t\tr.Use(RequireAuthToken(token))\n\t}\n\truns := r.Group(\"/runs\")\n\truns.DELETE(\"/:id\", h)"), true},
		{"gin Use in an if, route on a group made before it", goMain(ginHead, "r := gin.Default()\n\truns := r.Group(\"/runs\")\n\tif store != nil {\n\t\tr.Use(RequireAuthToken(store))\n\t} else {\n\t\tr.Use(RequireAuthToken(token))\n\t}\n\truns.DELETE(\"/:id\", h)"), false},
		{"gin group Use in an if", goMain(ginHead, "r := gin.Default()\n\tingest := r.Group(\"/v1\")\n\tif ingestAuth != nil {\n\t\tingest.Use(ingestAuth)\n\t}\n\tingest.DELETE(\"/logs/:id\", h)"), false},
		{"chi With after Use in both branches", goMain(chiHead, "r := chi.NewRouter()\n\tif a {\n\t\tr.Use(RequireAuth)\n\t} else {\n\t\tr.Use(BasicAuth)\n\t}\n\tr.With(middleware.Logger).Delete(\"/users/{id}\", h)"), true},
		{"chi Group closure after Use in both branches", goMain(chiHead, "r := chi.NewRouter()\n\tif a {\n\t\tr.Use(RequireAuth)\n\t} else {\n\t\tr.Use(BasicAuth)\n\t}\n\tr.Group(func(r chi.Router) {\n\t\tr.Delete(\"/users/{id}\", h)\n\t})"), true},
		{"gin helper registers inside the if that ran the Use", goMain(ginHead, "r := gin.Default()\n\tv1 := r.Group(\"/api\")\n\tif auth != nil {\n\t\tprotected := v1.Group(\"\")\n\t\tprotected.Use(auth.RequireAuth())\n\t\tregisterRoutes(protected)\n\t}\n}\n\nfunc registerRoutes(g *gin.RouterGroup) {\n\tg.DELETE(\"/services/:id\", h)"), true},
		{"gin helper registers after the if that ran the Use", goMain(ginHead, "r := gin.Default()\n\tv1 := r.Group(\"/api\")\n\tif auth != nil {\n\t\tv1.Use(auth.RequireAuth())\n\t}\n\tregisterRoutes(v1)\n}\n\nfunc registerRoutes(g *gin.RouterGroup) {\n\tg.DELETE(\"/services/:id\", h)"), false},
		{"chi Use unconditional", goMain(chiHead, "r := chi.NewRouter()\n\tr.Use(RequireAuth)\n\tr.Delete(\"/users/{id}\", h)"), true},
		{"chi Use inside a route group closure", goMain(chiHead, "r := chi.NewRouter()\n\tr.Group(func(r chi.Router) {\n\t\tr.Use(RequireAuth)\n\t\tr.Delete(\"/users/{id}\", h)\n\t})"), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := scanFiles(t, c.files)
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

// A Use inside a block still contributes authorization evidence, as before
// #1374: only authentication is judged per path.
func TestGoUseInsideABranchKeepsAuthzEvidence(t *testing.T) {
	a, _ := scanFiles(t, goMain(ginHead, "r := gin.Default()\n\tr.Use(AuthMiddleware())\n\tif cfg.Admin {\n\t\tr.Use(RequireRole(\"admin\"))\n\t}\n\tr.DELETE(\"/users/:id\", h)"))
	rs := a.Routes()
	if len(rs) == 0 {
		t.Fatalf("route not read")
	}
	if rs[0].Authz == "" {
		t.Fatalf("authorization evidence dropped: %+v", rs[0])
	}
}
