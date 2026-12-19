package authz

import (
	"strings"
	"testing"
)

// #1250: rollops builds its console's routes on a fresh ServeMux inside
// (*Server).Handler(), and main wraps that handler in uiAuth before mounting
// it. The webhook constructor verifies GitHub's HMAC before it runs anything.
// Only the routes that are public on purpose may be leads.
func rollopsShape(mountUI string) map[string]string {
	return map[string]string{
		"go.mod": "module example.com/rollops\n\ngo 1.27.5\n",
		"internal/ui/ui.go": `package ui

import "net/http"

type Server struct{}

func New() *Server { return &Server{} }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /ui/api/promote", s.apiPromote)
	mux.HandleFunc("POST /ui/api/pause", s.apiPause)
	mux.HandleFunc("GET /ui/", s.index)
	return mux
}

func (s *Server) apiPromote(w http.ResponseWriter, r *http.Request) { s.act(w, r) }
func (s *Server) apiPause(w http.ResponseWriter, r *http.Request)   { s.act(w, r) }
func (s *Server) index(w http.ResponseWriter, r *http.Request)      {}
func (s *Server) act(w http.ResponseWriter, r *http.Request)        {}
`,
		"internal/git/webhook.go": `package git

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

func WebhookHandler(secret []byte, tick func()) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(secret) == 0 {
			http.NotFound(w, r)
			return
		}
		mac := hmac.New(sha256.New, secret)
		want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(want), []byte(r.Header.Get("X-Hub-Signature-256"))) {
			http.NotFound(w, r)
			return
		}
		tick()
	})
}
`,
		"cmd/rollopsd/main.go": `package main

import (
	"net/http"

	"example.com/rollops/internal/git"
	"example.com/rollops/internal/ui"
)

func main() {
	top := http.NewServeMux()
` + mountUI + `
	top.Handle("/v1/hooks/github", git.WebhookHandler(secret, tick))
	top.HandleFunc("/healthz", health)
	http.ListenAndServe(":8080", top)
}

func uiAuth(next http.Handler, o *OIDC) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !o.ok(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func health(w http.ResponseWriter, r *http.Request) {}
`,
	}
}

// routeAuth is each route's visible authentication: its Authn, "unseen" when
// the reader cannot see it either way, or "" for none visible.
func routeAuth(a *Analyzer) map[string]string {
	out := map[string]string{}
	for _, r := range a.Routes() {
		v := r.Authn
		if r.AuthnUnseen {
			v = "unseen"
		}
		out[r.Method+" "+r.Path] = v
	}
	return out
}

func TestGoRouterMountedThroughAWrapper(t *testing.T) {
	ui := []string{"GET /ui/", "POST /ui/api/pause", "POST /ui/api/promote"}
	cases := []struct {
		name, mount string
		uiAuth      string // "credited", "", "unseen"
	}{
		{"wrapped, held in a variable, mounted twice (rollops)",
			"\tuiHandler := uiAuth(ui.New().Handler(), oidc)\n\ttop.Handle(\"/ui\", uiHandler)\n\ttop.Handle(\"/ui/\", uiHandler)", "credited"},
		{"wrapped inline", "\ttop.Handle(\"/ui/\", uiAuth(ui.New().Handler(), oidc))", "credited"},
		{"wrapped, then the prefix stripped", "\ttop.Handle(\"/ui/\", http.StripPrefix(\"/ui\", uiAuth(ui.New().Handler(), oidc)))", "credited"},
		{"mounted without a wrapper: none visible, no regression", "\ttop.Handle(\"/ui/\", ui.New().Handler())", ""},
		{"never mounted where the reader can see: opaque, not unauthenticated", "\tserveUI(top)", "unseen"},
		// #1278 review: one router reached twice, once behind auth and once
		// bare. The bare path serves every route without authentication.
		{"mounted behind auth and again bare", "\th := ui.New().Handler()\n\ttop.Handle(\"/ui/\", uiAuth(h, oidc))\n\ttop.Handle(\"/debug/\", h)", ""},
		{"mounted bare and again behind auth", "\th := ui.New().Handler()\n\ttop.Handle(\"/debug/\", h)\n\ttop.Handle(\"/ui/\", uiAuth(h, oidc))", ""},
		{"behind auth on one mux, bare on another",
			"\th := ui.New().Handler()\n\ttop.Handle(\"/ui/\", uiAuth(h, oidc))\n\tpublic := http.NewServeMux()\n\tpublic.Handle(\"/debug/\", h)\n\tgo http.ListenAndServe(\":9090\", public)", ""},
		{"bare under a mux served behind auth, and bare under a public one",
			"\th := ui.New().Handler()\n\tauthed := http.NewServeMux()\n\tauthed.Handle(\"/ui/\", h)\n\tgo http.ListenAndServe(\":8443\", uiAuth(authed, oidc))\n\tpublic := http.NewServeMux()\n\tpublic.Handle(\"/debug/\", h)\n\tgo http.ListenAndServe(\":9090\", public)", ""},
		{"bare under a mux served behind auth only", "\th := ui.New().Handler()\n\tauthed := http.NewServeMux()\n\tauthed.Handle(\"/ui/\", h)\n\tgo http.ListenAndServe(\":8443\", uiAuth(authed, oidc))", "credited"},
		{"behind auth on both mounts", "\th := ui.New().Handler()\n\ttop.Handle(\"/ui/\", uiAuth(h, oidc))\n\ttop.Handle(\"/console/\", uiAuth(h, oidc))", "credited"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := scanFiles(t, rollopsShape(c.mount))
			got := routeAuth(a)
			for _, k := range ui {
				v, ok := got[k]
				switch {
				case !ok:
					t.Errorf("%s not read; routes %v", k, routeKeys(a))
				case c.uiAuth == "credited" && (v == "" || v == "unseen"):
					t.Errorf("%s authn %q, want the wrapper credited", k, v)
				case c.uiAuth != "credited" && v != c.uiAuth:
					t.Errorf("%s authn %q, want %q", k, v, c.uiAuth)
				}
			}
			if v := got["ALL /v1/hooks/github"]; v != inlineAuthLabel {
				t.Errorf("webhook constructor that verifies the HMAC: authn %q, want %q", v, inlineAuthLabel)
			}
			if v := got["ALL /healthz"]; v != "" {
				t.Errorf("/healthz authn %q, want none visible", v)
			}
		})
	}
}

// A handler wrapped in a call and held in a local variable is read like the
// call written inline.
func TestGoWrappedHandlerHeldInAVariable(t *testing.T) {
	inline := goMain(httpHead, "mux := http.NewServeMux()\n\tmux.Handle(\"DELETE /users/{id}\", requireAuth(h))\n\thttp.ListenAndServe(\":80\", mux)")
	viaVar := goMain(httpHead, "mux := http.NewServeMux()\n\tdel := requireAuth(h)\n\tmux.Handle(\"DELETE /users/{id}\", del)\n\thttp.ListenAndServe(\":80\", mux)")
	for name, files := range map[string]map[string]string{"inline": inline, "variable": viaVar} {
		a, _ := scanFiles(t, files)
		if got := authnLeads(a); len(got) != 0 {
			t.Errorf("%s: leads = %v, want none", name, got)
		}
	}
}

// rollops returns its console mux behind a header-setting wrapper; kiln serves
// a router another package returns through an http.Server literal. Both are
// the router the function built, and both are linked (#1250).
func TestGoReturnedRouterShapes(t *testing.T) {
	t.Run("returned behind a non-auth wrapper, mounted behind auth", func(t *testing.T) {
		files := rollopsShape("\tuiHandler := uiAuth(ui.New().Handler(), oidc)\n\ttop.Handle(\"/ui/\", uiHandler)")
		files["internal/ui/ui.go"] = strings.Replace(files["internal/ui/ui.go"], "\treturn mux\n}",
			"\treturn securityHeaders(mux)\n}\n\nfunc securityHeaders(next http.Handler) http.Handler { return next }", 1)
		a, _ := scanFiles(t, files)
		if v := routeAuth(a)["POST /ui/api/promote"]; v == "" || v == "unseen" {
			t.Errorf("authn %q, want uiAuth credited through securityHeaders(mux)", v)
		}
	})
	t.Run("served raw from another package through http.Server: none visible, not unseen", func(t *testing.T) {
		a, _ := scanFiles(t, map[string]string{
			"go.mod": "module example.com/kiln\n\ngo 1.27.5\n",
			"internal/daemon/daemon.go": "package daemon\n\nimport \"net/http\"\n\ntype Server struct{}\n\n" +
				"func New() *Server { return &Server{} }\n\n" +
				"func (s *Server) Handler() http.Handler {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"DELETE /builds/{id}\", s.del)\n\treturn mux\n}\n\n" +
				"func (s *Server) del(w http.ResponseWriter, r *http.Request) {}\n",
			"cmd/kilnd/main.go": "package main\n\nimport (\n\t\"net/http\"\n\n\t\"example.com/kiln/internal/daemon\"\n)\n\n" +
				"func main() {\n\tsrv := daemon.New()\n\ths := &http.Server{\n\t\tAddr:    \":8080\",\n\t\tHandler: srv.Handler(),\n\t}\n\t_ = hs.ListenAndServe()\n}\n",
		})
		if v, ok := routeAuth(a)["DELETE /builds/{id}"]; !ok || v != "" {
			t.Errorf("authn %q (read %v), want none visible: the router is served raw", v, ok)
		}
		if got := authnLeads(a); len(got) != 1 {
			t.Errorf("leads %v, want the DELETE route", got)
		}
	})
}

// #1278 review: a method call links the router of the method its receiver's
// type has, not any function of that name in the tree.
func TestGoReturnedRouterFollowsTheReceiver(t *testing.T) {
	uiPkg := func(pkg, route string) string {
		return "package " + pkg + "\n\nimport \"net/http\"\n\ntype Server struct{}\n\n" +
			"func New() *Server { return &Server{} }\n\n" +
			"func (s *Server) Handler() http.Handler {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"" + route + "\", s.h)\n\treturn mux\n}\n\n" +
			"func (s *Server) h(w http.ResponseWriter, r *http.Request) {}\n"
	}
	const auth = "\nfunc requireAuth(next http.Handler) http.Handler { return next }\n"
	t.Run("a library value's Handler is not the app's", func(t *testing.T) {
		a, _ := scanFiles(t, map[string]string{
			"go.mod":            "module example.com/app\n\ngo 1.27.5\n",
			"internal/ui/ui.go": uiPkg("ui", "POST /ui/api/delete"),
			"cmd/app/main.go": "package main\n\nimport (\n\t\"net/http\"\n\n\t\"github.com/acme/metrics\"\n)\n\n" +
				"func main() {\n\ttop := http.NewServeMux()\n\tm := metrics.New()\n\ttop.Handle(\"/metrics\", requireAuth(m.Handler()))\n\thttp.ListenAndServe(\":8080\", top)\n}\n" + auth,
		})
		if v := routeAuth(a)["POST /ui/api/delete"]; v != "unseen" {
			t.Errorf("ui route authn %q, want unseen: no caller serves the ui router", v)
		}
	})
	t.Run("two packages with a Handler: the receiver's constructor decides", func(t *testing.T) {
		a, _ := scanFiles(t, map[string]string{
			"go.mod":                  "module example.com/app\n\ngo 1.27.5\n",
			"internal/admin/admin.go": uiPkg("admin", "POST /admin/users"),
			"internal/shop/shop.go":   uiPkg("shop", "GET /shop/items"),
			"cmd/app/main.go": "package main\n\nimport (\n\t\"net/http\"\n\n\t\"example.com/app/internal/admin\"\n)\n\n" +
				"func main() {\n\ttop := http.NewServeMux()\n\tadm := admin.New()\n\ttop.Handle(\"/admin/\", requireAuth(adm.Handler()))\n\thttp.ListenAndServe(\":8080\", top)\n}\n" + auth,
		})
		got := routeAuth(a)
		if v := got["POST /admin/users"]; v == "" || v == "unseen" {
			t.Errorf("admin route authn %q, want requireAuth credited", v)
		}
		if v := got["GET /shop/items"]; v != "unseen" {
			t.Errorf("shop route authn %q, want unseen: nothing serves it", v)
		}
	})
	t.Run("a constructor that also returns an error", func(t *testing.T) {
		a, _ := scanFiles(t, map[string]string{
			"go.mod":                  "module example.com/app\n\ngo 1.27.5\n",
			"internal/admin/admin.go": uiPkg("admin", "POST /admin/users"),
			"internal/shop/shop.go":   uiPkg("shop", "GET /shop/items"),
			"cmd/app/main.go": "package main\n\nimport (\n\t\"net/http\"\n\n\t\"example.com/app/internal/admin\"\n)\n\n" +
				"func main() {\n\ttop := http.NewServeMux()\n\tadm, err := admin.New()\n\tif err != nil {\n\t\treturn\n\t}\n\ttop.Handle(\"/admin/\", requireAuth(adm.Handler()))\n\thttp.ListenAndServe(\":8080\", top)\n}\n" + auth,
		})
		got := routeAuth(a)
		if v := got["POST /admin/users"]; v == "" || v == "unseen" {
			t.Errorf("admin route authn %q, want requireAuth credited", v)
		}
		if v := got["GET /shop/items"]; v != "unseen" {
			t.Errorf("shop route authn %q, want unseen", v)
		}
	})
	// A receiver that is not a constructor call has a declared type: a
	// parameter, a struct field or a composite literal. One from a package
	// outside the scanned tree links nothing, and the app's only Handler is
	// not a stand-in for it (#1278 re-review); one from a scanned package
	// links that type's method.
	mainWith := func(imp, body, extra string) string {
		return "package main\n\nimport (\n\t\"net/http\"\n\n\t\"" + imp + "\"\n)\n\n" +
			"func main() {\n\ttop := http.NewServeMux()\n" + body + "\thttp.ListenAndServe(\":8080\", top)\n}\n" + extra + auth
	}
	for _, tc := range []struct {
		name, imp, body, extra string
	}{
		{"parameter", "%s", "\tmount(top, nil)\n",
			"\nfunc mount(top *http.ServeMux, m *%s.Server) {\n\ttop.Handle(\"/x/\", requireAuth(m.Handler()))\n}\n"},
		{"struct field", "%s", "\ta := &app{}\n\ta.mount(top)\n",
			"\ntype app struct {\n\tname string\n\tm    *%s.Server\n}\n\nfunc (a *app) mount(top *http.ServeMux) {\n\ttop.Handle(\"/x/\", requireAuth(a.m.Handler()))\n}\n"},
		{"composite literal", "%s", "\tm := &%s.Server{}\n\ttop.Handle(\"/x/\", requireAuth(m.Handler()))\n", ""},
	} {
		t.Run(tc.name+" of a library type", func(t *testing.T) {
			a, _ := scanFiles(t, map[string]string{
				"go.mod":            "module example.com/app\n\ngo 1.27.5\n",
				"internal/ui/ui.go": uiPkg("ui", "POST /ui/api/delete"),
				"cmd/app/main.go": mainWith("github.com/acme/metrics",
					strings.ReplaceAll(tc.body, "%s", "metrics"), strings.ReplaceAll(tc.extra, "%s", "metrics")),
			})
			if v := routeAuth(a)["POST /ui/api/delete"]; v != "unseen" {
				t.Errorf("ui route authn %q, want unseen: the receiver is a metrics.Server", v)
			}
		})
		t.Run(tc.name+" of a scanned type", func(t *testing.T) {
			a, _ := scanFiles(t, map[string]string{
				"go.mod":                  "module example.com/app\n\ngo 1.27.5\n",
				"internal/admin/admin.go": uiPkg("admin", "POST /admin/users"),
				"internal/shop/shop.go":   uiPkg("shop", "GET /shop/items"),
				"cmd/app/main.go": mainWith("example.com/app/internal/admin",
					strings.ReplaceAll(tc.body, "%s", "admin"), strings.ReplaceAll(tc.extra, "%s", "admin")),
			})
			got := routeAuth(a)
			if v := got["POST /admin/users"]; v == "" || v == "unseen" {
				t.Errorf("admin route authn %q, want requireAuth credited", v)
			}
			if v := got["GET /shop/items"]; v != "unseen" {
				t.Errorf("shop route authn %q, want unseen", v)
			}
		})
	}
}

// A wrapper the code may skip, or a variable rebound after it, is no
// credit: the route can be served without it (#1278 re-review).
func TestGoMountedHandlerNotCreditedWhenTheWrapperMayNotApply(t *testing.T) {
	for name, mount := range map[string]string{
		"auth only when a flag is set": "\th := ui.New().Handler()\n\tif cfg.Auth {\n\t\th = uiAuth(h, oidc)\n\t}\n\ttop.Handle(\"/ui/\", h)",
		"wrapped, then rebound bare":   "\th := uiAuth(ui.New().Handler(), oidc)\n\th = ui.New().Handler()\n\ttop.Handle(\"/ui/\", h)",
		"another variable wrapped":     "\tg := uiAuth(ui.New().Handler(), oidc)\n\t_ = g\n\th := ui.New().Handler()\n\ttop.Handle(\"/ui/\", h)",
	} {
		a, _ := scanFiles(t, rollopsShape(mount))
		if v := routeAuth(a)["POST /ui/api/promote"]; v != "" && v != "unseen" {
			t.Errorf("%s: POST /ui/api/promote credited to %q", name, v)
		}
	}
}

// #1278 review: a handler local the reader cannot pin to one value links as
// opaque. Assigned inside an if, else, switch or loop body, the wrapper may
// or may not apply, so neither crediting it nor calling the router bare is
// supported; reassigned in straight-line code, each read sees the value
// assigned before it, so a self-wrap h = uiAuth(h, …) is the wrapped router.
func TestGoHandlerLocalAssignedConditionally(t *testing.T) {
	cases := []struct {
		name, mount, want string // want: "credited", "", "unseen"
	}{
		{"wrapped only when a flag is set",
			"\th := ui.New().Handler()\n\tif cfg.Auth {\n\t\th = uiAuth(ui.New().Handler(), oidc)\n\t}\n\ttop.Handle(\"/ui/\", h)", "unseen"},
		{"if/else, the dev branch bare",
			"\tvar h http.Handler\n\tif cfg.Dev {\n\t\th = ui.New().Handler()\n\t} else {\n\t\th = uiAuth(ui.New().Handler(), oidc)\n\t}\n\ttop.Handle(\"/ui/\", h)", "unseen"},
		{"wrapped, then bare when a flag is set",
			"\th := uiAuth(ui.New().Handler(), oidc)\n\tif cfg.Dev {\n\t\th = ui.New().Handler()\n\t}\n\ttop.Handle(\"/ui/\", h)", "unseen"},
		{"a switch case rebinds it bare",
			"\th := uiAuth(ui.New().Handler(), oidc)\n\tswitch cfg.Mode {\n\tcase \"dev\":\n\t\th = ui.New().Handler()\n\t}\n\ttop.Handle(\"/ui/\", h)", "unseen"},
		{"a loop rewraps it",
			"\th := uiAuth(ui.New().Handler(), oidc)\n\tfor _, mw := range extra {\n\t\th = mw(h)\n\t}\n\ttop.Handle(\"/ui/\", h)", "unseen"},
		{"wrapped unconditionally in place",
			"\th := ui.New().Handler()\n\th = uiAuth(h, oidc)\n\ttop.Handle(\"/ui/\", h)", "credited"},
		{"wrapped in place, then the flag only logs",
			"\th := ui.New().Handler()\n\th = uiAuth(h, oidc)\n\tif cfg.Dev {\n\t\tlog.Println(\"dev\")\n\t}\n\ttop.Handle(\"/ui/\", h)", "credited"},
		{"wrapped, then rebound bare in straight-line code",
			"\th := uiAuth(ui.New().Handler(), oidc)\n\th = ui.New().Handler()\n\ttop.Handle(\"/ui/\", h)", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := scanFiles(t, rollopsShape(c.mount))
			v, ok := routeAuth(a)["POST /ui/api/promote"]
			switch {
			case !ok:
				t.Fatalf("route not read; routes %v", routeKeys(a))
			case c.want == "credited" && (v == "" || v == "unseen"):
				t.Errorf("authn %q, want the wrapper credited", v)
			case c.want != "credited" && v != c.want:
				t.Errorf("authn %q, want %q", v, c.want)
			}
		})
	}
}
