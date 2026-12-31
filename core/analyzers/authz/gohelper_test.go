package authz

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/internal/testenv"
)

// Routes registered through a table, as rollops does, and a handler that is served without
// a router, as kiln does (#1255).
func TestGoRoutesThroughAFunction(t *testing.T) {
	const table = `package api

import "net/http"

type table struct {
	mux *http.ServeMux
}

func (t *table) add(method, path string, h http.HandlerFunc) {
	t.mux.HandleFunc(method+" "+path, h)
}

func (t *table) read(path string, h http.HandlerFunc) {
	t.add("GET", path, h)
}

func freeze(w http.ResponseWriter, r *http.Request) {}

func guarded(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		w.WriteHeader(http.StatusUnauthorized)
	}
}
`
	routes := func(body string) string {
		return "package api\n\nimport \"net/http\"\n\nfunc New(all []string) http.Handler {\n\troutes := &table{mux: http.NewServeMux()}\n" + body + "\treturn routes.mux\n}\n"
	}
	// Nobody calls table.read in most of them, so nothing says what line 14 registers.
	for name, c := range map[string]struct {
		files  map[string]string
		want   []string // method, path, line and what is seen of authentication
		unread []string
	}{
		"a table": {map[string]string{"api/table.go": table, "api/routes.go": routes("\troutes.add(\"POST\", \"/v1/freeze\", freeze)\n\troutes.add(\"GET\", \"/v1/open\", freeze)\n")},
			[]string{"POST /v1/freeze api/routes.go:7", "GET /v1/open api/routes.go:8"}, []string{"api/table.go:14"}},
		"by way of another": {map[string]string{"api/table.go": table, "api/routes.go": routes("\troutes.read(\"/v1/open\", freeze)\n")},
			[]string{"GET /v1/open api/routes.go:7"}, nil},
		"with a handler that checks": {map[string]string{"api/table.go": table, "api/routes.go": routes("\troutes.add(\"POST\", \"/v1/freeze\", guarded)\n")},
			[]string{"POST /v1/freeze api/routes.go:7 authenticated"}, []string{"api/table.go:14"}},
		"one path from outside": {map[string]string{"api/table.go": table, "api/routes.go": routes("\troutes.add(\"POST\", \"/v1/freeze\", freeze)\n\tfor _, p := range all {\n\t\troutes.add(\"GET\", p, freeze)\n\t}\n")},
			[]string{"POST /v1/freeze api/routes.go:7"}, []string{"api/routes.go:9", "api/table.go:14"}},
		"by way of another, unknown": {map[string]string{"api/table.go": table, "api/routes.go": routes("\troutes.read(all[0], freeze)\n")}, nil, []string{"api/routes.go:7"}},
		"by way of two": {map[string]string{"api/table.go": table, "api/routes.go": "package api\n\nimport \"net/http\"\n\nfunc (t *table) public(name string, h http.HandlerFunc) {\n\tt.read(\"/pub/\"+name, h)\n}\n\nfunc New() http.Handler {\n\troutes := &table{mux: http.NewServeMux()}\n\troutes.public(\"a\", freeze)\n\treturn routes.mux\n}\n"},
			[]string{"GET /pub/a api/routes.go:11"}, nil},
		"two in small letters": {map[string]string{"a/a.go": "package a\n\nimport (\n\t\"net/http\"\n\t\"strings\"\n)\n\nfunc handle(mux *http.ServeMux, method, name string) {\n\tmux.HandleFunc(strings.ToUpper(method)+\" /x/\"+strings.ToUpper(name), nil)\n}\n\nfunc main() {\n\tmux := http.NewServeMux()\n\thandle(mux, \"post\", \"a\")\n\thttp.ListenAndServe(\":80\", mux)\n}\n"},
			[]string{"POST /x/A a/a.go:14"}, nil},
		"a method in small letters": {map[string]string{"a/a.go": "package a\n\nimport (\n\t\"net/http\"\n\t\"strings\"\n)\n\nfunc handle(mux *http.ServeMux, method, path string) {\n\tmux.HandleFunc(strings.ToUpper(method)+\" \"+path, nil)\n}\n\nfunc main() {\n\tmux := http.NewServeMux()\n\thandle(mux, \"post\", \"/a\")\n\thttp.ListenAndServe(\":80\", mux)\n}\n"},
			[]string{"POST /a a/a.go:14"}, nil},
		"a path that doubles": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\nfunc handle(mux *http.ServeMux, path string) {\n" + strings.Repeat("\tpath = path + path\n", 60) + "\tmux.HandleFunc(path, nil)\n}\n\nfunc main() {\n\tmux := http.NewServeMux()\n\thandle(mux, \"/a\")\n\thttp.ListenAndServe(\":80\", mux)\n}\n"},
			nil, []string{"a/a.go:71"}},
		"more added to it": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\nfunc handle(mux *http.ServeMux, path string) {\n\tpath += \"/x\"\n\tmux.HandleFunc(path, nil)\n}\n\nfunc main() {\n\tmux := http.NewServeMux()\n\thandle(mux, \"/a\")\n\thttp.ListenAndServe(\":80\", mux)\n}\n"},
			nil, []string{"a/a.go:12"}},
		"another handler": {map[string]string{"api/table.go": table, "api/routes.go": "package api\n\nimport \"net/http\"\n\nfunc public(mux *http.ServeMux, path string, h http.HandlerFunc) {\n\th = freeze\n\tmux.HandleFunc(path, h)\n}\n\nfunc New() http.Handler {\n\tmux := http.NewServeMux()\n\tpublic(mux, \"/a\", guarded)\n\treturn mux\n}\n"},
			[]string{"ALL /a api/routes.go:12"}, []string{"api/table.go:14"}},
		"gorilla, by way of another": {map[string]string{"a/a.go": "package a\n\nimport (\n\t\"net/http\"\n\n\t\"github.com/gorilla/mux\"\n)\n\nfunc handle(r *mux.Router, path string, h http.HandlerFunc) {\n\tr.Path(path).HandlerFunc(h)\n}\n\nfunc main() {\n\tr := mux.NewRouter()\n\thandle(r, \"/a\", nil)\n\tr.HandleFunc(at, nil).Methods(\"GET\")\n\thttp.ListenAndServe(\":80\", r)\n}\n"},
			[]string{"ALL /a a/a.go:15"}, []string{"a/a.go:16"}},
		"gorilla, a method by its name": {map[string]string{"a/a.go": "package a\n\nimport (\n\t\"net/http\"\n\n\t\"github.com/gorilla/mux\"\n)\n\nfunc main() {\n\tr := mux.NewRouter()\n\tr.HandleFunc(\"/a\", nil).Methods(http.MethodPut, \"GET\")\n\thttp.ListenAndServe(\":80\", r)\n}\n"},
			[]string{"PUT /a a/a.go:11", "GET /a a/a.go:11"}, nil},
		"beside a router of that name": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\ntype other struct {\n\tmux *http.ServeMux\n}\n\ntype server struct {\n\ta, mux http.Handler\n}\n\nfunc (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {\n\ts.mux.ServeHTTP(w, r)\n}\n\nfunc main() {\n\thttp.ListenAndServe(\":80\", &server{})\n}\n"},
			[]string{"ALL / a/a.go:18"}, nil},
		"a server that has another one": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\ntype server struct{ mux *httputil.ReverseProxy }\n\nfunc (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {\n\ts.mux.ServeHTTP(w, r)\n}\n\nfunc main() {\n\thttp.ListenAndServe(\":80\", &server{})\n}\n"},
			[]string{"ALL / a/a.go:12"}, nil},
		"another Get": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\ntype server struct{ mux *http.ServeMux }\n\nfunc (s *server) Get(path string, h http.HandlerFunc) {\n\ts.mux.HandleFunc(\"GET \"+path, h)\n}\n\nfunc main() {\n\ts := &server{mux: http.NewServeMux()}\n\ts.Get(\"/a\", func(w http.ResponseWriter, r *http.Request) { use(r.URL.Query().Get(\"id\"), r.Header.Get(name)) })\n\thttp.ListenAndServe(\":80\", s.mux)\n}\n"},
			[]string{"GET /a a/a.go:13"}, nil},
		"handed on in a return": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\nfunc add(mux *http.ServeMux, method, path string) error {\n\tmux.HandleFunc(method+\" \"+path, nil)\n\treturn nil\n}\n\nfunc read(mux *http.ServeMux, path string) error {\n\treturn add(mux, \"GET\", path)\n}\n\nfunc main() {\n\tmux := http.NewServeMux()\n\tread(mux, \"/a\")\n\thttp.ListenAndServe(\":80\", mux)\n}\n"},
			[]string{"GET /a a/a.go:16"}, nil},
		"a server that has a router": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\ntype server struct{ mux *http.ServeMux }\n\nfunc (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {\n\ts.mux.ServeHTTP(w, r)\n}\n\nfunc main() {\n\thttp.ListenAndServe(\":80\", &server{})\n}\n"},
			nil, nil},
		"gorilla, an unknown method": {map[string]string{"a/a.go": "package a\n\nimport (\n\t\"net/http\"\n\n\t\"github.com/gorilla/mux\"\n)\n\nfunc handle(r *mux.Router, method string, h http.HandlerFunc) {\n\tr.HandleFunc(\"/a\", h).Methods(method)\n}\n\nfunc main() {\n\tr := mux.NewRouter()\n\thandle(r, \"PUT\", nil)\n\tr.HandleFunc(\"/b\", nil).Methods(verb)\n\thttp.ListenAndServe(\":80\", r)\n}\n"},
			[]string{"PUT /a a/a.go:15"}, []string{"a/a.go:16"}},
		"a group under a prefix": {map[string]string{"a/a.go": "package a\n\nimport \"github.com/gin-gonic/gin\"\n\nfunc users(r *gin.Engine, prefix string) {\n\tg := r.Group(prefix)\n\tg.GET(\"/users\", nil)\n}\n\nfunc main() {\n\tr := gin.New()\n\tusers(r, \"/v1\")\n\tr.Run()\n}\n"},
			[]string{"GET /v1/users a/a.go:7"}, nil},
		"a router built under one": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\nfunc build(prefix string) http.Handler {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(prefix+\"/users\", nil)\n\treturn mux\n}\n\nfunc main() {\n\thttp.ListenAndServe(\":80\", build(\"/a\"))\n\thttp.ListenAndServe(\":81\", build(\"/b\"))\n}\n"},
			[]string{"ALL /a/users a/a.go:12", "ALL /b/users a/a.go:13"}, nil},
		"another handler, in second": {map[string]string{"api/table.go": table, "api/routes.go": "package api\n\nimport \"net/http\"\n\nfunc public(mux *http.ServeMux, path string, h http.HandlerFunc) {\n\t_, h = choose()\n\tmux.HandleFunc(path, h)\n}\n\nfunc New() http.Handler {\n\tmux := http.NewServeMux()\n\tpublic(mux, \"/a\", guarded)\n\treturn mux\n}\n"},
			[]string{"ALL /a api/routes.go:12"}, []string{"api/table.go:14"}},
		"one builder by way of another": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\nfunc inner(path string, h http.HandlerFunc) *http.ServeMux {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(path, h)\n\treturn mux\n}\n\nfunc build(path string, h http.HandlerFunc) *http.ServeMux {\n\treturn inner(path, h)\n}\n\nfunc main() {\n\tgo http.ListenAndServe(\":80\", build(\"/a\", one))\n\thttp.ListenAndServe(\":81\", build(\"/a\", two))\n}\n"},
			[]string{"ALL /a a/a.go:16", "ALL /a a/a.go:17"}, nil},
		"one path, two routers": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\nfunc build(path string) *http.ServeMux {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(path, nil)\n\treturn mux\n}\n\nfunc main() {\n\tgo http.ListenAndServe(\"127.0.0.1:80\", build(\"/a\"))\n\thttp.ListenAndServe(\":80\", build(\"/a\"))\n}\n"},
			[]string{"ALL /a a/a.go:12", "ALL /a a/a.go:13"}, nil},
		"all on one line": {map[string]string{"a/a.go": "package a\n\nimport (\n\t\"net\"\n\t\"net/http\"\n)\n\nfunc main(){ln, _ := net.Listen(\"tcp\", \"127.0.0.1:0\"); mux := http.NewServeMux(); mux.HandleFunc(\"/a\", nil); http.Serve(ln, mux)}\n"},
			[]string{"ALL /a a/a.go:8"}, nil},
		"two unknown paths": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\nfunc handle(mux *http.ServeMux, path string) {\n\tmux.HandleFunc(path, nil)\n}\n\nfunc main() {\n\tmux := http.NewServeMux()\n\thandle(mux, one)\n\thandle(mux, two)\n\thandle(mux, \"\")\n\thttp.ListenAndServe(\":80\", mux)\n}\n"},
			nil, []string{"a/a.go:11", "a/a.go:12"}},
		"worked out from it": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\nfunc handle(mux *http.ServeMux, prefix string) {\n\tp := compute(prefix)\n\tmux.HandleFunc(p, nil)\n}\n\nfunc main() {\n\tmux := http.NewServeMux()\n\thandle(mux, \"/a\")\n\thttp.ListenAndServe(\":80\", mux)\n}\n"},
			nil, []string{"a/a.go:7"}},
		"a field of the name": {map[string]string{"api/table.go": table, "api/routes.go": "package api\n\nimport \"net/http\"\n\ntype s struct{ h http.HandlerFunc }\n\nfunc (s *s) public(mux *http.ServeMux, path string, h http.HandlerFunc) {\n\tmux.HandleFunc(path, s.h)\n}\n\nfunc New(x *s) http.Handler {\n\tmux := http.NewServeMux()\n\tx.public(mux, \"/a\", guarded)\n\treturn mux\n}\n"},
			[]string{"ALL /a api/routes.go:13"}, []string{"api/table.go:14"}},
		"never called": {map[string]string{"api/table.go": table}, nil, []string{"api/table.go:14"}},
		"a path that is worked out": {goMain(httpHead, "\tmux := http.NewServeMux()\n\tmux.HandleFunc(prefix+\"/a\", nil)\n\tmux.HandleFunc(\"/b\", nil)\n\thttp.ListenAndServe(\":80\", mux)\n"),
			[]string{"ALL /b cmd/server/main.go:8"}, []string{"cmd/server/main.go:7"}},
		"a function with the router": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\nfunc handle(mux *http.ServeMux, path string, h http.HandlerFunc) {\n\tpath = \"/v1\" + path\n\tmux.HandleFunc(\"GET \"+path, h)\n}\n\nfunc main() {\n\tmux := http.NewServeMux()\n\thandle(mux, \"/a\", nil)\n\thttp.ListenAndServe(\":80\", mux)\n}\n"},
			[]string{"GET /v1/a a/a.go:12"}, nil},
		"set anew in a branch": {map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\nfunc handle(mux *http.ServeMux, path string, h http.HandlerFunc) {\n\tif dev {\n\t\tpath = \"/dev\" + path\n\t}\n\tmux.HandleFunc(path, h)\n}\n\nfunc main() {\n\tmux := http.NewServeMux()\n\thandle(mux, \"/a\", nil)\n\thttp.ListenAndServe(\":80\", mux)\n}\n"},
			nil, []string{"a/a.go:14"}},
	} {
		t.Run(name, func(t *testing.T) {
			a, _ := scanFiles(t, c.files)
			var got, unread []string
			for _, r := range a.Routes() {
				s := fmt.Sprintf("%s %s %s:%d", r.Method, r.Path, r.FilePath, r.Line)
				if r.Authn != "" {
					s += " authenticated"
				}
				got = append(got, s)
			}
			for _, r := range a.UnreadRoutes() {
				s := fmt.Sprintf("%s:%d", r.FilePath, r.Line)
				unread = append(unread, s)
			}
			slices.Sort(got)
			slices.Sort(c.want)
			if !slices.Equal(got, c.want) {
				t.Errorf("routes\n got %q\nwant %q", got, c.want)
			}
			if !slices.Equal(unread, c.unread) {
				t.Errorf("unread\n got %q\nwant %q", unread, c.unread)
			}
		})
	}
}

func TestGoHandlerWithoutARouter(t *testing.T) {
	const receiver = "type receiver struct{ state string }\n\nfunc (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {}\n"
	for name, c := range map[string]struct {
		body           string
		want, loopback bool
	}{
		"on a listener":               {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\trecv := &receiver{state: \"a\"}\n\thttp.Serve(ln, recv)\n", true, true},
		"in a server":                 {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\trecv := &receiver{state: \"a\"}\n\tsrv := &http.Server{Handler: recv}\n\tgo srv.Serve(ln)\n", true, true},
		"at an address":               {"\thttp.ListenAndServe(\"localhost:80\", &receiver{})\n", true, true},
		"for everyone":                {"\trecv := &receiver{}\n\thttp.ListenAndServe(\":80\", recv)\n", true, false},
		"for everyone, listener":      {"\tln, err := net.Listen(\"tcp\", addr)\n\trecv := &receiver{}\n\thttp.Serve(ln, recv)\n", true, false},
		"a listener handed in":        {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tuse(ln)\n\thttp.Serve(public, &receiver{})\n", true, false},
		"a listener set again":        {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tln = public\n\thttp.Serve(ln, &receiver{})\n", true, false},
		"a listener of an if":         {"\tif ln, err := net.Listen(\"tcp\", \"127.0.0.1:0\"); err == nil {\n\t\tln.Close()\n\t}\n\thttp.Serve(ln, &receiver{})\n", true, false},
		"one of two listeners":        {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tm, err := net.Listen(\"tcp\", \":80\")\n\trecv := &receiver{}\n\thttp.Serve(m, recv)\n", true, false},
		"a listener for another":      {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tuse(ln)\n\trecv := &receiver{}\n\thttp.ListenAndServe(addr, recv)\n", true, false},
		"a public listener, too":      {"\tsrv := &http.Server{Addr: \"localhost:80\", Handler: &receiver{}}\n\tsrv.Serve(public)\n", true, false},
		"a local server beside":       {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tdiagnostics.Serve(ln)\n\thttp.ListenAndServe(addr, &receiver{})\n", true, false},
		"two servers":                 {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\ta := &http.Server{Handler: other}\n\ta.Serve(ln)\n\tb := &http.Server{Handler: &receiver{}}\n\trun(b)\n", true, false},
		"an address set later":        {"\tsrv := &http.Server{Addr: \"127.0.0.1:80\", Handler: &receiver{}}\n\tsrv.Addr = \":80\"\n\tsrv.ListenAndServe()\n", true, false},
		"its method, on its own":      {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tsrv := &http.Server{Handler: &receiver{}}\n\tserve := srv.Serve\n\tserve(public)\n\tuse(ln, err)\n", true, false},
		"a method value, then public": {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tsrv := &http.Server{Handler: &receiver{}}\n\tgo srv.Serve(ln)\n\tstop := srv.Close\n\tsrv.ListenAndServe()\n\tuse(stop, err)\n", true, false},
		"opened after it":             {"\tgo http.Serve(ln, &receiver{})\n\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tuse(ln, err)\n", true, false},
		"a server, opened after it":   {"\tsrv := &http.Server{Handler: &receiver{}}\n\tgo srv.Serve(ln)\n\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tuse(ln, err)\n", true, false},
		"opened again, here":          {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tgo http.Serve(ln, &receiver{})\n\tln, err = net.Listen(\"tcp\", \"127.0.0.1:1\")\n\tuse(ln, err)\n", true, true},
		"replaced by a function":      {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\treplace(&ln)\n\thttp.Serve(ln, &receiver{})\n\tln, err = net.Listen(\"tcp\", \"127.0.0.1:1\")\n\tuse(err)\n", true, false},
		"looked at before":            {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tif err == nil && ln != nil {\n\t\thttp.Serve(ln, &receiver{})\n\t}\n", true, true},
		"compared, only":              {"\tdebug := &http.Server{Addr: \"127.0.0.1:81\", Handler: &receiver{}}\n\tif debug != nil {\n\t\tgo debug.ListenAndServe()\n\t}\n\tapi.Serve(public)\n", true, true},
		"another one's address":       {"\tdebug := &http.Server{Addr: \"127.0.0.1:81\", Handler: &receiver{}}\n\tapi.Addr = \":80\"\n\tdebug.ListenAndServe()\n", true, true},
		"under another name":          {"\tsrv := &http.Server{Addr: \"127.0.0.1:81\", Handler: &receiver{}}\n\talias := srv\n\talias.Serve(public)\n", true, false},
		"beside a public one":         {"\tdebug := &http.Server{Addr: \"127.0.0.1:81\", Handler: &receiver{}}\n\tgo debug.ListenAndServe()\n\tapi.Serve(public)\n", true, true},
		"another one's listener":      {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tdiagnostics.Serve(ln)\n\trun(&http.Server{Handler: &receiver{}})\n", true, false},
		"handed on, too":              {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tsrv := &http.Server{Handler: &receiver{}}\n\tgo srv.Serve(ln)\n\trun(srv)\n", true, false},
		"a listener in a block":       {"\tif x {\n\t\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\t\tuse(ln, err)\n\t}\n\thttp.Serve(ln, &receiver{})\n", true, false},
		"returned":                    {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\treturn http.Serve(ln, &receiver{})\n", true, true},
		"returned, everyone":          {"\treturn http.ListenAndServe(\":80\", &receiver{})\n", true, false},
		"replaced in second":          {"\tln, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\n\tother, ln = ln, public\n\thttp.Serve(ln, &receiver{})\n", true, false},
		"not served":                  {"\trecv := &receiver{}\n\tuse(recv)\n", false, false},
		"a file server":               {"\thttp.ListenAndServe(\":80\", http.FileServer(http.Dir(\".\")))\n", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			a, _ := scanFiles(t, goMain("package main\n\nimport (\n\t\"net\"\n\t\"net/http\"\n)\n\n"+receiver, c.body))
			var found []Route
			for _, r := range a.Routes() {
				if r.Handler != "" {
					found = append(found, r)
				}
			}
			if len(found) > 0 != c.want || len(found) > 1 {
				t.Fatalf("handlers %+v, want one: %v", found, c.want)
			}
			if c.want && (found[0].Handler != "receiver" || found[0].Loopback != c.loopback) {
				t.Errorf("got %+v, want loopback %v", found[0], c.loopback)
			}
		})
	}
}

func TestSetNames(t *testing.T) {
	code := "a, b = b, a; c := 1\nif d != e { f += 1 }\nif g <= h || i == j { k <<= 2 }\nfor _, l := range m { n.o = 1 }\n"
	if got := strings.Join(setNames(code), " "); got != "a b c f k for _ l" {
		t.Errorf("got %q", got)
	}
}

// Many calls of a function with many routes give each route once.
func TestManyCallsOfOneFunction(t *testing.T) {
	testenv.Linear(t, 100, func(n int) func() {
		files := map[string]string{"a/a.go": "package a\n\nimport \"net/http\"\n\nfunc add(name string) {\n" + strings.Repeat("\thttp.HandleFunc(\"/a\", nil)\n", 50) + "}\n\nfunc main() {\n" + strings.Repeat("\tadd(\"x\")\n", n) + "\thttp.ListenAndServe(\":80\", nil)\n}\n"}
		return func() {
			if a, _ := scanFiles(t, files); len(a.Routes()) == 0 {
				t.Error("no route")
			}
		}
	})
}

// A public listener behind a local one makes the router public.
func TestARouterOnTwoListeners(t *testing.T) {
	a, _ := scanFiles(t, goMain(httpHead, "\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", nil)\n\tgo http.ListenAndServe(\"127.0.0.1:80\", mux)\n\thttp.Serve(public, mux)\n"))
	for _, r := range a.Routes() {
		if r.Loopback {
			t.Errorf("%+v: only on this machine", r)
		}
	}
}

// A function that builds routers, one for this machine and one for everyone.
func TestOneRouteOnTwoRouters(t *testing.T) {
	const build = "func build(h http.Handler) *http.ServeMux {\n\tmux := http.NewServeMux()\n\tmux.Handle(\"/health\", h)\n\treturn mux\n}\n\n"
	local, public := "\tgo http.ListenAndServe(\"127.0.0.1:80\", build(a))\n", "\tgo http.ListenAndServe(\":80\", build(b))\n"
	for name, c := range map[string]struct {
		body     string
		loopback bool
	}{"local first": {local + public, false}, "public first": {public + local, false}, "both local": {local + local, true}} {
		a, _ := scanFiles(t, goMain(httpHead+build, c.body))
		if r := a.Routes(); len(r) != 1 || r[0].Loopback != c.loopback {
			t.Errorf("%s: got %+v, want one route, on this machine only: %v", name, r, c.loopback)
		}
	}
}

// The route on the public router is the one that counts, with what guards it there.
func TestOneRouteGuardedInPublic(t *testing.T) {
	const build = "func build() *http.ServeMux {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", nil)\n\treturn mux\n}\n\n"
	local, public := "\tgo http.ListenAndServe(\"127.0.0.1:80\", build())\n", "\tgo http.ListenAndServe(\":80\", requireAuth(build()))\n"
	const held = "\tm := build()\n\tgo http.ListenAndServe(\"127.0.0.1:80\", m)\n\tgo http.ListenAndServe(\":80\", requireAuth(m))\n"
	a, _ := scanFiles(t, goMain(httpHead+build, held))
	if r := a.Routes(); len(r) != 1 || r[0].Loopback {
		t.Errorf("got %+v, want one public route\n%s", r, held)
	}
	for _, body := range []string{local + public, public + local} {
		a, _ := scanFiles(t, goMain(httpHead+build, body))
		if r := a.Routes(); len(r) != 1 || r[0].Loopback || r[0].Authn == "" {
			t.Errorf("got %+v, want one public route behind a check\n%s", r, body)
		}
	}
}

// The same, with routers that the function builds anew for each path it is handed.
func TestOneRouteOnTwoBuiltRouters(t *testing.T) {
	const build = "func build(path string) *http.ServeMux {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(path, nil)\n\tmux.HandleFunc(\"/health\", nil)\n\treturn mux\n}\n\n"
	local, public := "\tgo http.ListenAndServe(\"127.0.0.1:80\", build(\"/a\"))\n", "\tgo http.ListenAndServe(\":80\", build(\"/b\"))\n"
	for name, c := range map[string]struct {
		body     string
		loopback bool
	}{"local first": {local + public, false}, "public first": {public + local, false}, "both local": {local + local, true}} {
		a, _ := scanFiles(t, goMain(httpHead+build, c.body))
		found := 0
		for _, r := range a.Routes() {
			if r.Path == "/health" {
				found++
				if r.Loopback != c.loopback {
					t.Errorf("%s: %+v, on this machine only: want %v", name, r, c.loopback)
				}
			}
		}
		if found != 1 {
			t.Errorf("%s: %d routes /health, want one", name, found)
		}
	}
}

// What is open to more people comes first, then what fewer checks guard.
func TestExposed(t *testing.T) {
	order := []int{ // each more open than the next
		exposed(false, "", "", false), exposed(false, "", "", true), exposed(false, "login", "", false), exposed(false, "login", "admin", false),
		exposed(true, "", "", false), exposed(true, "", "", true), exposed(true, "login", "", false),
	}
	for i := range order[1:] {
		if order[i] <= order[i+1] {
			t.Errorf("place %d is not more open than the next: %v", i, order)
		}
	}
}

// Of two public routers, the one without a check counts, whatever their order.
func TestOneRouteOpenOnTheSecondRouter(t *testing.T) {
	const build = "func build(path string) *http.ServeMux {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(path, nil)\n\tmux.HandleFunc(\"/users\", nil)\n\treturn mux\n}\n\n"
	guarded, open := "\tgo http.ListenAndServe(\":80\", requireAuth(build(\"/a\")))\n", "\tgo http.ListenAndServe(\":81\", build(\"/b\"))\n"
	for body, want := range map[string]bool{guarded + open: false, open + guarded: false, guarded + guarded: true} {
		a, _ := scanFiles(t, goMain(httpHead+build, body))
		found := false
		for _, r := range a.Routes() {
			if r.Path == "/users" {
				found = true
				if (r.Authn != "") != want {
					t.Errorf("%+v, behind a check: want %v\n%s", r, want, body)
				}
			}
		}
		if !found {
			t.Errorf("no route /users\n%s", body)
		}
	}
}

// A handler that a function serves at the address it is handed is listed once for each call.
func TestServedAtAHandedAddress(t *testing.T) {
	const server = "type server struct{}\n\nfunc (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {}\n\n"
	run := func(name string) string {
		return "func " + name + "(addr string) {\n\thttp.HandleFunc(\"/a\", nil)\n\thttp.ListenAndServe(addr, &server{})\n}\n\n"
	}
	for name, c := range map[string]struct {
		head, body string
		want       []bool // for each, whether it is on this machine only
	}{
		// What the function serves for nobody in particular stays listed: others may call it.
		"local":        {run("run"), "\trun(\"127.0.0.1:80\")\n", []bool{false, true}},
		"public":       {run("run"), "\trun(\":80\")\n", []bool{false, false}},
		"never called": {run("run"), "", []bool{false}},
		"with two routers": {"func run(mux *http.ServeMux) {\n\tmux.HandleFunc(\"/a\", nil)\n\thttp.ListenAndServe(\":80\", &server{})\n}\n\n",
			"\ta := http.NewServeMux()\n\tb := http.NewServeMux()\n\trun(a)\n\trun(b)\n", []bool{false}},
	} {
		a, _ := scanFiles(t, goMain(httpHead+server+c.head, c.body))
		var got []bool
		for _, r := range a.Routes() {
			if r.Handler == "server" {
				got = append(got, r.Loopback)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: served on this machine only %v, want %v", name, got, c.want)
		}
	}
}

// A router that is only served on this machine says so in the report.
func TestARouterOnThisMachine(t *testing.T) {
	a, _ := scanFiles(t, goMain(httpHead, "\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", nil)\n\thttp.ListenAndServe(\"127.0.0.1:80\", mux)\n"))
	if r := a.Routes(); len(r) != 1 || !r[0].Loopback {
		t.Errorf("got %+v, want one route on this machine", r)
	}
}

// Neither many servers nor handlers that go through many hands make a function slow to read.
func TestManyServers(t *testing.T) {
	many := func(line string) func(int) string {
		return func(n int) string {
			return "package main\n\nimport (\n\t\"net\"\n\t\"net/http\"\n)\n\nfunc main() {\n\tln, _ := net.Listen(\"tcp\", \"127.0.0.1:0\")\n" + strings.Repeat(line, n) + "}\n"
		}
	}
	for name, src := range map[string]func(int) string{
		"serve":   many("\tgo http.Serve(ln, h)\n"),
		"servers": many("\tgo run(&http.Server{Handler: h})\n"),
	} {
		t.Run(name, func(t *testing.T) {
			testenv.Linear(t, 1000, func(n int) func() {
				files := map[string]string{"main.go": src(n)}
				return func() { scanFiles(t, files) }
			})
		})
	}
	// Six functions that each hand on twelve times what they were handed.
	const wide = 12
	names, types := make([]string, wide), make([]string, wide)
	for i := range names {
		names[i], types[i] = fmt.Sprintf("h%d", i), fmt.Sprintf("h%d http.HandlerFunc", i)
	}
	all := "combine(" + strings.Join(names, ", ") + ")"
	b := "package main\n\nimport \"net/http\"\n\n"
	for f := range 6 {
		call := fmt.Sprintf("f%d(mux, path, %s)", f+1, strings.TrimSuffix(strings.Repeat(all+", ", wide), ", "))
		if f == 5 {
			call = "mux.HandleFunc(path, " + all + ")"
		}
		b += fmt.Sprintf("func f%d(mux *http.ServeMux, path string, %s) {\n\t%s\n}\n\n", f, strings.Join(types, ", "), call)
	}
	b += "func main() {\n\tmux := http.NewServeMux()\n\tf0(mux, \"/a\"" + strings.Repeat(", nil", wide) + ")\n\thttp.ListenAndServe(\":80\", mux)\n}\n"
	if a, _ := scanFiles(t, map[string]string{"main.go": b}); len(a.Routes()) != 1 {
		t.Errorf("routes %+v, want one", a.Routes())
	}
}

// Many calls of a function with as many routes: what is there already isn't kept again.
func TestManyCallsWithManyRoutes(t *testing.T) {
	const n = 200
	var routes strings.Builder
	for i := range n {
		fmt.Fprintf(&routes, "\thttp.HandleFunc(\"/r%d\", nil)\n", i)
	}
	src := "package a\n\nimport \"net/http\"\n\nfunc add(name string) {\n" + routes.String() + "}\n\nfunc main() {\n" + strings.Repeat("\tadd(\"x\")\n", n) + "\thttp.ListenAndServe(\":80\", nil)\n}\n"
	ix := newGoIndex([]*goFile{newGoFile("a/a.go", []byte(src))})
	ix.run()
	if len(ix.recs) > 2*n {
		t.Errorf("%d registrations kept for %d routes", len(ix.recs), n)
	}
}
