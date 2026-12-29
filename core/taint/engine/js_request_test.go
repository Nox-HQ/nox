package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/internal/testenv"
)

// Issue #1609: a `request` method of a class defined in the same JS/TS file
// that opens no web address is not an HTTP request (TAINT-006). Real HTTP
// clients (`request(url)`, `http.request(url)`, clients kept in variables) and
// own classes whose `request` method forwards a value to an HTTP client must
// stay reported.
func TestJSOwnClassRequestMethod(t *testing.T) {
	repro1609 := `class Client {
  constructor(command, args) { this.command = command; this.args = args; }
  request(method, params = {}) { return Promise.resolve({ method, params }); }
}

const [version] = process.argv.slice(2);

async function inspect(name, version, command, args) {
  const client = new Client(command, args);
  const first = await client.request('initialize', {
    clientInfo: { name: 'probe', version: '1.0.0' },
  });
  return { name, version, first };
}

const results = await Promise.all([
  inspect('one', version, 'npx', ['--yes', ` + "`tool@${version}`" + `]),
]);
console.log(results.length);
`

	tests := []struct {
		name string
		file string
		src  string
		want bool
	}{
		// --- Safe: own class with `request` method that sends nothing ---
		{
			name: "issue 1609 exact reproducer",
			file: "index.js",
			src:  repro1609,
			want: false,
		},
		{
			name: "own class direct tainted arg to safe request",
			file: "a.js",
			src: `class Client {
  request(method, params = {}) { return Promise.resolve({ method, params }); }
}
function h(req) {
  const client = new Client();
  return client.request(req.query.u);
}
`,
			want: false,
		},
		{
			name: "own class multiline async request",
			file: "a.js",
			src: `export class RpcClient {
  async request(method, params) {
    return { method, params };
  }
}
async function h(req) {
  const c = new RpcClient();
  return await c.request(req.query.u, req.body);
}
`,
			want: false,
		},
		{
			name: "own export default class",
			file: "a.js",
			src: `export default class Client {
  request(m) {
    return Promise.resolve(m);
  }
}
function h(req) {
  const c = new Client();
  return c.request(req.query.u);
}
`,
			want: false,
		},
		{
			name: "own class expression",
			file: "a.js",
			src: `const Client = class {
  request(m) { return Promise.resolve(m); }
};
function h(req) {
  const c = new Client();
  return c.request(req.query.u);
}
`,
			want: false,
		},
		{
			name: "own class inline new Client().request",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
function h(req) {
  return new Client().request(req.query.u);
}
`,
			want: false,
		},
		{
			name: "own class static request",
			file: "a.js",
			src: `class Client {
  static request(m) { return Promise.resolve(m); }
}
function h(req) {
  return Client.request(req.query.u);
}
`,
			want: false,
		},
		{
			name: "own class this.request inside sibling method",
			file: "a.js",
			src: `class Client {
  request(method, params) {
    return Promise.resolve({ method, params });
  }
  ping(v) {
    return this.request('ping', v);
  }
}
function h(req) {
  const c = new Client();
  return c.ping(req.query.u);
}
`,
			want: false,
		},
		{
			name: "own class stored in this.client field",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
class Runner {
  constructor() {
    this.client = new Client();
  }
  run(req) {
    return this.client.request(req.query.u);
  }
}
`,
			want: false,
		},
		{
			name: "typescript typed method with generics and return type",
			file: "a.ts",
			src: `export class Client<T> {
  public async request<R = T>(method: string, params?: Record<string, unknown>): Promise<R> {
    return Promise.resolve({ method, params } as R);
  }
}
async function h(client: Client<string>, req: Request) {
  return await client.request<string>(req.query.u);
}
`,
			want: false,
		},
		{
			name: "typescript constructor parameter property",
			file: "a.ts",
			src: `class Client {
  request(method: string): Promise<string> {
    return Promise.resolve(method);
  }
}
class Runner {
  constructor(private client: Client) {}
  run(req: Request) {
    return this.client.request(req.query.u);
  }
}
`,
			want: false,
		},
		{
			name: "typescript typed local variable",
			file: "a.ts",
			src: `class Client {
  request(method: string): Promise<string> { return Promise.resolve(method); }
}
function h(req: Request) {
  const client: Client = makeClient();
  return client.request(req.query.u);
}
`,
			want: false,
		},
		{
			name: "let client initialized later",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
function h(req) {
  let client;
  client = new Client();
  return client.request(req.query.u);
}
`,
			want: false,
		},
		{
			name: "const alias of own class variable",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
function h(req) {
  const client = new Client();
  const alias = client;
  return alias.request(req.query.u);
}
`,
			want: false,
		},
		{
			name: "module-level own class instance used in function",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
const client = new Client();
function h(req) {
  return client.request(req.query.u);
}
`,
			want: false,
		},
		{
			name: "own class defined below caller",
			file: "a.js",
			src: `function h(req) {
  const client = new Client();
  return client.request(req.query.u);
}
class Client {
  request(m) { return Promise.resolve(m); }
}
`,
			want: false,
		},
		{
			name: "callback arrow capturing own class client",
			file: "a.js",
			src: `class Client {
  request(m, p) { return Promise.resolve({ m, p }); }
}
async function h(items, req) {
  const client = new Client();
  return Promise.all(items.map(async (item) => {
    return client.request('check', req.query.u);
  }));
}
`,
			want: false,
		},
		{
			name: "subclass inheriting safe request from same-file base",
			file: "a.js",
			src: `class BaseClient {
  request(m, p) { return Promise.resolve({ m, p }); }
}
class SubClient extends BaseClient {
  ping(v) {
    return this.request('ping', v);
  }
}
function h(req) {
  const sub = new SubClient();
  sub.request('init', req.query.u);
  sub.ping(req.query.u);
}
`,
			want: false,
		},
		{
			name: "one-line class with safe request",
			file: "a.js",
			src: `class Client { request(m) { return m; } }
function h(req) {
  const c = new Client();
  return c.request(req.query.u);
}
`,
			want: false,
		},
		{
			name: "own class request sends tainted value only in fetch body not URL",
			file: "a.js",
			src: `class Client {
  request(body) {
    return fetch('https://api.example.com/v1', { method: 'POST', body });
  }
}
function h(req) {
  const c = new Client();
  return c.request(req.body.payload);
}
`,
			want: false,
		},

		// --- Must stay reported: real HTTP clients ---
		{
			name: "bare request(url) without import",
			file: "a.js",
			src: `function h(req) {
  return request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "require('request') bare call",
			file: "a.js",
			src: `const request = require('request');
function h(req) {
  return request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "import request from 'request' alongside own class",
			file: "a.js",
			src: `import request from 'request';
class Client {
  request(m) { return Promise.resolve(m); }
}
function h(req) {
  return request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "http.request(url)",
			file: "a.js",
			src: `const http = require('http');
function h(req) {
  return http.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "https.request(url) alongside own class",
			file: "a.js",
			src: `const https = require('https');
class Client {
  request(m) { return Promise.resolve(m); }
}
function h(req) {
  return https.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "http client kept in a variable",
			file: "a.js",
			src: `const http = require('http');
function h(req) {
  const client = http;
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "axios.create() kept in a variable alongside own class",
			file: "a.js",
			src: `const axios = require('axios');
class Client {
  request(m) { return Promise.resolve(m); }
}
function h(req) {
  const client = axios.create();
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "external class Client not defined in same file",
			file: "a.js",
			src: `const { Client } = require('undici');
function h(req) {
  const client = new Client('https://example.com');
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "qualified new pkg.Client even when own class Client exists",
			file: "a.js",
			src: `const pkg = require('undici');
class Client {
  request(m) { return Promise.resolve(m); }
}
function h(req) {
  const client = new pkg.Client();
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "chained call off new Client() returning unknown client",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
function h(req) {
  const client = new Client().getHttp();
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "untyped parameter even when own class Client exists",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
function h(client, req) {
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "module-level own class shadowed by parameter",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
const client = new Client();
function h(client, req) {
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "module-level own class shadowed by local real client",
			file: "a.js",
			src: `const http = require('http');
class Client {
  request(m) { return Promise.resolve(m); }
}
const client = new Client();
function h(req) {
  const client = http;
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "module-level own class shadowed by destructuring",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
const client = new Client();
function h(env, req) {
  const { client } = env;
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "module-level own class shadowed by for-of loop var",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
const client = new Client();
function h(clients, req) {
  for (const client of clients) {
    client.request(req.query.u);
  }
}
`,
			want: true,
		},
		{
			name: "module-level own class shadowed by braceless arrow param",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
const client = new Client();
function h(req) {
  const u = req.query.u;
  const go = (client) => client.request(u);
  return go(http);
}
`,
			want: true,
		},
		{
			name: "module-level own class shadowed by block arrow param",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
const client = new Client();
function h(req) {
  const u = req.query.u;
  const go = (client, target) => {
    return client.request(target);
  };
  return go(http, u);
}
`,
			want: true,
		},
		{
			name: "module-level own class shadowed by function expression param",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
const client = new Client();
function h(req) {
  const u = req.query.u;
  const go = function (client, target) {
    return client.request(target);
  };
  return go(http, u);
}
`,
			want: true,
		},
		{
			name: "class name shadowed by parameter",
			file: "a.js",
			src: `class Client {
  request(m) { return Promise.resolve(m); }
}
function h(Client, req) {
  return Client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "reassigned from own class to real http client",
			file: "a.js",
			src: `const http = require('http');
class Client {
  request(m) { return Promise.resolve(m); }
}
function h(req) {
  let client = new Client();
  client = http;
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "conditionally reassigned to real http client",
			file: "a.js",
			src: `const http = require('http');
class Client {
  request(m) { return Promise.resolve(m); }
}
function h(req, useReal) {
  let client = new Client();
  if (useReal) {
    client = http;
  }
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "this.client reassigned to real http client",
			file: "a.js",
			src: `const http = require('http');
class Client {
  request(m) { return Promise.resolve(m); }
}
class Runner {
  constructor(real) {
    this.client = new Client();
    if (real) {
      this.client = http;
    }
  }
  run(req) {
    return this.client.request(req.query.u);
  }
}
`,
			want: true,
		},
		{
			name: "subclass of external HttpClient without own request",
			file: "a.js",
			src: `import { HttpClient } from 'some-http';
class MyClient extends HttpClient {
  ping(u) {
    return this.request(u);
  }
}
function h(req) {
  const c = new MyClient();
  return c.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "getter request returning http.request",
			file: "a.js",
			src: `const http = require('http');
class Client {
  get request() { return http.request; }
}
function h(req) {
  const c = new Client();
  return c.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "field request assigned http.request",
			file: "a.js",
			src: `const http = require('http');
class Client {
  request = http.request;
}
function h(req) {
  const c = new Client();
  return c.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "typescript union type Client | HttpClient",
			file: "a.ts",
			src: `class Client {
  request(m: string) { return Promise.resolve(m); }
}
function h(client: Client | HttpClient, req: Request) {
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "commented-out class Client does not suppress",
			file: "a.js",
			src: `// class Client { request(m) { return m; } }
function h(req) {
  const client = new Client();
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "same statement has safe own client.request and real http.request",
			file: "a.js",
			src: `const http = require('http');
class Client {
  request(m) { return Promise.resolve(m); }
}
async function h(req) {
  const client = new Client();
  return Promise.all([client.request('init'), http.request(req.query.u)]);
}
`,
			want: true,
		},

		// --- Must stay reported: own class whose `request` forwards to a real HTTP client ---
		{
			name: "own class one-line request forwards to fetch",
			file: "a.js",
			src: `class Client {
  request(url) { return fetch(url); }
}
function h(req) {
  const client = new Client();
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "own class multiline request forwards to http.request",
			file: "a.js",
			src: `const http = require('http');
class Client {
  request(url) {
    return http.request(url);
  }
}
function h(req) {
  const client = new Client();
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "own class request forwards to bare request()",
			file: "a.js",
			src: `const request = require('request');
class Client {
  request(url) {
    return request(url);
  }
}
function h(req) {
  const client = new Client();
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "own class request forwards to this.http.request",
			file: "a.js",
			src: `class Client {
  constructor(http) { this.http = http; }
  request(url) {
    return this.http.request(url);
  }
}
function h(req) {
  const client = new Client(require('http'));
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "own class request forwards second parameter to fetch",
			file: "a.js",
			src: `class Client {
  request(method, url) {
    return fetch(url, { method });
  }
}
function h(req) {
  const client = new Client();
  return client.request('GET', req.query.u);
}
`,
			want: true,
		},
		{
			name: "own class request forwards via helper method",
			file: "a.js",
			src: `const http = require('http');
class Client {
  request(url) {
    return this.send(url);
  }
  send(target) {
    return http.request(target);
  }
}
function h(req) {
  const client = new Client();
  return client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "own typescript class request forwards to fetch",
			file: "a.ts",
			src: `class Client {
  async request<T>(url: string): Promise<T> {
    return fetch(url) as Promise<T>;
  }
}
async function h(req: Request) {
  const client = new Client();
  return await client.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "inline new Client().request forwards to fetch",
			file: "a.js",
			src: `class Client {
  request(url) { return fetch(url); }
}
function h(req) {
  return new Client().request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "subclass inherits unsafe request from same-file base",
			file: "a.js",
			src: `class BaseClient {
  request(url) { return fetch(url); }
}
class SubClient extends BaseClient {}
function h(req) {
  const sub = new SubClient();
  return sub.request(req.query.u);
}
`,
			want: true,
		},
		{
			name: "subclass overrides safe base request with unsafe fetch",
			file: "a.js",
			src: `class BaseClient {
  request(m) { return Promise.resolve(m); }
}
class SubClient extends BaseClient {
  request(url) { return fetch(url); }
}
function h(req) {
  const sub = new SubClient();
  return sub.request(req.query.u);
}
`,
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := slices.Contains(analyzeRuleIDs(t, tc.file, lexctx.LangJavaScript, tc.src), "TAINT-006")
			if got != tc.want {
				t.Errorf("TAINT-006 reported = %v, want %v\n%s", got, tc.want, tc.src)
			}
		})
	}
}

// Two classes in the same file both defining `request` — one safe, one
// forwarding to `fetch` — must be judged independently regardless of order.
func TestJSTwoClassesWithRequestMethod(t *testing.T) {
	safeClass := `class RpcClient {
  request(method, params = {}) { return Promise.resolve({ method, params }); }
}
`
	unsafeClass := `class HttpWrapper {
  request(url) { return fetch(url); }
}
`
	callSafe := `function callSafe(req) {
  const rpc = new RpcClient();
  return rpc.request('init', req.query.u);
}
`
	callUnsafe := `function callUnsafe(req) {
  const http = new HttpWrapper();
  return http.request(req.query.u);
}
`
	for name, tc := range map[string]struct {
		src  string
		want bool
	}{
		"safe then unsafe, call safe only":   {safeClass + unsafeClass + callSafe, false},
		"unsafe then safe, call safe only":   {unsafeClass + safeClass + callSafe, false},
		"safe then unsafe, call unsafe only": {safeClass + unsafeClass + callUnsafe, true},
		"unsafe then safe, call unsafe only": {unsafeClass + safeClass + callUnsafe, true},
	} {
		t.Run(name, func(t *testing.T) {
			got := slices.Contains(analyzeRuleIDs(t, "a.js", lexctx.LangJavaScript, tc.src), "TAINT-006")
			if got != tc.want {
				t.Errorf("TAINT-006 reported = %v, want %v\n%s", got, tc.want, tc.src)
			}
		})
	}
}

// Sibling functions reusing the variable name `client`: safe own class in one,
// real HTTP client in the other. Only the real HTTP client reports TAINT-006.
func TestJSSiblingFunctionsSameReceiverName(t *testing.T) {
	src := `const http = require('http');
class Client {
  request(method, params) { return Promise.resolve({ method, params }); }
}
function safeFn(req) {
  const client = new Client();
  return client.request('init', req.query.u);
}
function unsafeFn(req) {
  const client = http;
  return client.request(req.query.u);
}
`
	flows := NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("a.js", lexctx.LangJavaScript, []byte(src)))
	var ssrfLines []int
	for _, f := range flows {
		if f.Sink.RuleID == "TAINT-006" {
			ssrfLines = append(ssrfLines, f.SinkLine)
		}
	}
	if len(ssrfLines) != 1 || ssrfLines[0] != 11 {
		t.Errorf("TAINT-006 lines = %v, want [11]", ssrfLines)
	}
}

// Own class named `Client` must not be aliased to `db` (pg.Client), while a
// qualified `new pg.Client()` in the same file still reports SQL injection.
func TestJSOwnClientNotMistakenForPG(t *testing.T) {
	ownOnly := `class Client {
  query(q) { return q; }
}
function h(req) {
  const client = new Client();
  return client.query('SELECT * FROM u WHERE id = ' + req.query.id);
}
`
	if got := analyzeRuleIDs(t, "a.js", lexctx.LangJavaScript, ownOnly); slices.Contains(got, "TAINT-001") {
		t.Errorf("own Client.query falsely reported TAINT-001: %v", got)
	}

	withPG := `const pg = require('pg');
class Client {
  request(m) { return m; }
}
function h(req) {
  const dbClient = new pg.Client();
  return dbClient.query('SELECT * FROM u WHERE id = ' + req.query.id);
}
`
	if got := analyzeRuleIDs(t, "a.js", lexctx.LangJavaScript, withPG); !slices.Contains(got, "TAINT-001") {
		t.Errorf("qualified pg.Client missed TAINT-001: %v", got)
	}
}

// SinkSites must not list an own class's `request` method as an SSRF sink site.
func TestJSOwnClassRequestNotInSinkSites(t *testing.T) {
	src := `class Client {
  request(method, params) { return Promise.resolve({ method, params }); }
}
function inspect() {
  const client = new Client();
  return client.request('initialize', {});
}
`
	units := ExtractUnits("a.js", lexctx.LangJavaScript, []byte(src))
	for _, site := range NewStructuralEngine(nil).SinkSites(units) {
		if site.Call == "request" {
			t.Errorf("unexpected request SinkSite: %+v", site)
		}
	}
}

// Scaling check: resolving own-class `request` receivers grows linearly with file size.
func TestJSOwnClassRequestLinear(t *testing.T) {
	testenv.Linear(t, 500, func(n int) func() {
		var b strings.Builder
		b.WriteString("class Client {\n  request(m, p) { return Promise.resolve({ m, p }); }\n}\n")
		for range n {
			b.WriteString("function f(v) {\n  const client = new Client();\n  return client.request('m', v);\n}\n")
		}
		src := []byte(b.String())
		return func() {
			ExtractUnits("a.js", lexctx.LangJavaScript, src)
		}
	})
}
