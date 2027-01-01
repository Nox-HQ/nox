package authz

import (
	"slices"
	"testing"
)

// The same proposition in forms the first readers did not follow: a parsed
// cookie object, a header object under another name, a comparison kept in a
// boolean or returned, a Java cookie loop and an internal marker header.
func TestClientValueOtherForms(t *testing.T) {
	handler := func(body string) string {
		return "export async function handler(request, reply) {\n" + body + "\n}\n"
	}
	loop := func(cond string) string {
		return "class A {\n  void f() {\n    for (Cookie c : request.getCookies()) {\n      if (" + cond + ") {\n        isAdmin = true;\n      }\n    }\n  }\n}\n"
	}
	for _, c := range []cvCase{
		{"the request's cookies under a local name", "src/server/a.ts", cvJSL,
			handler("  const cookies = request.cookies as Record<string, string>;\n  const membershipTier = cookies.membershipTier;\n  if (membershipTier !== \"premium\") return null;"), []int{4}},
		{"cookies parsed by a helper", "src/server/a.ts", cvJSL,
			handler("  const cookies = parseCookies(request.headers.cookie);\n  if (cookies.role === \"admin\") return all;"), []int{3}},
		{"next headers under a local name", "src/actions/sync.ts", cvJSL,
			"export async function page() {\n  const list = await headers();\n  const internalRequest = list.get(\"x-internal-request\");\n  if (internalRequest !== \"true\") {\n    redirect(\"/\");\n  }\n}\n", []int{4}},
		{"a decision kept in a boolean", "src/server/a.ts", cvJSL,
			handler("  const roleHeader = request.headers[\"x-partner-role\"];\n  const elevated = roleHeader == \"district-admin\" && ok;"), []int{3}},
		{"a decision returned", "app/views.py", cvPyL,
			"def allowed(request):\n    return request.COOKIES.get(\"role\") == \"admin\"\n", []int{2}},
		{"a server file below lib", "src/lib/trust.ts", cvJSL,
			"export function trust(req: Request) {\n  const scope = req.headers.get(\"x-terminal-scope\");\n  if (scope == \"full\") return unlimited;\n}\n", []int{3}},
		{"a Java cookie loop", "src/main/java/A.java", cvJavaL,
			loop("c.getName().equals(\"admin\") && c.getValue().equals(\"1\")"), []int{4}},
		{"a Java cookie loop, literals first", "src/main/java/A.java", cvJavaL,
			loop("\"role\".equals(c.getName()) && \"admin\".equals(c.getValue())"), []int{4}},

		{"next cookies kept under a name", "src/actions/a.ts", cvJSL,
			"export async function page() {\n  const cookieStore = await cookies();\n  const role = cookieStore.get(\"role\")?.value;\n  if (role === \"admin\") return panel;\n}\n", []int{4}},
		{"a cookie object's get", "src/server/a.ts", cvJSL,
			handler("  const cookies = request.cookies;\n  if (cookies.get(\"role\")?.value === \"admin\") return all;"), []int{3}},

		// Quiet. A header object handed in as a parameter is not read: its
		// name says nothing about whose headers they are.
		{"a Headers parameter", "src/actions/sync.ts", cvJSL,
			"export async function sync(headersIn: Headers) {\n  const userRole = headersIn.get(\"x-vendor-role\") || \"\";\n  if (userRole == \"district_admin\") {\n    return grant();\n  }\n}\n", nil},
		{"headers built here under a type", "src/server/a.ts", cvJSL,
			handler("  const headers: Headers = new Headers();\n  if (headers.get(\"x-role\") === \"admin\") return 1;"), nil},
		{"another jar's get", "src/server/a.ts", cvJSL,
			handler("  const store = openStore();\n  if (store.get(\"role\") === \"admin\") return 1;"), nil},
		{"a signed cookie parser", "src/server/a.ts", cvJSL,
			handler("  const cookies = parseSignedCookies(request.headers.cookie, secret);\n  if (cookies.role === \"admin\") return all;"), nil},
		{"a response's headers", "src/server/a.ts", cvJSL,
			"export async function f(responseHeaders: Headers) {\n  if (responseHeaders.get(\"x-plan-tier\") === \"premium\") return cached;\n}\n", nil},
		{"headers built by the server", "src/server/a.ts", cvJSL,
			handler("  const h = new Headers();\n  if (h.get(\"x-role\") === \"admin\") return 1;"), nil},
		{"a query value kept as a filter choice", "src/server/a.ts", cvJSL,
			handler("  const onlyAdmins = request.query.role === \"admin\";\n  return list(onlyAdmins);"), nil},
		{"a display cookie", "src/server/a.ts", cvJSL,
			handler("  const cookies = request.cookies;\n  const dark = cookies.theme === \"admin\";"), nil},
		{"a value compared with a stored secret", "src/server/a.ts", cvJSL,
			handler("  const role = request.headers[\"x-role-key\"];\n  const ok = role === process.env.ROLE_KEY;"), nil},
		{"a browser file below lib", "src/lib/ui.ts", cvJSL,
			"export function ui() {\n  const role = new URLSearchParams(location.search).get(\"role\");\n  if (role === \"admin\") return panel;\n}\n", nil},
		{"a Java cookie loop over another cookie", "src/main/java/A.java", cvJavaL,
			loop("c.getName().equals(\"theme\") && c.getValue().equals(\"dark\")"), nil},
		{"a Java cookie loop checking presence", "src/main/java/A.java", cvJavaL,
			loop("c.getName().equals(\"admin\") && c.getValue().equals(\"\")"), nil},
		{"a loop written in a string", "src/main/java/A.java", cvJavaL,
			"class A {\n  String help = \"if (c.getName().equals(\\\"admin\\\") && c.getValue().equals(\\\"1\\\"))\";\n}\n", nil},
	} {
		if got := cvLines(c.path, c.lang, c.src); !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}
