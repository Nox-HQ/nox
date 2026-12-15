package hardening

import "testing"

// TestFlagsVerificationOffInEveryLanguage covers HARDEN-001 outside Go: each
// case switches certificate or host-name verification off with the language's
// own API, and must produce exactly one finding on the line that does it.
func TestFlagsVerificationOffInEveryLanguage(t *testing.T) {
	cases := []struct {
		name, file, src string
		line            int
	}{
		{"python unverified context", "app/ops.py",
			"import ssl\ndef f():\n    ctx = ssl._create_unverified_context()\n", 3},
		{"python CERT_NONE", "app/ops.py",
			"import ssl\nctx = ssl.create_default_context()\nctx.verify_mode = ssl.CERT_NONE\n", 3},
		{"python check_hostname", "app/ops.py",
			"import ssl\nctx = ssl.create_default_context()\nctx.check_hostname = False\n", 3},
		{"python requests verify", "app/ops.py",
			"import requests\nr = requests.get(build(url),\n    timeout=3,\n    verify=False)\n", 4},
		{"python two switches on one line", "app/ops.py",
			"import ssl\nctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE\n", 2},
		{"python session verify attr", "app/ops.py",
			"import requests\nsession = requests.Session()\nsession.verify = False\n", 3},
		{"python httpx client", "app/ops.py",
			"import httpx\nc = httpx.Client(verify=False)\n", 2},
		{"python urllib3 cert_reqs", "app/ops.py",
			"import urllib3\nhttp = urllib3.PoolManager(cert_reqs='CERT_NONE')\n", 2},
		{"js rejectUnauthorized", "src/db.ts",
			"export const cfg = {\n  ssl: { rejectUnauthorized: false },\n};\n", 2},
		{"js NODE_TLS env", "src/boot.js",
			"process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n", 1},
		{"js strictSSL", "src/call.js",
			"request({ url, strictSSL: false }, cb);\n", 1},
		{"java empty trust manager", "src/main/java/a/Http.java",
			"class H {\n  TrustManager[] t = new TrustManager[]{ new X509TrustManager() {\n" +
				"    public void checkServerTrusted(X509Certificate[] c, String a) {\n      // don't check\n    }\n  }};\n}\n", 3},
		{"java hostname lambda", "src/main/java/a/Http.java",
			"class H { void f() { conn.setHostnameVerifier((h, s) -> true); } }\n", 1},
		{"java hostname method", "src/main/java/a/Http.java",
			"class V implements HostnameVerifier {\n  public boolean verify(String host, SSLSession s) {\n    return true;\n  }\n}\n", 2},
		{"java noop verifier", "src/main/java/a/Http.java",
			"class H { Object v = NoopHostnameVerifier.INSTANCE; }\n", 1},
		{"java trust all strategy", "src/main/java/a/Http.java",
			"class H { void f() { b.loadTrustMaterial(null, new TrustAllStrategy()); } }\n", 1},
		{"kotlin empty trust manager", "src/main/kotlin/a/Http.kt",
			"object T : X509TrustManager {\n  override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}\n}\n", 2},
		{"kotlin okhttp verifier", "src/main/kotlin/a/Http.kt",
			"val c = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()\n", 1},
		{"csharp callback", "Svc/Http.cs",
			"var h = new HttpClientHandler();\nh.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;\n", 2},
		{"csharp dangerous", "Svc/Http.cs",
			"h.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;\n", 1},
		{"csharp service point", "Svc/Http.cs",
			"ServicePointManager.ServerCertificateValidationCallback += delegate { return true; };\n", 1},
		{"php curl", "src/api.php",
			"<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\n", 2},
		{"php stream", "src/api.php",
			"<?php\n$o = ['ssl' => ['verify_peer' => false]];\n", 2},
		{"ruby verify none", "lib/client.rb",
			"http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n", 1},
		{"rust reqwest", "src/client.rs",
			"let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build()?;\n", 1},
		{"dart callback", "lib/http.dart",
			"client.badCertificateCallback = (cert, host, port) => true;\n", 1},
		{"elixir verify none", "lib/client.ex",
			"opts = [ssl: [verify: :verify_none]]\n", 1},
		{"testing is not test", "src/testing/client.py",
			"import ssl\nctx = ssl._create_unverified_context()\n", 2},
		{"shell curl", "scripts/fetch.sh",
			"curl -fsSLk https://example.com/x -o x\n", 1},
		{"powershell", "scripts/fetch.ps1",
			"Invoke-WebRequest -Uri $u -SkipCertificateCheck\n", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scanSource(t, tc.file, tc.src)
			if len(got) != 1 || got[0].RuleID != ruleInsecureSkipVerify {
				t.Fatalf("want one HARDEN-001, got %v for:\n%s", ruleIDs(got), tc.src)
			}
			if got[0].Location.StartLine != tc.line {
				t.Errorf("line = %d, want %d", got[0].Location.StartLine, tc.line)
			}
			if got[0].Metadata["cwe"] != "CWE-295" {
				t.Errorf("cwe = %q", got[0].Metadata["cwe"])
			}
		})
	}
}

// TestVerificationOffCleanTwins are the forms that look alike and are not
// verification being switched off.
func TestVerificationOffCleanTwins(t *testing.T) {
	cases := []struct{ name, file, src string }{
		{"jwt decode verify", "app/auth.py",
			"import jwt\ndecoded = jwt.decode(token, verify = False)\n"},
		{"python verify in comment", "app/ops.py",
			"import requests\n# never use verify=False or ssl._create_unverified_context()\nr = requests.get(url)\n"},
		{"jwt client decode verify", "app/auth.py",
			"claims = auth_client.decode(token, verify=False)\n"},
		{"verify kwarg of a nested call", "app/ops.py",
			"import requests\nr = requests.post(url, data=Form(verify=False))\n"},
		{"verify attribute of a form", "app/ops.py",
			"form.verify = False\n"},
		{"python unrelated verify kwarg", "app/ops.py",
			"form = SignupForm(data, verify=False)\n"},
		{"python CERT_REQUIRED", "app/ops.py",
			"import ssl\nctx.verify_mode = ssl.CERT_REQUIRED\nctx.check_hostname = True\n"},
		{"js rejectUnauthorized true", "src/db.ts",
			"export const cfg = { ssl: { rejectUnauthorized: true } };\n"},
		{"java trust manager that checks", "src/main/java/a/Http.java",
			"class T implements X509TrustManager {\n  public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n    delegate.checkServerTrusted(c, a);\n  }\n}\n"},
		{"java verifier that checks", "src/main/java/a/Http.java",
			"class V implements HostnameVerifier {\n  public boolean verify(String host, SSLSession s) {\n    return host.equals(expected);\n  }\n}\n"},
		{"csharp callback that checks", "Svc/Http.cs",
			"h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None;\n"},
		{"php verify on", "src/api.php",
			"<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);\n"},
		{"shell curl without k", "scripts/fetch.sh",
			"curl -fsSL https://example.com/x -o x-k\n"},
		{"test file", "tests/test_ops.py",
			"import ssl\nctx = ssl._create_unverified_context()\n"},
		{"tests tree", "tests/e2e_zap.py",
			"import requests\nrequests.post(u, proxies=p, verify=False)\n"},
		{"nested test tree", "app/tests/load/load-test.py",
			"import ssl\nctx.check_hostname = False\n"},
		{"test script", "test.sh",
			"curl -k https://localhost:8443/api\n"},
		{"yaml is not code", "config/app.yml",
			"ssl:\n  rejectUnauthorized: false\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, f := range scanSource(t, tc.file, tc.src) {
				if f.RuleID == ruleInsecureSkipVerify {
					t.Fatalf("unexpected HARDEN-001 at line %d for:\n%s", f.Location.StartLine, tc.src)
				}
			}
		})
	}
}
