package appconfig

import (
	"slices"
	"strings"
	"testing"
)

// Go, C#, PHP and Ruby set a request's headers in statements after the call
// that builds it; these tests read that form.

func TestPlainHTTPCredentialObjectLanguagesReported(t *testing.T) {
	for _, c := range []struct {
		name, path, src string
		want            []int
		carrier         string
	}{
		// Go
		{"go get query concat", "a.go", "package a\n\nfunc f(k string) {\n\thttp.Get(\"http://api.vendor.example/x?api_key=\" + k)\n}\n", []int{4}, "query"},
		{"go post body field", "a.go", "package a\n\nfunc f(pw string) {\n\thttp.Post(\"http://auth.vendor.example/login\", \"application/json\", strings.NewReader(`{\"password\":\"`+pw+`\"}`))\n}\n", []int{4}, "body"},
		{"go new request header set", "a.go", "package a\n\nfunc f(t string) {\n\treq, _ := http.NewRequest(\"GET\", \"http://api.vendor.example/v1\", nil)\n\treq.Header.Set(\"Authorization\", \"Bearer \"+t)\n\tclient.Do(req)\n}\n", []int{4}, "header"},
		{"go url var, context request, basic auth", "a.go", "package a\n\nfunc f(u, p string) {\n\turl := \"http://api.vendor.example/v1\"\n\treq, _ := http.NewRequestWithContext(ctx, \"GET\", url, nil)\n\treq.SetBasicAuth(u, p)\n}\n", []int{4}, "auth"},
		{"go header add x-api-key", "a.go", "package a\n\nfunc f(k string) {\n\treq, _ := http.NewRequest(\"GET\", \"http://api.vendor.example/v1\", nil)\n\treq.Header.Add(\"X-Api-Key\", k)\n}\n", []int{4}, "header"},
		{"go sprintf url with host and key", "a.go", "package a\n\nfunc f(h, k string) {\n\turl := fmt.Sprintf(\"http://%s/x?api_key=%s\", h, k)\n\thttp.Get(url)\n}\n", []int{4}, "query"},
		{"go header map assignment", "a.go", "package a\n\nfunc f(t string) {\n\treq, _ := http.NewRequest(\"GET\", \"http://api.vendor.example/v1\", nil)\n\treq.Header[\"Authorization\"] = []string{t}\n}\n", []int{4}, "header"},
		{"go query values via derived variable", "a.go", "package a\n\nfunc f(k string) {\n\treq, _ := http.NewRequest(\"GET\", \"http://api.vendor.example/v1\", nil)\n\tq := req.URL.Query()\n\tq.Add(\"api_key\", k)\n\treq.URL.RawQuery = q.Encode()\n}\n", []int{4}, "body"},
		{"go resty header chain", "a.go", "package a\n\nfunc f(k string) {\n\tclient.R().SetHeader(\"X-Api-Key\", k).Get(\"http://api.vendor.example/x\")\n}\n", []int{4}, "header"},
		{"go resty auth token", "a.go", "package a\n\nfunc f(t string) {\n\tclient.R().SetAuthToken(t).Post(\"http://api.vendor.example/x\")\n}\n", []int{4}, "auth"},
		{"go resty query param", "a.go", "package a\n\nfunc f(k string) {\n\tresp, _ := client.R().SetQueryParam(\"api_key\", k).Get(\"http://api.vendor.example/x\")\n\t_ = resp\n}\n", []int{4}, "body"},
		{"go resty base url then auth", "a.go", "package a\n\nfunc f(t string) {\n\tclient := resty.New().SetBaseURL(\"http://api.vendor.example\")\n\tclient.SetAuthToken(t)\n}\n", []int{4}, "auth"},
		{"go url userinfo", "a.go", "package a\n\nfunc f() {\n\thttp.Get(\"http://admin:hunter2@api.vendor.example/x\")\n}\n", []int{4}, "auth"},

		// C#
		{"cs interpolated url with key", "A.cs", "class A {\n  async Task F(string host, string key) {\n    var r = await client.GetAsync($\"http://{host}/x?api_key={key}\");\n  }\n}\n", []int{3}, "query"},
		{"cs request message header add", "A.cs", "class A {\n  void F(string k) {\n    var request = new HttpRequestMessage(HttpMethod.Get, \"http://api.vendor.example/x\");\n    request.Headers.Add(\"X-Api-Key\", k);\n    client.SendAsync(request);\n  }\n}\n", []int{3}, "header"},
		{"cs request message authorization header value", "A.cs", "class A {\n  void F(string t) {\n    var request = new HttpRequestMessage(HttpMethod.Post, \"http://api.vendor.example/x\");\n    request.Headers.Authorization = new AuthenticationHeaderValue(\"Bearer\", t);\n  }\n}\n", []int{3}, "header"},
		{"cs base address with default authorization", "A.cs", "class A {\n  void F(string t) {\n    var client = new HttpClient();\n    client.BaseAddress = new Uri(\"http://api.vendor.example\");\n    client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(\"Bearer\", t);\n  }\n}\n", []int{4}, "header"},
		{"cs initializer base address with default header", "A.cs", "class A {\n  void F(string k) {\n    var client = new HttpClient { BaseAddress = new Uri(\"http://api.vendor.example\") };\n    client.DefaultRequestHeaders.Add(\"X-Api-Key\", k);\n  }\n}\n", []int{3}, "header"},
		{"cs webclient header indexer", "A.cs", "class A {\n  void F(string t) {\n    var wc = new WebClient();\n    wc.Headers[HttpRequestHeader.Authorization] = \"Bearer \" + t;\n    wc.DownloadString(\"http://api.vendor.example/x\");\n  }\n}\n", []int{5}, "header"},
		{"cs webclient credentials", "A.cs", "class A {\n  void F(string u, string p) {\n    var wc = new WebClient();\n    wc.Credentials = new NetworkCredential(u, p);\n    wc.DownloadString(\"http://api.vendor.example/x\");\n  }\n}\n", []int{5}, "auth"},
		{"cs restsharp parameter on request", "A.cs", "class A {\n  void F(string k) {\n    var client = new RestClient(\"http://api.vendor.example\");\n    var request = new RestRequest(\"/x\");\n    request.AddParameter(\"api_key\", k);\n    client.Execute(request);\n  }\n}\n", []int{3}, "body"},
		{"cs restsharp header on request", "A.cs", "class A {\n  void F(string t) {\n    var client = new RestClient(\"http://api.vendor.example\");\n    var request = new RestRequest(\"/x\");\n    request.AddHeader(\"Authorization\", \"Bearer \" + t);\n    client.Execute(request);\n  }\n}\n", []int{3}, "header"},
		{"cs post body password", "A.cs", "class A {\n  void F(string u, string pw) {\n    client.PostAsync(\"http://auth.vendor.example/login\", new StringContent(JsonSerializer.Serialize(new { username = u, password = pw })));\n  }\n}\n", []int{3}, "body"},

		// PHP
		{"php file_get_contents query", "a.php", "<?php\nfunction f($key) {\n    return file_get_contents(\"http://api.vendor.example/x?api_key=$key\");\n}\n", []int{3}, "query"},
		{"php interpolated host", "a.php", "<?php\nfunction f($host, $t) {\n    return file_get_contents(\"http://$host/x?token=$t\");\n}\n", []int{3}, "query"},
		{"php curl header option", "a.php", "<?php\nfunction f($t) {\n    $ch = curl_init(\"http://api.vendor.example/x\");\n    curl_setopt($ch, CURLOPT_HTTPHEADER, ['Authorization: Bearer ' . $t]);\n    return curl_exec($ch);\n}\n", []int{3}, "header"},
		{"php curl url option and userpwd", "a.php", "<?php\nfunction f($u, $p) {\n    $ch = curl_init();\n    curl_setopt($ch, CURLOPT_URL, 'http://api.vendor.example/x');\n    curl_setopt($ch, CURLOPT_USERPWD, \"$u:$p\");\n}\n", []int{4}, "header"},
		{"php curl postfields password", "a.php", "<?php\nfunction f($p) {\n    $ch = curl_init('http://auth.vendor.example/login');\n    curl_setopt($ch, CURLOPT_POSTFIELDS, ['password' => $p]);\n}\n", []int{3}, "body"},
		{"php curl setopt array", "a.php", "<?php\nfunction f($k) {\n    $ch = curl_init();\n    curl_setopt_array($ch, [CURLOPT_URL => 'http://api.vendor.example/x', CURLOPT_HTTPHEADER => ['X-Api-Key: ' . $k]]);\n}\n", []int{4}, "header"},
		{"php guzzle headers", "a.php", "<?php\nfunction f($t) {\n    $client->get('http://api.vendor.example/x', ['headers' => ['Authorization' => \"Bearer $t\"]]);\n}\n", []int{3}, "header"},
		{"php guzzle query", "a.php", "<?php\nfunction f($k) {\n    $client->request('GET', 'http://api.vendor.example/x', ['query' => ['api_key' => $k]]);\n}\n", []int{3}, "query"},
		{"php guzzle auth", "a.php", "<?php\nfunction f($u, $p) {\n    $client->post('http://api.vendor.example/x', ['auth' => [$u, $p]]);\n}\n", []int{3}, "auth"},
		{"php guzzle base uri then request", "a.php", "<?php\nfunction f($k) {\n    $client = new Client(['base_uri' => 'http://api.vendor.example']);\n    $client->get('/x', ['headers' => ['X-Api-Key' => $k]]);\n}\n", []int{3}, "header"},
		{"php laravel with token", "a.php", "<?php\nfunction f($t) {\n    return Http::withToken($t)->get('http://api.vendor.example/x');\n}\n", []int{3}, "auth"},
		{"php laravel with headers", "a.php", "<?php\nfunction f($k) {\n    return Http::withHeaders(['X-Api-Key' => $k])->post('http://api.vendor.example/x', []);\n}\n", []int{3}, "header"},
		{"php laravel with basic auth", "a.php", "<?php\nfunction f($u, $p) {\n    return Http::withBasicAuth($u, $p)->get('http://api.vendor.example/x');\n}\n", []int{3}, "auth"},

		// Ruby
		{"rb net http get with interpolated key", "a.rb", "def f(key)\n  Net::HTTP.get(URI(\"http://api.vendor.example/x?api_key=#{key}\"))\nend\n", []int{2}, "query"},
		{"rb interpolated host and token", "a.rb", "def f(host, t)\n  url = \"http://#{host}/x?token=#{t}\"\n  Net::HTTP.get(URI(url))\nend\n", []int{2}, "query"},
		{"rb net http get new with header", "a.rb", "def f(t)\n  uri = URI(\"http://api.vendor.example/x\")\n  req = Net::HTTP::Get.new(uri)\n  req[\"Authorization\"] = \"Bearer #{t}\"\n  Net::HTTP.start(uri.host) { |h| h.request(req) }\nend\n", []int{2}, "header"},
		{"rb net http basic auth", "a.rb", "def f(u, p)\n  uri = URI.parse(\"http://api.vendor.example/x\")\n  req = Net::HTTP::Get.new(uri)\n  req.basic_auth(u, p)\nend\n", []int{2}, "auth"},
		{"rb host with interpolation inside it", "a.rb", "def f(env, t)\n  Net::HTTP.get(URI(\"http://api-#{env}.vendor.example/x?token=#{t}\"))\nend\n", []int{2}, "query"},
		{"rb httparty headers and query", "a.rb", "def f(t)\n  HTTParty.get(\"http://api.vendor.example/x\", headers: { \"Authorization\" => \"Bearer #{t}\" })\nend\n", []int{2}, "header"},
		{"rb httparty query key", "a.rb", "def f(k)\n  HTTParty.get(\"http://api.vendor.example/x\", query: { api_key: k })\nend\n", []int{2}, "query"},
		{"rb httparty basic auth", "a.rb", "def f(u, p)\n  HTTParty.get(\"http://api.vendor.example/x\", basic_auth: { username: u, password: p })\nend\n", []int{2}, "auth"},
		{"rb faraday header", "a.rb", "def f(t)\n  conn = Faraday.new(url: \"http://api.vendor.example\")\n  conn.headers[\"Authorization\"] = \"Bearer #{t}\"\n  conn.get(\"/x\")\nend\n", []int{2}, "header"},
		{"rb faraday get keyword", "a.rb", "def f(k)\n  conn = Faraday.new(url: \"http://api.vendor.example\")\n  conn.get(\"/x\", api_key: k)\nend\n", []int{2}, "body"},
		{"rb faraday block authorization", "a.rb", "def f(t)\n  Faraday.new(url: \"http://api.vendor.example\") do |f|\n    f.request :authorization, :bearer, t\n  end\nend\n", []int{2}, "auth"},
		{"rb restclient header", "a.rb", "def f(t)\n  RestClient.get(\"http://api.vendor.example/x\", { Authorization: \"Bearer #{t}\" })\nend\n", []int{2}, "header"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, car := plainLines(c.path, c.src)
			if !slices.Equal(got, c.want) {
				t.Fatalf("lines = %v, want %v\n%s", got, c.want, c.src)
			}
			if len(car) == 1 && !strings.Contains(car[0], c.carrier) {
				t.Errorf("carrier = %q, want it to contain %q", car[0], c.carrier)
			}
		})
	}
}

func TestPlainHTTPCredentialObjectLanguagesNotReported(t *testing.T) {
	for _, c := range []struct{ name, path, src string }{
		// Go
		{"go https", "a.go", "package a\n\nfunc f(k string) {\n\thttp.Get(\"https://api.vendor.example/x?api_key=\" + k)\n}\n"},
		{"go localhost", "a.go", "package a\n\nfunc f(k string) {\n\thttp.Get(\"http://localhost:8080/x?api_key=\" + k)\n}\n"},
		{"go loopback", "a.go", "package a\n\nfunc f(t string) {\n\treq, _ := http.NewRequest(\"GET\", \"http://127.0.0.1:8080/x\", nil)\n\treq.Header.Set(\"Authorization\", t)\n}\n"},
		{"go bare container host", "a.go", "package a\n\nfunc f(t string) {\n\treq, _ := http.NewRequest(\"GET\", \"http://billing:8080/x\", nil)\n\treq.Header.Set(\"Authorization\", t)\n}\n"},
		{"go no credential", "a.go", "package a\n\nfunc f() {\n\treq, _ := http.NewRequest(\"GET\", \"http://api.vendor.example/x?page=2\", nil)\n\treq.Header.Set(\"Accept\", \"application/json\")\n}\n"},
		{"go empty authorization", "a.go", "package a\n\nfunc f() {\n\treq, _ := http.NewRequest(\"GET\", \"http://api.vendor.example/x\", nil)\n\treq.Header.Set(\"Authorization\", \"\")\n}\n"},
		{"go credential on a different request", "a.go", "package a\n\nfunc f(t string) {\n\tpub, _ := http.NewRequest(\"GET\", \"http://api.vendor.example/public\", nil)\n\tsec, _ := http.NewRequest(\"GET\", \"https://secure.vendor.example/x\", nil)\n\tsec.Header.Set(\"Authorization\", t)\n\tdo(pub, sec)\n}\n"},
		{"go credential in another function", "a.go", "package a\n\nfunc a() {\n\thttp.Get(\"http://api.vendor.example/public\")\n}\n\nfunc b(t string) {\n\treq.Header.Set(\"Authorization\", t)\n}\n"},
		{"go comment", "a.go", "package a\n\n// http.Get(\"http://api.vendor.example/x?token=\" + t)\nfunc f() {}\n"},
		{"go test path", "client_test.go", "package a\n\nfunc f(k string) {\n\thttp.Get(\"http://api.vendor.example/x?api_key=\" + k)\n}\n"},
		{"go scheme test", "a.go", "package a\n\nfunc f(u, t string) {\n\tif strings.HasPrefix(u, \"http://\") {\n\t\treq.Header.Set(\"Authorization\", t)\n\t}\n}\n"},
		{"go shared client, credential on another absolute request", "a.go", "package a\n\nfunc f(pw string) {\n\tclient := &http.Client{}\n\tclient.Get(\"http://api.vendor.example/public\")\n\tclient.Post(\"https://secure.vendor.example/x\", \"application/json\", strings.NewReader(`{\"password\":\"`+pw+`\"}`))\n}\n"},
		{"php redirect key is not a request url", "a.php", "<?php\nfunction f($t) {\n    $client->post('https://secure.vendor.example/x', ['redirect' => 'http://shop.example.com/cb', 'headers' => ['Authorization' => $t]]);\n}\n"},
		{"cs shared client, credential on another absolute request", "A.cs", "class A {\n  void F(string pw) {\n    var client = new HttpClient();\n    client.GetAsync(\"http://api.vendor.example/public\");\n    client.PostAsync(\"https://secure.vendor.example/x\", new StringContent(JsonSerializer.Serialize(new { password = pw })));\n  }\n}\n"},
		{"php shared client, credential on another absolute request", "a.php", "<?php\nfunction f($t) {\n    $client = new Client();\n    $client->get('http://api.vendor.example/public');\n    $client->get('https://secure.vendor.example/x', ['headers' => ['Authorization' => $t]]);\n}\n"},
		{"php referer option is not a request url", "a.php", "<?php\nfunction f($t) {\n    $ch = curl_init();\n    curl_setopt($ch, CURLOPT_REFERER, 'http://shop.example.com/cart');\n    curl_setopt($ch, CURLOPT_HTTPHEADER, ['Authorization: Bearer ' . $t]);\n}\n"},
		{"cs client held in a field (known false negative)", "A.cs", "class A {\n  void F() {\n    _client.BaseAddress = new Uri(\"http://api.vendor.example\");\n  }\n  void G(string t) {\n    _client.DefaultRequestHeaders.Add(\"X-Api-Key\", t);\n  }\n}\n"},
		// C#
		{"cs https", "A.cs", "class A {\n  void F(string k) {\n    client.GetAsync($\"https://api.vendor.example/x?api_key={k}\");\n  }\n}\n"},
		{"cs localhost", "A.cs", "class A {\n  void F(string k) {\n    client.GetAsync($\"http://localhost:5000/x?api_key={k}\");\n  }\n}\n"},
		{"cs loopback", "A.cs", "class A {\n  void F(string k) {\n    var request = new HttpRequestMessage(HttpMethod.Get, \"http://127.0.0.1/x\");\n    request.Headers.Add(\"X-Api-Key\", k);\n  }\n}\n"},
		{"cs bare container host", "A.cs", "class A {\n  void F(string k) {\n    var client = new HttpClient();\n    client.BaseAddress = new Uri(\"http://billing:8080\");\n    client.DefaultRequestHeaders.Add(\"X-Api-Key\", k);\n  }\n}\n"},
		{"cs no credential", "A.cs", "class A {\n  void F() {\n    var request = new HttpRequestMessage(HttpMethod.Get, \"http://api.vendor.example/x\");\n    request.Headers.Add(\"Accept\", \"application/json\");\n  }\n}\n"},
		{"cs credential on a different request", "A.cs", "class A {\n  void F(string k) {\n    var pub = new HttpRequestMessage(HttpMethod.Get, \"http://api.vendor.example/public\");\n    var sec = new HttpRequestMessage(HttpMethod.Get, \"https://secure.vendor.example/x\");\n    sec.Headers.Add(\"X-Api-Key\", k);\n  }\n}\n"},
		{"cs comment", "A.cs", "class A {\n  // client.GetAsync(\"http://api.vendor.example/x?token=\" + t);\n  void F() {}\n}\n"},
		{"cs soap namespace", "A.cs", "class A {\n  void F(string k) {\n    var request = new HttpRequestMessage(HttpMethod.Post, \"http://tempuri.org/Svc\");\n    request.Headers.Add(\"X-Api-Key\", k);\n  }\n}\n"},
		{"cs test path", "ClientTests.cs", "class A {\n  void F(string k) {\n    client.GetAsync($\"http://api.vendor.example/x?api_key={k}\");\n  }\n}\n"},
		// PHP
		{"php https", "a.php", "<?php\nfunction f($k) {\n    return file_get_contents(\"https://api.vendor.example/x?api_key=$k\");\n}\n"},
		{"php localhost", "a.php", "<?php\nfunction f($k) {\n    return file_get_contents(\"http://localhost/x?api_key=$k\");\n}\n"},
		{"php loopback curl", "a.php", "<?php\nfunction f($t) {\n    $ch = curl_init(\"http://127.0.0.1/x\");\n    curl_setopt($ch, CURLOPT_HTTPHEADER, ['Authorization: Bearer ' . $t]);\n}\n"},
		{"php bare container host", "a.php", "<?php\nfunction f($t) {\n    $ch = curl_init(\"http://billing:8080/x\");\n    curl_setopt($ch, CURLOPT_HTTPHEADER, ['Authorization: Bearer ' . $t]);\n}\n"},
		{"php no credential", "a.php", "<?php\nfunction f() {\n    $ch = curl_init(\"http://api.vendor.example/x\");\n    curl_setopt($ch, CURLOPT_HTTPHEADER, ['Accept: application/json']);\n}\n"},
		{"php credential on a different handle", "a.php", "<?php\nfunction f($t) {\n    $pub = curl_init(\"http://api.vendor.example/public\");\n    $sec = curl_init(\"https://secure.vendor.example/x\");\n    curl_setopt($sec, CURLOPT_HTTPHEADER, ['Authorization: Bearer ' . $t]);\n}\n"},
		{"php comment", "a.php", "<?php\n// file_get_contents(\"http://api.vendor.example/x?token=$t\");\n# file_get_contents(\"http://api.vendor.example/x?token=$t\");\nfunction f() {}\n"},
		{"php html href in a string", "a.php", "<?php\nfunction f($t) {\n    $html = '<a href=\"http://shop.example.com/x?token=abc\">go</a>';\n    $client->get($u, ['headers' => ['Authorization' => $t], 'body' => $html]);\n}\n"},
		{"php test path", "ClientTest.php", "<?php\nfunction f($k) {\n    return file_get_contents(\"http://api.vendor.example/x?api_key=$k\");\n}\n"},
		// Ruby
		{"rb https", "a.rb", "def f(key)\n  Net::HTTP.get(URI(\"https://api.vendor.example/x?api_key=#{key}\"))\nend\n"},
		{"rb localhost", "a.rb", "def f(key)\n  Net::HTTP.get(URI(\"http://localhost:3000/x?api_key=#{key}\"))\nend\n"},
		{"rb loopback", "a.rb", "def f(t)\n  HTTParty.get(\"http://127.0.0.1:3000/x\", headers: { \"Authorization\" => t })\nend\n"},
		{"rb bare container host", "a.rb", "def f(t)\n  HTTParty.get(\"http://billing:8080/x\", headers: { \"Authorization\" => t })\nend\n"},
		{"rb no credential", "a.rb", "def f\n  uri = URI(\"http://api.vendor.example/x\")\n  req = Net::HTTP::Get.new(uri)\n  req[\"Accept\"] = \"application/json\"\nend\n"},
		{"rb credential on a different request", "a.rb", "def f(t)\n  pub = Net::HTTP::Get.new(URI(\"http://api.vendor.example/public\"))\n  sec = Net::HTTP::Get.new(URI(\"https://secure.vendor.example/x\"))\n  sec[\"Authorization\"] = t\nend\n"},
		{"rb credential in another method", "a.rb", "def a\n  Net::HTTP.get(URI(\"http://api.vendor.example/public\"))\nend\n\ndef b(t)\n  req[\"Authorization\"] = t\nend\n"},
		{"rb comment", "a.rb", "# Net::HTTP.get(URI(\"http://api.vendor.example/x?token=#{t}\"))\ndef f; end\n"},
		{"rb faraday other method credential", "a.rb", "def a\n  conn = Faraday.new(url: \"http://api.vendor.example\")\n  conn.get(\"/x\")\nend\n\ndef b(t)\n  conn.headers[\"Authorization\"] = t\nend\n"},
		{"rb test path", "client_spec.rb", "def f(key)\n  Net::HTTP.get(URI(\"http://api.vendor.example/x?api_key=#{key}\"))\nend\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got, _ := plainLines(c.path, c.src); len(got) != 0 {
				t.Fatalf("reported lines %v, want none\n%s", got, c.src)
			}
		})
	}
}

func TestPlainHTTPCredentialObjectLanguagesThroughScanArtifactsExtensions(t *testing.T) {
	for ext, lang := range plainHTTPExtraExt {
		if !plainHTTPLang(lang) {
			t.Errorf("%s is read by ScanArtifacts but plainHTTPLang rejects %v", ext, lang)
		}
	}
}
