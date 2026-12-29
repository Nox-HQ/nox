package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// Where a client goes is up to what create and uri get, and not to what is sent (#1603).
func TestClientMadeForOneRequest(t *testing.T) {
	const java, kotlin = false, true
	for call, c := range map[string]struct{ kotlin, want bool }{
		`RestClient.create().post().uri(base + "/v1").body(v).retrieve()`:                                           {java, false},
		`RestClient.create().post().uri("https://a.example/v1").body(v)`:                                            {java, false},
		`WebClient.create().put().uri(base).bodyValue(v).retrieve()`:                                                {java, false},
		`RestClient.create().method(HttpMethod.POST).uri(base).body(v)`:                                             {java, false},
		`RestClient.create().get().uri(base).header("X-Id", v)`:                                                     {java, false},
		`org.springframework.web.client.RestClient.create().post().uri(base).body(v)`:                               {java, false},
		`RestClient.create().post().uri(base).body(v) `:                                                             {kotlin, false},
		`WebClient.create().post().uri(base).bodyValue(v)`:                                                          {kotlin, false},
		`RestClient.create("https://a.example").post().uri("/v1").body(v)`:                                          {java, false},
		`RestClient.create(base).post().uri("/v1").body(v)`:                                                         {java, false},
		`RestClient.create(request.getParameter("u")).post().uri("/v1").body(v)`:                                    {java, true},
		`RestClient.create("https://" + v).post().uri("/v1").body(v)`:                                               {java, true},
		`RestClient.create(at(v)).post().uri("/v1").body(1)`:                                                        {java, true},
		`RestClient.create("https://$v").post().uri("/v1").body(1)`:                                                 {kotlin, true},
		"RestClient.create().get().uri(b ->\n      b.host(v).build()).retrieve()":                                   {java, true},
		"RestClient.create()\n        .post()\n        .uri(base + \"/v1\")\n        .body(v)\n        .retrieve()": {java, false},
		`RestClient.create(v).post().uri("/v1").body(1)`:                                                            {java, true},
		`RestClient.create().post().uri(v).body(1)`:                                                                 {java, true},
		`RestClient.create().post().uri(v).body(v)`:                                                                 {java, true},
		`RestClient.create().post().uri("https://" + v + "/v1").body(1)`:                                            {java, true},
		`RestClient.create().post().uri(URI.create(v)).body(1)`:                                                     {java, true},
		`RestClient.create().get().uri(b -> b.host(v).build())`:                                                     {java, true},
		`RestClient.create().get().uri("https://{h}/v1", v)`:                                                        {java, true},
		`RestClient.create().mutate().baseUrl(v).build().get().uri("/v1")`:                                          {java, true},
		`RestClient.create().get().headers(h).uri(v)`:                                                               {java, true},
		`RestClient.create().post().uri(base).body(RestClient.create().get().uri(v))`:                               {java, true},
		`RestClient.create().post().uri(v).body(RestClient.create().post().uri(base))`:                              {java, true},
		`RestClient.create().post().uri(base).body(RestClient.create().mutate().baseUrl(v))`:                        {java, true},
		`RestClient.create().post().uri(base).body(RestClient.create(v))`:                                           {java, true},
		`RestClient.create(v).post().uri(base).body(RestClient.create())`:                                           {java, true},
		`RestClient.create().post().uri("https://$v/v1").body(1)`:                                                   {kotlin, true},
		`RestClient.create().post().uri("https://${v}/v1").body(v)`:                                                 {kotlin, true},
		`RestClient.create().get().uri { b -> b.host(v).build() }`:                                                  {kotlin, true},
		`RestClient.create().post().uri(request.getParameter("u")).body(1)`:                                         {java, true},
		`RestClient.create().post().uri(at(v)).body(1)`:                                                             {java, true},
		`RestClient.create().get().uri(base, b -> b.host(v).build())`:                                               {java, true},
		`RestClient.create().post().uri(base).body(send(RestClient.create().get(), v))`:                             {java, true},
		`RestClient.create().post().uri(v).body(1)  `:                                                               {kotlin, true},
		`RestClient.create().mutate().baseUrl(v).build().post().uri(base).body(1)`:                                  {kotlin, true},
	} {
		lang, src := lexctx.LangJava, "class A {\n  void a(HttpServletRequest request, String base) {\n    String v = request.getParameter(\"v\");\n    var r = "+call+";\n  }\n}\n"
		if c.kotlin {
			lang, src = lexctx.LangKotlin, "fun a(request: HttpServletRequest, base: String) {\n    val v = request.getParameter(\"v\")\n    val r = "+call+"\n}\n"
		}
		if got := slices.Contains(analyzeRuleIDs(t, "a", lang, src), "TAINT-006"); got != c.want {
			t.Errorf("%s: reported = %v, want %v", call, got, c.want)
		}
	}
}

// If nox doesn't know what uri gets, the whole statement counts.
func TestClientWithAnUnknownURI(t *testing.T) {
	st := &taint.Statement{Calls: []string{"RestClient.create", "RestClient.create.post", "RestClient.create.post.uri"}, Reads: []string{"v"}}
	if names, ok := givenToURI(&taint.Sink{Call: "RestClient.create"}, st, "RestClient.create"); ok {
		t.Errorf("only %q would count", names)
	}
}
