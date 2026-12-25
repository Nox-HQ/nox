package outbound

import (
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

type ssrfCase struct {
	name, path, src string
	reported        bool
}

// Four shapes of a user's address that Java services use (#1415).
func TestSSRFJavaShapes(t *testing.T) {
	for _, tc := range javaShapeCases() {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanFile(tc.path, lexctx.LangFromPath(tc.path), []byte(tc.src))
			if (len(got) > 0) != tc.reported {
				t.Errorf("reported = %v, want %v\n%s", len(got) > 0, tc.reported, tc.src)
			}
		})
	}
}

func javaShapeCases() []ssrfCase {
	java := func(params, body string) string {
		return "class A {\n  void send(" + params + ") {\n" + body + "  }\n}\n"
	}
	return []ssrfCase{
		// A record called config is the user's when its type says what it holds.
		{"record called config", "A.java", java("WebhookConfig config, Delivery d", "    b.uri(URI.create(config.getUrl()));\n"), true},
		{"record called config, in a loop", "A.java", java("", "    for (FeedSettings settings : feeds.findAll()) {\n      b.uri(settings.getUrl());\n    }\n"), true},
		{"record called config, Kotlin", "A.kt", "class A {\n  fun send(config: WebhookConfig) {\n    b.uri(config.url)\n  }\n}\n", true},
		{"record in a method on one line", "A.java", "class A {\n  void send(WebhookConfig config) { restTemplate.getForObject(config.getUrl(), String.class); }\n}\n", true},
		{"field beside a method on the same line", "A.java", "class A {\n  AppSettings config;\n  void send(WebhookConfig config) { log(config); } void go() { b.uri(config.getUrl()); }\n}\n", false},
		{"field below a method on one line", "A.java", "class A {\n  AppSettings config;\n  void send(WebhookConfig config) { log(config.getUrl()); }\n  void go() { b.uri(config.getUrl()); }\n}\n", false},
		{"injected config", "A.java", "class A {\n  private final WebhookConfig config;\n  void send() {\n    b.uri(config.getUrl());\n  }\n}\n", false},
		{"settings passed to a constructor", "A.java", "class Sender {\n  public Sender(WebhookConfig config) {\n    this.target = client.target(config.getUrl());\n  }\n}\n", false},
		{"settings passed to a constructor, Kotlin", "A.kt", "class Sender(config: WebhookConfig) {\n  val request = b.uri(config.url)\n}\n", false},
		{"settings passed to a second constructor, Kotlin", "A.kt", "class Sender {\n  constructor(config: WebhookConfig) {\n    b.uri(config.url)\n  }\n}\n", false},
		{"record below a constructor", "A.java", "class Sender {\n  Sender(WebhookConfig config) {\n    this.name = config.getName();\n  }\n  void send(WebhookConfig config) {\n    b.uri(config.getUrl());\n  }\n}\n", true},
		{"a connection already open", "A.java", java("WebhookConnection conn", "    b.uri(conn.getURL());\n"), false},
		{"settings passed to a bean", "A.java", "class A {\n  @Bean\n  public WebClient hooks(WebhookConfig config) {\n    return b.uri(config.getUrl());\n  }\n}\n", false},
		{"settings from the environment", "A.java", java("", "    String target = System.getenv(\"WEBHOOK_URL\");\n    b.uri(target);\n"), false},
		{"record below a bean", "A.java", "class A {\n  @Bean\n  WebClient hooks() {\n    return b.build();\n  }\n  void send(WebhookConfig config) {\n    b.uri(config.getUrl());\n  }\n}\n", true},
		{"field, and an earlier method's parameter", "A.java", "class A {\n  private final AppSettings config;\n  void save(WebhookConfig config) {\n    store.put(config);\n  }\n  void send() {\n    b.uri(config.getUrl());\n  }\n}\n", false},
		{"field, and an earlier method without a body", "A.java", "abstract class A {\n  private AppSettings config;\n  abstract void save(WebhookConfig config);\n  void send() {\n    b.uri(config.getUrl());\n  }\n}\n", false},
		{"record in a method, a lambda's parameter after it", "A.java", java("WebhookConfig config", "    all.forEach((WebhookDraft config) -> {\n      log(config);\n    });\n    b.uri(config.getUrl());\n"), true},
		{"record in a method written as an expression, Kotlin", "A.kt", "class A {\n  fun send(config: WebhookConfig) = b.uri(config.url)\n}\n", true},
		{"record in a header, used there", "A.kt", "class A {\n  fun send(\n    config: WebhookConfig,\n    r: Any = b.uri(config.url)\n  ) {\n  }\n}\n", true},
		{"application config passed in", "A.java", java("AppConfig config", "    b.uri(config.getUrl());\n"), false},
		{"config of no visible type", "A.java", java("", "    b.uri(config.getUrl());\n"), false},
		{"another record of that type", "A.java", java("WebhookConfig hook", "    b.uri(config.getUrl());\n"), false},
		{"base URL of a record called config", "A.java", java("WebhookConfig config", "    b.uri(config.getBaseUrl());\n"), false},
		// Content a user points to by address: an image, an asset, a file.
		{"asset", "A.java", java("String assetUrl", "    b.uri(java.net.URI.create(assetUrl.trim()));\n"), true},
		{"document", "a.py", "def load(document_url):\n    return requests.get(document_url)\n", true},
		{"logo from settings", "a.ts", "await fetch(settings.logoUrl);\n", false},
		{"a file's name", "a.ts", "await fetch(fileName);\n", false},
		// OkHttp takes the address on its request builder.
		{"okhttp", "A.java", java("", "    var call = new okhttp3.Request.Builder().url(hook.getUrl()).build();\n"), true},
		{"okhttp over lines, after a header", "A.java", java("", "    var call =\n        new Request.Builder()\n            .header(\"X-Event\", type)\n            .url(hook.getUrl())\n            .build();\n"), true},
		{"okhttp after a call in a header", "A.java", java("", "    var call = new Request.Builder().header(\"A\", basic(user.name(), pass)).url(hook.getUrl()).build();\n"), true},
		{"okhttp, Kotlin", "A.kt", "class A {\n  fun send() {\n    val call = Request.Builder().url(hook.url).build()\n  }\n}\n", true},
		{"okhttp, checked", "A.java", java("", "    if (isPrivate(hook.getUrl())) {\n      return;\n    }\n    var call = new Request.Builder().url(hook.getUrl()).build();\n"), false},
		{"okhttp, configured", "A.java", java("", "    var call = new Request.Builder().url(properties.getUrl()).build();\n"), false},
		{"url on another builder", "A.java", java("", "    var card = new Card.Builder().url(hook.getUrl()).build();\n"), false},
		// A default for a missing value leaves the user's value in place.
		{"default for null", "A.java", java("String feedUrl", "    String target = feedUrl == null ? \"\" : feedUrl.trim();\n    b.uri(URI.create(target));\n"), true},
		{"default for null, the other way", "A.java", java("String feedUrl", "    String target = feedUrl != null ? feedUrl.trim() : \"\";\n    b.uri(URI.create(target));\n"), true},
		{"a default that is an address", "A.java", java("String feedUrl", "    String target = feedUrl == null ? \"https://example.com/\" : feedUrl.trim();\n    b.uri(URI.create(target));\n"), true},
		{"a default that is an address, the other way", "A.java", java("String feedUrl", "    String target = feedUrl != null ? feedUrl.trim() : \"https://example.com/\";\n    b.uri(URI.create(target));\n"), true},
		{"default for null of a configured address", "A.java", java("", "    String target = config.getFeedUrl() == null ? \"\" : config.getFeedUrl().trim();\n    b.uri(URI.create(target));\n"), false},
		{"a choice that is not about null", "A.java", java("String feedUrl", "    String target = live ? LIVE_URL : TEST_URL;\n    b.uri(URI.create(target));\n"), false},
		{"null decides between two fixed addresses", "A.java", java("String feedUrl", "    String target = feedUrl == null ? TEST_URL : LIVE_URL;\n    b.uri(URI.create(target));\n"), false},
	}
}
