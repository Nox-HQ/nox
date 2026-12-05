package appconfig

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

type lifeWant struct {
	line        int
	kind, hours string
}

func lifetimeCases() []struct {
	name, path, src string
	want            []lifeWant
} {
	const spring = "src/main/resources/application.yml"
	const props = "src/main/resources/application.properties"
	return []struct {
		name, path, src string
		want            []lifeWant
	}{
		// ---- Spring ----
		{"spring yaml nested 12h idle", spring, "server:\n  servlet:\n    session:\n      timeout: 12h\n", []lifeWant{{4, "idle", "12"}}},
		{"spring properties 30d", props, "server.port=8080\nserver.servlet.session.timeout=30d\n", []lifeWant{{2, "idle", "720"}}},
		{"spring ISO 8601", spring, "spring:\n  session:\n    timeout: PT12H\n", []lifeWant{{3, "idle", "12"}}},
		{"spring trailing comment after the value", spring, "server:\n  servlet:\n    session:\n      timeout: 12h # twelve hours\n", []lifeWant{{4, "idle", "12"}}},
		{"spring bare seconds", props, "server.servlet.session.timeout=7200\n", []lifeWant{{1, "idle", "2"}}},
		{"spring env default", props, "server.servlet.session.timeout=${SESSION_TIMEOUT:2h}\n", []lifeWant{{1, "idle", "2"}}},
		{"spring reactive", props, "server.reactive.session.timeout=90m\n", []lifeWant{{1, "idle", "1.5"}}},
		{"spring profile file", "src/main/resources/application-prod.yml", "server:\n  servlet:\n    session:\n      timeout: 1d\n", []lifeWant{{4, "idle", "24"}}},
		{"spring dotted key in yaml", spring, "server.servlet.session.timeout: 3h\n", []lifeWant{{1, "idle", "3"}}},
		{"spring session cookie max age", props, "server.servlet.session.cookie.max-age=7d\n", []lifeWant{{1, "absolute", "168"}}},
		{"two keys, two lines", spring, "server:\n  servlet:\n    session:\n      timeout: 2h\nspring:\n  session:\n    timeout: 3h\n", []lifeWant{{4, "idle", "2"}, {7, "idle", "3"}}},
		// counterexamples
		{"30 minutes idle", props, "server.servlet.session.timeout=30m\n", nil},
		{"exactly one hour idle", props, "server.servlet.session.timeout=1h\n", nil},
		{"exactly one hour idle as seconds", props, "server.servlet.session.timeout=3600\n", nil},
		{"one hour and a second idle", props, "server.servlet.session.timeout=3601\n", []lifeWant{{1, "idle", "1.0003"}}},
		{"commented property", props, "# server.servlet.session.timeout=30d\n", nil},
		{"commented yaml key", spring, "server:\n  servlet:\n    session:\n      # timeout: 30d\n      cookie:\n        http-only: true\n", nil},
		{"trailing yaml comment is not the value", spring, "server:\n  servlet:\n    session:\n      timeout: 20m # was 30d\n", nil},
		{"env reference without a default", props, "server.servlet.session.timeout=${SESSION_TIMEOUT}\n", nil},
		{"timeout under a datasource", spring, "spring:\n  datasource:\n    hikari:\n      timeout: 30d\n", nil},
		{"session timeout under redis is a connection setting", spring, "spring:\n  data:\n    redis:\n      session:\n        timeout: 2d\n", nil},
		{"timeout beside a session key that is not session.timeout", spring, "app:\n  session:\n    name: x\n  http:\n    timeout: 2d\n", nil},
		{"development profile", "src/main/resources/application-dev.yml", "server:\n  servlet:\n    session:\n      timeout: 30d\n", nil},
		{"test resource", "src/test/resources/application.yml", "server:\n  servlet:\n    session:\n      timeout: 30d\n", nil},
		{"example file", "config/application.example.yml", "server:\n  servlet:\n    session:\n      timeout: 30d\n", nil},
		{"docs directory", "docs/application.yml", "server:\n  servlet:\n    session:\n      timeout: 30d\n", nil},

		// ---- Sa-Token ----
		{"sa-token timeout 30 days", spring, "sa-token:\n  token-name: satoken\n  timeout: 2592000\n", []lifeWant{{3, "absolute", "720"}}},
		{"sa-token never expires", spring, "sa-token:\n  timeout: -1\n", []lifeWant{{2, "absolute", "unbounded"}}},
		{"sa-token properties", props, "sa-token.timeout=172800\n", []lifeWant{{1, "absolute", "48"}}},
		{"sa-token active-timeout idle", spring, "sa-token:\n  active-timeout: 86400\n", []lifeWant{{2, "idle", "24"}}},
		{"sa-token activity-timeout camel", spring, "sa-token:\n  activityTimeout: 7200\n", []lifeWant{{2, "idle", "2"}}},
		{"sa-token file, root keys", "src/main/resources/sa-token.yml", "timeout: 604800\n", []lifeWant{{1, "absolute", "168"}}},
		{"sa-token 24h exactly", spring, "sa-token:\n  timeout: 86400\n", nil},
		{"sa-token active-timeout disabled", spring, "sa-token:\n  active-timeout: -1\n", nil},
		{"redis timeout inside a sa-token file", "src/main/resources/sa-token.yml", "timeout: 3600\nspring:\n  redis:\n    timeout: 2592000\n", nil},
		{"unrelated nested timeout inside a sa-token file", "src/main/resources/sa-token.yml", "timeout: 3600\nserver:\n  timeout: 2592000\n", nil},
		{"timeout in a yaml with no sa-token", spring, "other:\n  timeout: 2592000\n", nil},

		// ---- JWT and token keys ----
		{"jwt expiration in seconds", props, "jwt.expiration=2592000\n", []lifeWant{{1, "absolute", "720"}}},
		{"jwt expiration-ms", spring, "jwt:\n  expiration-ms: 604800000\n", []lifeWant{{2, "absolute", "168"}}},
		{"jwt expiration duration string", spring, "security:\n  jwt:\n    expiration: 7d\n", []lifeWant{{3, "absolute", "168"}}},
		{"token validity in seconds", props, "security.authentication.jwt.token-validity-in-seconds=864000\n", []lifeWant{{1, "absolute", "240"}}},
		{"camel case token validity", spring, "app:\n  jwt:\n    tokenValidityInSeconds: 172800\n", []lifeWant{{3, "absolute", "48"}}},
		{"expires-in under auth", spring, "auth:\n  expires-in: 3d\n", []lifeWant{{2, "absolute", "72"}}},
		{"access-token-validity hours", props, "app.access-token-validity-hours=72\n", []lifeWant{{1, "absolute", "72"}}},
		{"jwt prefix key", props, "jwtExpirationDays=30\n", []lifeWant{{1, "absolute", "720"}}},
		{"session-ttl-minutes", props, "session-ttl-minutes=4320\n", []lifeWant{{1, "absolute", "72"}}},
		{"session-token-ttl-minutes yaml", spring, "auth:\n  session-token-ttl-minutes: 2880\n", []lifeWant{{2, "absolute", "48"}}},
		{"token-ttl-minutes", props, "token-ttl-minutes=1500\n", []lifeWant{{1, "absolute", "25"}}},
		{"env style key", props, "SESSION_TTL_MINUTES=2000\n", []lifeWant{{1, "absolute", "33.3333"}}},
		{"jwt 8 hours", props, "jwt.expiration=28800\n", nil},
		{"jwt exactly 24 hours", props, "jwt.expiration=86400\n", nil},
		{"jwt 24h string", spring, "jwt:\n  expiration: 24h\n", nil},
		{"bare ms hour multiple under a unit-less key", props, "jwt.expiration=86400000\n", nil},
		{"bare ms hour multiple, 1h", props, "jwt.expiration=3600000\n", nil},
		{"unit-less key, not a whole-hour ms number", props, "jwt.expiration=864000\n", []lifeWant{{1, "absolute", "240"}}},
		{"jwt remember-me key", props, "jwt.token-validity-in-seconds-for-remember-me=2592000\n", nil},
		{"remember-me parent", spring, "jwt:\n  remember-me:\n    expiration: 30d\n", nil},
		{"refresh token expiration", spring, "jwt:\n  refresh-expiration: 30d\n", nil},
		{"refresh parent", spring, "jwt:\n  refresh:\n    expiration: 30d\n", nil},
		{"password reset token", spring, "auth:\n  reset-token:\n    expiration: 7d\n", nil},
		{"expiration with no jwt or token context", spring, "cache:\n  expiration: 30d\nlicense:\n  expiration: 400d\n", nil},
		{"token expiration under a client parent", spring, "feign:\n  client:\n    token:\n      expiration: 30d\n", nil},
		{"jwt commented", props, "#jwt.expiration=2592000\n", nil},

		// ---- php.ini ----
		{"php.ini gc_maxlifetime", "php.ini", "[Session]\nsession.gc_maxlifetime = 86400\n", []lifeWant{{2, "idle", "24"}}},
		{"php.ini one hour", "php.ini", "session.gc_maxlifetime = 3600\n", nil},
		{"php.ini default 1440", "php.ini", "session.gc_maxlifetime = 1440\n", nil},
		{"php.ini commented", "php.ini", "; session.gc_maxlifetime = 86400\n", nil},

		// ---- Django, Flask ----
		{"django SESSION_COOKIE_AGE", "proj/settings.py", "SESSION_COOKIE_AGE = 1209600\n", []lifeWant{{1, "absolute", "336"}}},
		{"django product", "proj/settings.py", "SESSION_COOKIE_AGE = 60 * 60 * 24 * 7\n", []lifeWant{{1, "absolute", "168"}}},
		{"django 8h", "proj/settings.py", "SESSION_COOKIE_AGE = 28800\n", nil},
		{"django exactly 24h", "proj/settings.py", "SESSION_COOKIE_AGE = 86400\n", nil},
		{"django not in a settings module", "tools/build.py", "SESSION_COOKIE_AGE = 1209600\n", nil},
		{"django dev settings", "proj/settings/local.py", "SESSION_COOKIE_AGE = 1209600\n", nil},
		{"django commented", "proj/settings.py", "# SESSION_COOKIE_AGE = 1209600\n", nil},
		{"flask config timedelta", "app.py", "from datetime import timedelta\napp.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=31)\n", []lifeWant{{2, "absolute", "744"}}},
		{"flask config update", "app.py", "app.config.update(PERMANENT_SESSION_LIFETIME=timedelta(days=7, hours=2))\n", []lifeWant{{1, "absolute", "170"}}},
		{"flask int seconds", "config.py", "class Config:\n    PERMANENT_SESSION_LIFETIME = 604800\n", []lifeWant{{2, "absolute", "168"}}},
		{"flask 12h", "app.py", "app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=12)\n", nil},
		{"flask exactly 24h", "app.py", "app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)\n", nil},
		{"flask in a docstring", "app.py", "def f():\n    \"\"\"\n    PERMANENT_SESSION_LIFETIME = timedelta(days=31)\n    \"\"\"\n", nil},

		// ---- Express ----
		{"express-session maxAge", "app.js", "app.use(session({\n  secret: 's',\n  cookie: { maxAge: 1000 * 60 * 60 * 24 * 30 }\n}));\n", []lifeWant{{3, "absolute", "720"}}},
		{"cookie-session maxAge", "app.ts", "app.use(cookieSession({ name: 'sess', maxAge: 7 * 24 * 60 * 60 * 1000 }));\n", []lifeWant{{1, "absolute", "168"}}},
		{"express-session 8h", "app.js", "app.use(session({ secret: 's', cookie: { maxAge: 8 * 60 * 60 * 1000 } }));\n", nil},
		{"express-session exactly 24h", "app.js", "app.use(session({ secret: 's', cookie: { maxAge: 86400000 } }));\n", nil},
		{"maxAge outside a session options object", "app.js", "const x = { maxAge: 1000 * 60 * 60 * 24 * 30 };\n", nil},
		{"express-session commented", "app.js", "// app.use(session({ cookie: { maxAge: 1000 * 60 * 60 * 24 * 30 } }));\n", nil},

		// ---- Rails ----
		{"rails expire_after days", "config/initializers/session_store.rb", "Rails.application.config.session_store :cookie_store, key: '_app', expire_after: 14.days\n", []lifeWant{{1, "absolute", "336"}}},
		{"rails expire_after 2 hours", "config/initializers/session_store.rb", "config.session_store :cookie_store, expire_after: 2.hours\n", nil},
		{"rails expire_after 24 hours", "config/initializers/session_store.rb", "config.session_store :cookie_store, expire_after: 24.hours\n", nil},
		{"rails expire_after seconds", "config/initializers/session_store.rb", "config.session_store :cookie_store, expire_after: 1209600\n", []lifeWant{{1, "absolute", "336"}}},

		// ---- ASP.NET Core ----
		{"cookie auth ExpireTimeSpan absolute", "Startup.cs", "services.AddAuthentication().AddCookie(options =>\n{\n    options.ExpireTimeSpan = TimeSpan.FromDays(14);\n});\n", []lifeWant{{3, "absolute", "336"}}},
		{"cookie auth sliding is idle", "Startup.cs", "services.AddAuthentication().AddCookie(options =>\n{\n    options.ExpireTimeSpan = TimeSpan.FromHours(8);\n    options.SlidingExpiration = true;\n});\n", []lifeWant{{3, "idle", "8"}}},
		{"cookie auth 12h absolute is fine", "Startup.cs", "services.AddAuthentication().AddCookie(options =>\n{\n    options.ExpireTimeSpan = TimeSpan.FromHours(12);\n});\n", nil},
		{"sliding in another block does not count", "Startup.cs", "services.AddAuthentication().AddCookie(o =>\n{\n    o.ExpireTimeSpan = TimeSpan.FromDays(2);\n});\nservices.ConfigureApplicationCookie(o =>\n{\n    o.SlidingExpiration = true;\n});\n", []lifeWant{{3, "absolute", "48"}}},
		{"session IdleTimeout", "Startup.cs", "services.AddSession(options =>\n{\n    options.IdleTimeout = TimeSpan.FromHours(4);\n});\n", []lifeWant{{3, "idle", "4"}}},
		{"session IdleTimeout 30 minutes", "Startup.cs", "services.AddSession(options =>\n{\n    options.IdleTimeout = TimeSpan.FromMinutes(30);\n});\n", nil},

		// ---- PHP ----
		{"php ini_set gc_maxlifetime", "boot.php", "<?php\nini_set('session.gc_maxlifetime', 86400);\n", []lifeWant{{2, "idle", "24"}}},
		{"php ini_set one hour", "boot.php", "<?php\nini_set('session.gc_maxlifetime', 3600);\n", nil},
		{"laravel lifetime literal", "config/session.php", "<?php\nreturn [\n    'lifetime' => 480,\n];\n", []lifeWant{{3, "idle", "8"}}},
		{"laravel lifetime env default", "config/session.php", "<?php\nreturn [\n    'lifetime' => env('SESSION_LIFETIME', 120),\n];\n", []lifeWant{{3, "idle", "2"}}},
		{"laravel lifetime 60 minutes", "config/session.php", "<?php\nreturn [\n    'lifetime' => 60,\n];\n", nil},
		{"lifetime key outside config/session.php", "config/cache.php", "<?php\nreturn [\n    'lifetime' => 480,\n];\n", nil},

		// ---- Go ----
		{"gorilla Options MaxAge", "main.go", "import \"github.com/gorilla/sessions\"\nvar store = sessions.NewCookieStore(key)\nfunc init() {\n\tstore.Options = &sessions.Options{\n\t\tPath:   \"/\",\n\t\tMaxAge: 86400 * 30,\n\t}\n}\n", []lifeWant{{6, "absolute", "720"}}},
		{"gorilla Options.MaxAge", "main.go", "import \"github.com/gorilla/sessions\"\nfunc f(s *sessions.Session) {\n\ts.Options.MaxAge = 604800\n}\n", []lifeWant{{3, "absolute", "168"}}},
		{"gorilla 1 hour", "main.go", "import \"github.com/gorilla/sessions\"\nvar o = sessions.Options{MaxAge: 3600}\n", nil},
		{"cors Options MaxAge is not a session", "main.go", "import \"github.com/rs/cors\"\nvar c = cors.Options{MaxAge: 2592000}\n", nil},
		{"http.Cookie MaxAge is not gorilla", "main.go", "import \"net/http\"\nvar c = http.Cookie{MaxAge: 86400 * 30}\n", nil},
		{"scs Lifetime", "main.go", "import \"github.com/alexedwards/scs/v2\"\nfunc f() {\n\tsm := scs.New()\n\tsm.Lifetime = 72 * time.Hour\n}\n", []lifeWant{{4, "absolute", "72"}}},
		{"scs IdleTimeout", "main.go", "import \"github.com/alexedwards/scs/v2\"\nfunc f() {\n\tsm := scs.New()\n\tsm.IdleTimeout = 2 * time.Hour\n}\n", []lifeWant{{4, "idle", "2"}}},
		{"scs 24h lifetime", "main.go", "import \"github.com/alexedwards/scs/v2\"\nfunc f() {\n\tsm := scs.New()\n\tsm.Lifetime = 24 * time.Hour\n}\n", nil},
		{"Lifetime outside scs", "main.go", "func f() {\n\tc.Lifetime = 72 * time.Hour\n}\n", nil},

		// ---- named constants ----
		{"java Duration.ofDays", "Auth.java", "class Auth {\n  static final Duration SESSION_TTL = Duration.ofDays(30);\n}\n", []lifeWant{{2, "absolute", "720"}}},
		{"java ofHours 48", "Auth.java", "class Auth {\n  private static final Duration LOGIN_TIMEOUT = Duration.ofHours(48);\n}\n", []lifeWant{{2, "absolute", "48"}}},
		{"java ms name suffix", "Auth.java", "class Auth {\n  static final long TOKEN_EXPIRATION_MS = 7 * 24 * 60 * 60 * 1000L;\n}\n", []lifeWant{{2, "absolute", "168"}}},
		{"java days suffix", "Auth.java", "class Auth {\n  static final int SESSION_TTL_DAYS = 30;\n}\n", []lifeWant{{2, "absolute", "720"}}},
		{"java TimeUnit", "Auth.java", "class Auth {\n  static final long SESSION_MAX_AGE = TimeUnit.DAYS.toSeconds(7);\n}\n", []lifeWant{{2, "absolute", "168"}}},
		{"kotlin days extension", "Auth.kt", "const val X = 1\nval SESSION_LIFETIME = 30.days\n", []lifeWant{{2, "absolute", "720"}}},
		{"kotlin typed seconds", "Auth.kt", "const val AUTH_TOKEN_TTL_SECONDS: Long = 2592000\n", []lifeWant{{1, "absolute", "720"}}},
		{"js trailing 1000", "auth.js", "const SESSION_TTL = 30 * 24 * 60 * 60 * 1000;\n", []lifeWant{{1, "absolute", "720"}}},
		{"js Ms suffix camel", "auth.ts", "export const sessionTtlMs = 1000 * 60 * 60 * 72;\n", []lifeWant{{1, "absolute", "72"}}},
		{"js COOKIE_MAX_AGE trailing 1000", "auth.ts", "const COOKIE_MAX_AGE = 60 * 60 * 24 * 365 * 1000;\n", []lifeWant{{1, "absolute", "8760"}}},
		{"python timedelta", "auth.py", "SESSION_LIFETIME = timedelta(days=14)\n", []lifeWant{{1, "absolute", "336"}}},
		{"python seconds name", "auth.py", "LOGIN_TOKEN_EXPIRY_SECONDS = 60 * 60 * 24 * 7\n", []lifeWant{{1, "absolute", "168"}}},
		{"python MAX_AGE is seconds", "auth.py", "SESSION_COOKIE_MAX_AGE = 1209600\n", []lifeWant{{1, "absolute", "336"}}},
		{"python annotated", "auth.py", "SESSION_TTL_DAYS: int = 90\n", []lifeWant{{1, "absolute", "2160"}}},
		{"go time.Hour", "auth.go", "package auth\n\nconst SessionTTL = 30 * 24 * time.Hour\n", []lifeWant{{3, "absolute", "720"}}},
		{"go short var", "auth.go", "package auth\n\nfunc f() {\n\tloginTimeout := 48 * time.Hour\n\t_ = loginTimeout\n}\n", []lifeWant{{4, "absolute", "48"}}},
		{"go const block", "auth.go", "package auth\n\nconst (\n\tSessionDurationHours = 100\n)\n", []lifeWant{{4, "absolute", "100"}}},
		{"csharp TimeSpan", "Auth.cs", "class A {\n  static readonly TimeSpan SessionLifetime = TimeSpan.FromDays(10);\n}\n", []lifeWant{{2, "absolute", "240"}}},
		{"php const", "auth.php", "<?php\nclass A {\n  const SESSION_TTL_DAYS = 30;\n}\n", []lifeWant{{3, "absolute", "720"}}},
		{"php define", "auth.php", "<?php\ndefine('AUTH_TOKEN_LIFETIME_HOURS', 72);\n", []lifeWant{{2, "absolute", "72"}}},
		{"ruby days", "auth.rb", "SESSION_TTL = 30.days\n", []lifeWant{{1, "absolute", "720"}}},
		{"ruby weeks", "auth.rb", "SESSION_DURATION = 2.weeks\n", []lifeWant{{1, "absolute", "336"}}},
		{"constant 8 hours", "auth.py", "SESSION_TTL = timedelta(hours=8)\n", nil},
		{"constant exactly 24 hours", "auth.py", "SESSION_TTL = timedelta(hours=24)\n", nil},
		{"constant 1 day via days suffix", "auth.py", "SESSION_TTL_DAYS = 1\n", nil},
		{"refresh token ttl", "auth.py", "REFRESH_TOKEN_TTL_DAYS = 30\n", nil},
		{"refresh token camel", "Auth.java", "class A { static final Duration refreshTokenTtl = Duration.ofDays(30); }\n", nil},
		{"remember me", "auth.py", "REMEMBER_ME_DAYS = 30\n", nil},
		{"remember me cookie", "auth.js", "const REMEMBER_ME_COOKIE_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;\n", nil},
		{"invite ttl", "auth.py", "INVITE_TTL_DAYS = 7\n", nil},
		{"invite token ttl", "auth.py", "INVITE_TOKEN_TTL_DAYS = 7\n", nil},
		{"password reset ttl", "auth.py", "PASSWORD_RESET_TTL_HOURS = 48\n", nil},
		{"email verification", "auth.py", "EMAIL_VERIFICATION_TOKEN_TTL_HOURS = 72\n", nil},
		{"otp", "auth.py", "LOGIN_OTP_TTL_MINUTES = 5000\n", nil},
		{"api key lifetime", "auth.py", "AUTH_API_KEY_LIFETIME_DAYS = 365\n", nil},
		{"cache ttl", "auth.py", "AUTH_CACHE_TTL_SECONDS = 604800\n", nil},
		{"rate window", "auth.py", "LOGIN_RATE_WINDOW_SECONDS = 604800\n", nil},
		{"lockout", "auth.py", "LOGIN_LOCKOUT_MINUTES = 5000\n", nil},
		{"csrf token", "auth.py", "CSRF_TOKEN_TTL_HOURS = 100\n", nil},
		{"auth state", "auth.py", "AUTH_STATE_TTL_DAYS = 10\n", nil},
		{"topic word with no duration word", "auth.go", "package auth\n\nconst TokenBucketRefill = 48 * time.Hour\n", nil},
		{"unit unknown, bare number", "auth.py", "SESSION_TIMEOUT = 30\n", nil},
		{"unit unknown, product", "auth.py", "SESSION_TIMEOUT = 60 * 60 * 24 * 30\n", nil},
		{"unit unknown, large bare number", "auth.js", "const SESSION_TTL = 2592000;\n", nil},
		{"name without a topic word", "auth.py", "CACHE_WARM_DAYS = 90\nRETENTION_DAYS = 90\n", nil},
		{"AUTHOR is not AUTH", "auth.py", "AUTHOR_BIO_MAX_DAYS = 90\n", nil},
		{"constant in a comment", "auth.py", "# SESSION_TTL_DAYS = 30\n", nil},
		{"constant in a string", "auth.py", "doc = \"SESSION_TTL_DAYS = 30\"\n", nil},
		{"constant in a test file", "auth_test.py", "SESSION_TTL_DAYS = 30\n", nil},
		{"constant in a fixtures dir", "fixtures/auth.py", "SESSION_TTL_DAYS = 30\n", nil},
		{"constant in a spec file", "auth.spec.ts", "const SESSION_TTL_DAYS = 30;\n", nil},
		{"constant in vendored code", "vendor/lib/auth.go", "package lib\n\nconst SessionTTL = 30 * 24 * time.Hour\n", nil},
		{"comparison is not an assignment", "auth.py", "if SESSION_TTL_DAYS == 30:\n    pass\n", nil},

		// ---- session cookies ----
		{"python set_cookie session", "views.py", "def f(resp):\n    resp.set_cookie('sessionid', sid, max_age=60 * 60 * 24 * 30)\n", []lifeWant{{2, "absolute", "720"}}},
		{"python set_cookie key=", "views.py", "def f(resp):\n    resp.set_cookie(key=\"auth_token\", value=t, httponly=True, max_age=604800)\n", []lifeWant{{2, "absolute", "168"}}},
		{"python set_cookie other cookie", "views.py", "def f(resp):\n    resp.set_cookie('theme', 'dark', max_age=31536000)\n", nil},
		{"python set_cookie session 1h", "views.py", "def f(resp):\n    resp.set_cookie('session', sid, max_age=3600)\n", nil},
		{"python set_cookie remember", "views.py", "def f(resp):\n    resp.set_cookie('remember_token', t, max_age=2592000)\n", nil},
		{"python set_cookie does not reach the next call", "views.py", "def f(resp):\n    resp.set_cookie('session', sid)\n    other(max_age=2592000)\n", nil},
		{"express res.cookie jwt", "api.js", "res.cookie('jwt', token, { httpOnly: true, maxAge: 7 * 24 * 60 * 60 * 1000 });\n", []lifeWant{{1, "absolute", "168"}}},
		{"express res.cookie other cookie", "api.js", "res.cookie('theme', 'dark', { maxAge: 7 * 24 * 60 * 60 * 1000 });\n", nil},
		{"express res.cookie sid 1h", "api.js", "res.cookie('sid', id, { maxAge: 3600000 });\n", nil},
	}
}

func lifetimeGot(path, src string) []lifeWant {
	var got []lifeWant
	for _, f := range scanSessionLifetime(path, []byte(src)) {
		if f.RuleID != RuleSessionLifetime {
			continue
		}
		got = append(got, lifeWant{f.Location.StartLine, f.Metadata["kind"], f.Metadata["hours"]})
	}
	return got
}

func TestSessionLifetime(t *testing.T) {
	for _, c := range lifetimeCases() {
		got := lifetimeGot(c.path, c.src)
		if len(got) != len(c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: got %v, want %v", c.name, got, c.want)
				break
			}
		}
	}
}

func TestSessionLifetimeMetadata(t *testing.T) {
	fs := scanSessionLifetime("src/main/resources/application.yml", []byte("server:\n  servlet:\n    session:\n      timeout: 12h\n"))
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1", len(fs))
	}
	f := fs[0]
	for k, want := range map[string]string{"cwe": "CWE-613", "format": "yaml", "kind": "idle", "configured": "12h", "hours": "12"} {
		if f.Metadata[k] != want {
			t.Errorf("metadata %s = %q, want %q", k, f.Metadata[k], want)
		}
	}
	if f.Severity != "low" || f.Confidence != "medium" {
		t.Errorf("severity/confidence = %s/%s, want low/medium", f.Severity, f.Confidence)
	}
	code := scanSessionLifetime("a.py", []byte("SESSION_TTL = timedelta(days=14)\n"))
	if len(code) != 1 || code[0].Metadata["language"] != "python" || code[0].Metadata["configured"] != "timedelta(days=14)" {
		t.Errorf("code finding metadata = %v", code)
	}
}

func TestSessionLifetimeMinified(t *testing.T) {
	long := "const SESSION_TTL_DAYS = 30;" + strings.Repeat(" ", 1100) + "\n"
	if got := lifetimeGot("auth.js", long); len(got) != 0 {
		t.Errorf("minified file reported: %v", got)
	}
}

func TestSessionLifetimeRegistered(t *testing.T) {
	r, ok := NewAnalyzer().Rules().ByID(RuleSessionLifetime)
	if !ok {
		t.Fatal("APPCFG-014 is not registered")
	}
	if r.Metadata["cwe"] != "CWE-613" || r.Remediation == "" || len(r.References) < 3 {
		t.Errorf("rule = %+v", r)
	}
}

// The analyzer's own entry point reads the files: YAML, properties, php.ini
// and source files reach it, and the findings are the ones scanSessionLifetime
// returns.
func TestSessionLifetimeReachesFiles(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"src/main/resources/application.yml":        "server:\n  servlet:\n    session:\n      timeout: 12h\n",
		"src/main/resources/application.properties": "jwt.expiration=2592000\n",
		"php.ini":                    "session.gc_maxlifetime = 86400\n",
		"proj/settings.py":           "SESSION_COOKIE_AGE = 1209600\n",
		"auth/Auth.java":             "class A {\n  static final Duration SESSION_TTL = Duration.ofDays(30);\n}\n",
		"src/test/resources/app.yml": "server:\n  servlet:\n    session:\n      timeout: 12h\n",
	}
	var arts []discovery.Artifact
	for p, c := range files {
		abs := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
		arts = append(arts, discovery.Artifact{Path: p, AbsPath: abs})
	}
	fs, err := NewAnalyzer().ScanArtifacts(context.Background(), arts)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range fs.Findings() {
		if f.RuleID == RuleSessionLifetime {
			got[f.Location.FilePath]++
		}
	}
	for _, p := range []string{"src/main/resources/application.yml", "src/main/resources/application.properties", "php.ini", "proj/settings.py", "auth/Auth.java"} {
		if got[p] != 1 {
			t.Errorf("%s: %d findings, want 1 (all: %v)", p, got[p], got)
		}
	}
	if got["src/test/resources/app.yml"] != 0 {
		t.Errorf("test resource reported: %v", got)
	}
}
