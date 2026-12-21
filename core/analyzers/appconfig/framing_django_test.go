package appconfig

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A Django settings module that serves sessions but leaves
// XFrameOptionsMiddleware out of MIDDLEWARE sends no X-Frame-Options header,
// so any site can frame its pages.
func TestDjangoFramingMiddlewareMissing(t *testing.T) {
	const mw = "MIDDLEWARE = [\n    'django.contrib.sessions.middleware.SessionMiddleware',\n"
	for _, c := range []struct {
		name, path, src string
		want            []int
	}{
		{"middleware commented out", "proj/settings.py", mw + "    # 'django.middleware.clickjacking.XFrameOptionsMiddleware',\n]\n", []int{3}},
		{"middleware never listed", "proj/settings.py", mw + "    'django.middleware.common.CommonMiddleware',\n]\n", []int{1}},
		{"old MIDDLEWARE_CLASSES tuple", "proj/settings.py", "MIDDLEWARE_CLASSES = (\n    'django.contrib.sessions.middleware.SessionMiddleware',\n)\n", []int{1}},
		{"CSP middleware without frame-ancestors", "proj/settings.py", mw + "    'csp.middleware.CSPMiddleware',\n]\nCSP_DEFAULT_SRC = (\"'self'\",)\n", []int{1}},
		{"frame-ancestors only in a comment", "proj/settings.py", mw + "]\n# TODO: CSP_FRAME_ANCESTORS\n", []int{1}},
		// Not reported.
		{"middleware kept", "proj/settings.py", mw + "    'django.middleware.clickjacking.XFrameOptionsMiddleware',\n]\n", nil},
		{"no sessions, an API", "proj/settings.py", "MIDDLEWARE = [\n    'django.middleware.common.CommonMiddleware',\n]\n", nil},
		{"local settings are not deployed", "proj/settings_local.py", mw + "]\n", nil},
		{"not a settings module", "proj/middleware_list.py", mw + "]\n", nil},
		{"django-csp frame-ancestors", "proj/settings.py", mw + "    'csp.middleware.CSPMiddleware',\n]\nCSP_FRAME_ANCESTORS = (\"'none'\",)\n", nil},
		{"django-csp 4 dict policy", "proj/settings.py", mw + "    'csp.middleware.CSPMiddleware',\n]\nCONTENT_SECURITY_POLICY = {'DIRECTIVES': {'frame-ancestors': [NONE]}}\n", nil},
		{"own header middleware", "proj/settings.py", mw + "    'core.middleware.SecurityHeadersMiddleware',\n]\n", nil},
		{"own framing middleware", "proj/settings.py", mw + "    'core.middleware.NoFrameMiddleware',\n]\n", nil},
	} {
		var got []int
		for _, f := range ScanFile(c.path, lexctx.LangPython, []byte(c.src)) {
			if f.RuleID == RuleFramingOff {
				got = append(got, f.Location.StartLine)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}
