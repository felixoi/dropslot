package app

import (
	"strings"
	"testing"
)

func TestHeaders(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	id := e.loggedIn().upload("paperless", "x.html", []byte("<script>alert(1)</script>"))
	for path, h := range map[string]map[string]string{"/": nil, "/fetch/v1/files/" + id: bearer(tokenA)} {
		code, _, got := e.browser().do("GET", path, nil, h)
		csp := got.Get("Content-Security-Policy")
		if code != 200 || !strings.HasPrefix(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") ||
			got.Get("X-Content-Type-Options") != "nosniff" || got.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %v", path, code, got)
		}
		if h != nil && (got.Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(got.Get("Content-Disposition"), "attachment")) {
			t.Errorf("download could be rendered: %v", got)
		}
	}
}
