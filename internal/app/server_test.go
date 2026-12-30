package app

import (
	"net/http"
	"os"
	"path/filepath"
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

func TestRequiresHTTPS(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b := e.browser()
	b.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	h := map[string]string{"X-Forwarded-Proto": "http"}
	code, _, got := b.do("GET", "//evil.example/x?y=1", nil, h)
	if want := "https://" + strings.TrimPrefix(e.ts.URL, "https://") + "//evil.example/x?y=1"; code != 308 || got.Get("Location") != want {
		t.Errorf("%d %s", code, got.Get("Location"))
	}
	if code, _, got := b.do("GET", "/", nil, h); code != 308 || !strings.HasPrefix(got.Get("Location"), e.ts.URL) {
		t.Errorf("%d %s", code, got.Get("Location"))
	}
	b.want(403, "POST", "/api/login", strings.NewReader(`{"password":"`+testPassword+`"}`), h)
	b.want(200, "GET", "/", nil, map[string]string{"X-Forwarded-Proto": "https"})
}

// from makes requests look as if they came through the trusted proxy.
func (b *browser) from(ip string) *browser {
	b.c.Transport = addHeader{b.c.Transport, ip}
	return b
}

type addHeader struct {
	next http.RoundTripper
	ip   string
}

func (a addHeader) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", a.ip)
	return a.next.RoundTrip(r)
}

var behindProxy = map[string]string{
	"DROPSLOT_TRUSTED_PROXY": "127.0.0.1", "DROPSLOT_CLIENT_IP_HEADER": "X-Forwarded-For", "DROPSLOT_MAX_UPLOADS": "4",
}

func TestOneClientCannotBlockOthers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, behindProxy)
	victim, greedy := e.browser().from("203.0.113.1"), e.browser().from("203.0.113.2")
	if victim.tryLogin(testPassword) != 200 || greedy.tryLogin(testPassword) != 200 {
		t.Fatal("login")
	}
	for i, want := range []int{201, 201, 429} {
		if code, _ := greedy.begin("paperless", "a", 1); code != want {
			t.Errorf("upload %d: %d", i, code)
		}
	}
	code, id := victim.begin("paperless", "a", 1)
	if code != 201 {
		t.Fatalf("other client: %d", code)
	}

	for range chunksPerIP { // slow pieces
		if !e.srv.chunks.take("203.0.113.2") {
			t.Fatal("no slot")
		}
	}
	if e.srv.chunks.take("203.0.113.2") {
		t.Error("client got too many slots")
	}
	if code := victim.chunk(id, 0, []byte("x"), hexSum([]byte("x"))); code != 204 {
		t.Errorf("other client's piece: %d", code)
	}
	for range chunksPerIP {
		e.srv.chunks.release("203.0.113.2")
	}
	if len(e.srv.chunks.used) != 0 || e.srv.chunks.total != 0 {
		t.Error("slots leak")
	}

	// Logging in again and again ends only the client's own sessions.
	s := e.srv.sessions
	for range maxSessions + 1 {
		s.create("203.0.113.2")
	}
	if len(s.byHash) != sessionsPerClient+1 {
		t.Errorf("%d sessions", len(s.byHash))
	}
	victim.want(200, "GET", "/api/uploads/"+id, nil, nil)
}

func TestLogoutAndBadPiecesFreeSpace(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b := e.loggedIn()
	_, id := b.begin("paperless", "a", 10)
	path := filepath.Join(e.cfg.DataDir, "partial", id)
	b.want(204, "POST", "/api/logout", nil, nil)
	if _, err := os.Stat(path); err == nil {
		t.Error("upload kept after logout")
	}

	b = e.loggedIn()
	_, id = b.begin("paperless", "a", 10)
	for range 4 { // bad pieces don't keep an upload alive
		e.advance(e.cfg.PartialTimeout / 4)
		if code := b.chunk(id, 0, []byte("wrong"), ""); code != 422 {
			t.Fatalf("bad piece: %d", code)
		}
	}
	e.srv.store.cleanup()
	b.want(404, "GET", "/api/uploads/"+id, nil, nil)
}
