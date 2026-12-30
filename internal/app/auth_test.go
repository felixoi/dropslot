package app

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPasswordLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b := e.browser()
	for i := range guessesPerIP {
		if code := b.tryLogin("wrong"); code != 401 {
			t.Fatalf("guess %d: %d", i, code)
		}
	}
	if code := b.tryLogin(testPassword); code != 429 {
		t.Fatalf("limit not applied: %d", code)
	}
	e.advance(guessWindow)
	if code := b.tryLogin(testPassword); code != 200 {
		t.Fatalf("limit not lifted: %d", code)
	}
	for range guessesPerIP * 2 { // right passwords don't use up guesses
		if code := b.tryLogin(testPassword); code != 200 {
			t.Fatalf("login: %d", code)
		}
	}
}

func TestParallelGuessesCountOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			code := e.browser().tryLogin("wrong")
			mu.Lock()
			codes[code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if codes[401] != guessesPerIP || codes[429] != 20-guessesPerIP {
		t.Fatalf("%v", codes)
	}
}

func TestOverallGuessLimit(t *testing.T) {
	t.Parallel()
	now := time.Now()
	l := &limiter{window: guessWindow, each: guessesPerIP, overall: guessesOverall, now: func() time.Time { return now }}
	for i := range guessesOverall {
		if undo, _ := l.begin(fmt.Sprint("client", i)); undo == nil {
			t.Fatalf("blocked at %d", i)
		}
	}
	if undo, wait := l.begin("new client"); undo != nil || wait <= 0 {
		t.Fatal("overall limit not applied")
	}
	now = now.Add(guessWindow)
	if undo, _ := l.begin("new client"); undo == nil || len(l.attempts) != 1 {
		t.Fatal("old guesses not forgotten")
	}
}

func TestClientIP(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ proxy, peer, header, want string }{
		{"10.0.0.2", "10.0.0.2:1", "203.0.113.9", "203.0.113.9"},
		{"10.0.0.2", "10.0.0.3:1", "203.0.113.9", "10.0.0.3"}, // not the proxy: header ignored
		{"10.0.0.0/24", "10.0.0.3:1", "203.0.113.9", "203.0.113.9"},
		{"10.0.0.2", "10.0.0.2:1", "1.1.1.1, 203.0.113.9", "203.0.113.9"}, // first part is forgeable
		{"10.0.0.2", "10.0.0.2:1", "nonsense", "10.0.0.2"},
		{"10.0.0.2", "10.0.0.2:1", "2001:db8:1:2:3::4", "2001:db8:1:2::/64"},
		{"tunnel", "10.0.0.2:1", "203.0.113.9", "203.0.113.9"},
		{"tunnel", "10.0.0.3:1", "203.0.113.9", "10.0.0.3"},
	} {
		ip := newClientIP(c.proxy, "CF-Connecting-IP")
		ip.lookup = func(context.Context, string) ([]string, error) { return []string{"10.0.0.2"}, nil }
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		r.Header.Set("CF-Connecting-IP", c.header)
		if got := ip.of(r); got != c.want {
			t.Errorf("%+v: got %s", c, got)
		}
	}
}

func TestPasswordReadsNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b := e.loggedIn()
	id := b.upload("paperless", "private-name.pdf", []byte("private content"))
	for _, m := range []string{"GET", "DELETE"} {
		b.want(401, m, "/fetch/v1/files/"+id, nil, nil)
	}
	b.want(401, "GET", "/fetch/v1/files", nil, nil)
	b.want(401, "GET", "/fetch/v1/files", nil, bearer(testPassword))
	b.want(405, "DELETE", "/api/uploads/"+id, nil, nil)
	b.want(405, "GET", "/api/uploads", nil, nil)
	b.want(405, "GET", "/api/uploads/"+id+"/chunks/0", nil, nil)
	for _, path := range []string{"/api/info", "/api/uploads/" + id} {
		if out := string(b.want(200, "GET", path, nil, nil)); strings.Contains(out, "private") || strings.Contains(out, "sha256") {
			t.Errorf("%s reveals data: %s", path, out)
		}
	}
	// A finished file can't be changed through its upload ID.
	data := []byte("replaced content")[:15]
	b.chunk(id, 0, data, hexSum(data))
	if e.listed(tokenA)[0].SHA256 != hexSum([]byte("private content")) {
		t.Error("file changed")
	}
	if got := e.browser().want(200, "GET", "/fetch/v1/files/"+id, nil, bearer(tokenA)); string(got) != "private content" {
		t.Error("content changed")
	}
	// Another login doesn't see the upload at all.
	e.loggedIn().want(404, "GET", "/api/uploads/"+id, nil, nil)
}

func TestTokensAreSeparate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b := e.loggedIn()
	id := b.upload("paperless", "a.pdf", []byte("a"))
	b.upload("my-cloud", "b.bin", []byte("b"))
	if f := e.listed(tokenB); len(f) != 1 || f[0].Name != "b.bin" {
		t.Fatalf("%+v", f)
	}
	e.browser().want(404, "GET", "/fetch/v1/files/"+id, nil, bearer(tokenB))
	e.browser().want(404, "DELETE", "/fetch/v1/files/"+id, nil, bearer(tokenB))
	if len(e.listed(tokenA)) != 1 {
		t.Fatal("deleted with the wrong token")
	}
	e.browser().want(401, "GET", "/fetch/v1/files", nil, bearer("wrong"))
	e.browser().want(401, "GET", "/fetch/v1/files", nil, bearer(""))
	e.browser().want(401, "POST", "/api/uploads", strings.NewReader("{}"), bearer(tokenA))
}

func TestSessionAndCSRF(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b := e.browser()
	in := `{"password":"` + testPassword + `"}`
	_, _, h := b.do("POST", "/api/login", strings.NewReader(in), nil)
	c := h.Get("Set-Cookie")
	for _, attr := range []string{"__Host-dropslot=", "Path=/", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(c, attr) {
			t.Errorf("cookie lacks %s", attr)
		}
	}
	body := `{"destination":"paperless","name":"a","size":1}`
	b.want(403, "POST", "/api/uploads", strings.NewReader(body), nil) // cookie, no CSRF token
	b = e.loggedIn()
	b.want(403, "POST", "/api/uploads", strings.NewReader(body), map[string]string{"Sec-Fetch-Site": "cross-site"})
	b.want(403, "POST", "/api/login", strings.NewReader(in), map[string]string{"Origin": "https://evil.example"})
	b.want(201, "POST", "/api/uploads", strings.NewReader(body), nil)

	e.advance(e.cfg.SessionIdle)
	b.want(401, "POST", "/api/uploads", strings.NewReader(body), nil)
	b = e.loggedIn()
	for range int(e.cfg.SessionMax/(20*time.Minute)) - 1 {
		e.advance(20 * time.Minute)
		b.want(201, "POST", "/api/uploads", strings.NewReader(`{"destination":"paperless","name":"a","size":0}`), nil)
		e.srv.store.cleanup()
	}
	e.advance(20 * time.Minute)
	b.want(401, "POST", "/api/uploads", strings.NewReader(body), nil) // absolute limit
	b = e.loggedIn()
	b.want(204, "POST", "/api/logout", nil, nil)
	b.want(401, "POST", "/api/uploads", strings.NewReader(body), nil)
}

func TestProxyLookupIsShared(t *testing.T) {
	t.Parallel()
	ip := newClientIP("tunnel", "CF-Connecting-IP")
	fail := false
	ip.lookup = func(ctx context.Context, _ string) ([]string, error) {
		if fail || ctx.Err() != nil {
			return nil, errors.New("lookup failed")
		}
		return []string{"10.0.0.2"}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the visitor is already gone
	r := httptest.NewRequest("GET", "/", nil).WithContext(ctx)
	r.RemoteAddr = "10.0.0.2:1"
	r.Header.Set("CF-Connecting-IP", "203.0.113.9")
	if got := ip.of(r); got != "203.0.113.9" {
		t.Errorf("cancelled request: %s", got)
	}
	fail, ip.at = true, time.Time{}
	if got := ip.of(r); got != "203.0.113.9" {
		t.Errorf("failed lookup replaced the good one: %s", got)
	}
}
