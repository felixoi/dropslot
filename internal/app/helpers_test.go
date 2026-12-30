package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testPassword = "correct horse battery"
	tokenA       = "token-for-paperless"
	tokenB       = "token-for-cloud"
)

var testHash = func() string {
	h, err := hashPassword(testPassword)
	if err != nil {
		panic(err)
	}
	return h
}()

func hexSum(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

type env struct {
	t   *testing.T
	cfg *config
	srv *server
	ts  *httptest.Server
	mu  sync.Mutex
	at  time.Time
}

func (e *env) now() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.at }
func (e *env) advance(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.at = e.at.Add(d)
}

func newEnv(t *testing.T, extra map[string]string) *env {
	t.Helper()
	vars := map[string]string{
		"DROPSLOT_DATA_DIR":               t.TempDir(),
		"DROPSLOT_PASSWORD_HASH":          testHash,
		"DROPSLOT_DESTINATIONS":           "paperless=Paperless,my-cloud=My Cloud",
		"DROPSLOT_TOKEN_SHA256_PAPERLESS": hexSum([]byte(tokenA)),
		"DROPSLOT_TOKEN_SHA256_MY_CLOUD":  hexSum([]byte(tokenB)),
		"DROPSLOT_CHUNK_SIZE":             "1KiB",
		"DROPSLOT_MIN_FREE_SPACE":         "0",
	}
	for k, v := range extra {
		vars[k] = v
	}
	cfg, err := loadConfig(func(k string) string { return vars[k] })
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, cfg: cfg, at: time.Now()}
	e.start()
	return e
}

func (e *env) start() {
	st, err := openStore(e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	st.now = e.now
	users, err := openDirectory(e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	e.srv = newServer(e.cfg, st, users)
	e.srv.guesses.now, e.srv.nets.now, e.srv.guessed.now, e.srv.sessions.now = e.now, e.now, e.now, e.now
	e.ts = httptest.NewTLSServer(e.srv.handler())
	e.t.Cleanup(func() { e.ts.Close(); st.finalizers.Wait() })
}

// browser is a client with cookies, like the web page.
type browser struct {
	*env
	c    *http.Client
	csrf string
}

func (e *env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{env: e, c: &http.Client{Transport: e.ts.Client().Transport, Jar: jar}}
}

func (b *browser) do(method, path string, body io.Reader, h map[string]string) (int, []byte, http.Header) {
	b.t.Helper()
	req, err := http.NewRequest(method, b.ts.URL+path, body)
	if err != nil {
		b.t.Fatal(err)
	}
	if b.csrf != "" {
		req.Header.Set("X-CSRF-Token", b.csrf)
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return res.StatusCode, out, res.Header
}

func (b *browser) want(code int, method, path string, body io.Reader, h map[string]string) []byte {
	b.t.Helper()
	got, out, _ := b.do(method, path, body, h)
	if got != code {
		b.t.Fatalf("%s %s: got %d, want %d: %s", method, path, got, code, out)
	}
	return out
}

func (b *browser) tryLogin(password string) int {
	in, _ := json.Marshal(map[string]string{"password": password})
	code, out, _ := b.do("POST", "/api/login", bytes.NewReader(in), nil)
	if code == 200 {
		var s struct{ Csrf string }
		json.Unmarshal(out, &s)
		b.csrf = s.Csrf
	}
	return code
}

func (e *env) loggedIn() *browser {
	b := e.browser()
	if code := b.tryLogin(testPassword); code != 200 {
		e.t.Fatalf("login: %d", code)
	}
	return b
}

func (b *browser) begin(dest, name string, size int64) (int, string) {
	in, _ := json.Marshal(map[string]any{"destination": dest, "name": name, "size": size})
	code, out, _ := b.do("POST", "/api/uploads", bytes.NewReader(in), nil)
	var u struct{ ID string }
	json.Unmarshal(out, &u)
	return code, u.ID
}

func (b *browser) chunk(id string, n int, data []byte, sum string) int {
	code, _, _ := b.do("PUT", fmt.Sprintf("/api/uploads/%s/chunks/%d", id, n), bytes.NewReader(data), map[string]string{"X-Chunk-SHA256": sum})
	return code
}

func (b *browser) piece(data []byte, n int) []byte {
	size := int(b.cfg.ChunkSize)
	return data[n*size : min((n+1)*size, len(data))]
}

func (b *browser) finish(id string) {
	b.t.Helper()
	b.want(200, "POST", "/api/uploads/"+id+"/finish", nil, nil)
	b.srv.store.finalizers.Wait()
	if out := b.want(200, "GET", "/api/uploads/"+id, nil, nil); !strings.Contains(string(out), `"done"`) {
		b.t.Fatalf("state: %s", out)
	}
}

func (b *browser) upload(dest, name string, data []byte) string {
	b.t.Helper()
	code, id := b.begin(dest, name, int64(len(data)))
	if code != 201 {
		b.t.Fatalf("begin: %d", code)
	}
	for n := 0; n*int(b.cfg.ChunkSize) < len(data); n++ {
		p := b.piece(data, n)
		if code := b.chunk(id, n, p, hexSum(p)); code != 204 {
			b.t.Fatalf("chunk %d: %d", n, code)
		}
	}
	b.finish(id)
	return id
}

func bearer(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func (e *env) listed(token string) []storedFile {
	e.t.Helper()
	var l struct{ Files []storedFile }
	if err := json.Unmarshal(e.browser().want(200, "GET", "/fetch/v1/files", nil, bearer(token)), &l); err != nil {
		e.t.Fatal(err)
	}
	return l.Files
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{1}).Read(b)
	return b
}
