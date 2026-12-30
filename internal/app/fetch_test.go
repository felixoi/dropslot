package app

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func (e *env) fetcher(token string, key hpke.PrivateKey) *fetcher {
	c := *e.ts.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &fetcher{base: e.ts.URL, token: token, dir: e.t.TempDir(), key: key, client: &c, stall: 10 * time.Second}
}

func (b *browser) uploadSealed(public, name string, data []byte) string {
	b.t.Helper()
	piece := b.cfg.ChunkSize - sealOverhead
	envelope, content := seal(b.t, public, sealedMeta{name, int64(len(data)), piece}, data)
	in, _ := json.Marshal(map[string]any{"destination": "paperless", "envelope": envelope, "size": len(content)})
	var u struct{ ID string }
	json.Unmarshal(b.want(201, "POST", "/api/uploads", bytes.NewReader(in), nil), &u)
	for n := 0; n*int(b.cfg.ChunkSize) < len(content); n++ {
		p := b.piece(content, n)
		if code := b.chunk(u.ID, n, p, hexSum(p)); code != 204 {
			b.t.Fatalf("chunk %d: %d", n, code)
		}
	}
	b.finish(u.ID)
	return u.ID
}

func contents(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		out[e.Name()] = string(b)
	}
	return out
}

func TestFetchEncrypted(t *testing.T) {
	t.Parallel()
	key, public := newTestKey(t)
	e := newEnv(t, map[string]string{"DROPSLOT_PUBLIC_KEY_PAPERLESS": public})
	b := e.loggedIn()
	data := randomBytes(10_000)
	b.uploadSealed(public, "secret-name.pdf", data)
	b.uploadSealed(public, "secret-name.pdf", []byte("second"))
	b.uploadSealed(public, "../../etc/evil", nil)
	b.upload("my-cloud", "other.bin", []byte("not for this token"))

	// Neither name nor content is on the server.
	filepath.WalkDir(e.cfg.DataDir, func(p string, d os.DirEntry, _ error) error {
		if raw, _ := os.ReadFile(p); bytes.Contains(raw, []byte("secret-name")) || bytes.Contains(raw, data[:32]) {
			t.Errorf("plain data in %s", p)
		}
		return nil
	})

	f := e.fetcher(tokenA, key)
	os.WriteFile(filepath.Join(f.dir, tempPrefix+"old.part"), []byte("left by a crash"), 0o600)
	if err := f.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := contents(t, f.dir)
	same := got["secret-name.pdf"] == string(data) && got["secret-name (2).pdf"] == "second" ||
		got["secret-name (2).pdf"] == string(data) && got["secret-name.pdf"] == "second" // same second: order by ID
	if _, ok := got["evil"]; len(got) != 3 || !ok || !same {
		t.Fatalf("wrong files: %d", len(got))
	}
	if len(e.listed(tokenA)) != 0 || len(e.listed(tokenB)) != 1 {
		t.Fatal("wrong files deleted on the server")
	}
}

func TestFetchPlain(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.loggedIn().upload("paperless", "a.txt", []byte("hello"))
	f := e.fetcher(tokenA, nil)
	os.WriteFile(filepath.Join(f.dir, "a.txt"), []byte("mine"), 0o600)
	if err := f.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := contents(t, f.dir); got["a.txt"] != "mine" || got["a (2).txt"] != "hello" || len(got) != 2 {
		t.Fatalf("%v", got)
	}
}

// Whatever can't be verified stays on the server and leaves nothing behind.
func TestFetchRefuses(t *testing.T) {
	t.Parallel()
	key, public := newTestKey(t)
	other, _ := newTestKey(t)
	check := func(e *env, k hpke.PrivateKey) {
		t.Helper()
		f := e.fetcher(tokenA, k)
		if err := f.run(context.Background()); err == nil {
			t.Error("no error")
		}
		if got := contents(t, f.dir); len(got) != 0 {
			t.Errorf("left behind: %v", got)
		}
		if len(e.listed(tokenA)) != 1 {
			t.Error("deleted on the server")
		}
	}
	plain := newEnv(t, nil)
	plain.loggedIn().upload("paperless", "a", []byte("not encrypted"))
	check(plain, key)

	e := newEnv(t, map[string]string{"DROPSLOT_PUBLIC_KEY_PAPERLESS": public})
	id := e.loggedIn().uploadSealed(public, "a", []byte("content"))
	check(e, other)
	check(e, nil)
	os.WriteFile(e.srv.store.bin(id), randomBytes(7+sealOverhead), 0o600) // damaged on the server's disk
	check(e, key)

	id = plain.listed(tokenA)[0].ID
	os.WriteFile(plain.srv.store.bin(id), []byte("NOT ENCRYPTED"), 0o600)
	check(plain, nil)
}

func TestFetchHostileServer(t *testing.T) {
	t.Parallel()
	var hits []string
	reply := ""
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.Method+" "+r.URL.Path)
		if reply == "redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		fmt.Fprint(w, reply)
	}))
	defer ts.Close()
	dir := t.TempDir()
	vars := map[string]string{"DROPSLOT_URL": ts.URL + "/", "DROPSLOT_TOKEN": "t", "DROPSLOT_OUTPUT_DIR": dir}
	f, err := newFetcher(func(k string) string { return vars[k] })
	if err != nil {
		t.Fatal(err)
	}
	for _, reply = range []string{
		"redirect", "not json",
		`{"files":[{"id":"../../../../etc/x","name":"a","size":1,"sha256":""}]}`,
		`{"files":[{"id":"","name":"a","size":1,"sha256":""}]}`,
	} {
		hits = nil
		if err := f.run(context.Background()); err == nil || len(hits) != 1 {
			t.Errorf("%s: requests %v, error %v", reply, hits, err)
		}
	}
	if len(contents(t, dir)) != 0 {
		t.Error("files written")
	}
}

func TestFetchSettings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key, _ := newTestKey(t)
	raw, _ := key.Bytes()
	private := base64.RawURLEncoding.EncodeToString(raw)
	for _, c := range []struct {
		url, token, dir, key string
		ok                   bool
	}{
		{"https://drop.example", "t", dir, private, true},
		{"http://localhost:8080", "t", dir, "", true},
		{"http://drop.example", "t", dir, "", false}, // would send the token unencrypted
		{"http://localhost.example", "t", dir, "", false},
		{"https://drop.example", "", dir, "", false},
		{"https://drop.example", "t", dir + "/missing", "", false},
		{"https://drop.example", "t", dir, "short", false},
	} {
		_, err := newFetcher(func(k string) string {
			return map[string]string{"DROPSLOT_URL": c.url, "DROPSLOT_TOKEN": c.token, "DROPSLOT_OUTPUT_DIR": c.dir, "DROPSLOT_PRIVATE_KEY": c.key}[k]
		})
		if (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
		if err != nil && c.key != "" && strings.Contains(err.Error(), c.key) {
			t.Error("key shown in the error")
		}
	}

	// Two jobs in one folder: the second one stops.
	d, _ := os.Open(dir)
	defer d.Close()
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	f := &fetcher{dir: dir}
	if err := f.run(context.Background()); err == nil || !strings.Contains(err.Error(), "another fetch") {
		t.Errorf("not locked: %v", err)
	}
}
