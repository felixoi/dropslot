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
	return &fetcher{base: e.ts.URL, token: token, dir: e.t.TempDir(), key: key, client: &c, stall: 10 * time.Second,
		maxSize: 1 << 20, free: func() (int64, error) { return 1 << 30, nil },
		inodes: func() (uint64, uint64, error) { return 0, 0, nil }}
}

func (b *browser) uploadSealed(public, name string, data []byte) string {
	b.t.Helper()
	piece := b.cfg.ChunkSize - sealOverhead
	envelope, content := seal(b.t, public, sealedMeta{name, int64(len(data)), piece}, data)
	in, _ := json.Marshal(map[string]any{"destination": "paperless", "publicKey": public, "envelope": envelope, "size": len(content)})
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
		if e.Name() == workDir {
			if parts, _ := filepath.Glob(filepath.Join(dir, workDir, "*.part")); len(parts) != 0 {
				t.Errorf("unfinished files left: %v", parts)
			}
			continue
		}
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
	os.Mkdir(filepath.Join(f.dir, workDir), 0o700)
	os.WriteFile(filepath.Join(f.dir, workDir, "old.part"), []byte("left by a crash"), 0o600)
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

// An uploader's file name must never look like one of our own temporary files.
func TestFetchKeepsOddNames(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b := e.loggedIn()
	names := []string{".dropslot-x.part", workDir, "old.part", ".dropslot/x.part"}
	for _, n := range names {
		b.upload("paperless", n, []byte("x"))
	}
	f := e.fetcher(tokenA, nil)
	for range 2 { // the second run cleans up
		if err := f.run(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	got := contents(t, f.dir)
	for _, n := range []string{".dropslot-x.part", workDir + " (2)", "old.part", "x.part"} {
		delete(got, n)
	}
	if left := contents(t, f.dir); len(left) != len(names) || len(got) != 0 {
		t.Fatalf("%v", left)
	}
}

// A file that its uploader sealed wrongly is downloaded once, not every minute.
func TestFetchUnreadableOnce(t *testing.T) {
	t.Parallel()
	key, public := newTestKey(t)
	e := newEnv(t, map[string]string{"DROPSLOT_PUBLIC_KEY_PAPERLESS": public})
	b := e.loggedIn()
	envelope, content := seal(t, public, sealedMeta{"a", 500, 100}, randomBytes(500))
	content[len(content)-1] ^= 1
	in, _ := json.Marshal(map[string]any{"destination": "paperless", "publicKey": public, "envelope": envelope, "size": len(content)})
	var u struct{ ID string }
	json.Unmarshal(b.want(201, "POST", "/api/uploads", bytes.NewReader(in), nil), &u)
	b.chunk(u.ID, 0, content, hexSum(content))
	b.finish(u.ID)
	b.uploadSealed(public, "good", []byte("good"))

	f := e.fetcher(tokenA, key)
	if f.run(context.Background()) == nil {
		t.Fatal("no error at the first try")
	}
	// Take the content away: a second download would fail.
	os.Remove(e.srv.store.bin(u.ID))
	if err := f.run(context.Background()); err != nil {
		t.Fatal("tried again:", err)
	}
	if got := contents(t, f.dir); len(got) != 1 || got["good"] != "good" {
		t.Fatalf("%v", got)
	}
	// The note is about this content only, not about whatever has this ID later.
	os.WriteFile(f.note(u.ID), []byte("other hash"), 0o600)
	if f.run(context.Background()) == nil {
		t.Error("skipped because of a note about other content")
	}
	e.browser().want(204, "DELETE", "/fetch/v1/files/"+u.ID, nil, bearer(tokenA))
	if err := f.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.note(u.ID)); err == nil {
		t.Error("note kept after the file is gone")
	}
}

func TestFetchLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.loggedIn().upload("paperless", "a", make([]byte, 1000))
	f := e.fetcher(tokenA, nil)
	for _, c := range []struct {
		maxSize, minFree, free int64
		ok                     bool
	}{{999, 0, 1 << 30, false}, {1000, 100, 1099, false}, {1000, 100, 1100, true}} {
		f.maxSize, f.minFree, f.free = c.maxSize, c.minFree, func() (int64, error) { return c.free, nil }
		if err := f.run(context.Background()); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if len(contents(t, f.dir)) != 1 {
		t.Error("not fetched")
	}
	e.loggedIn().upload("paperless", "b", nil)
	f.inodes = func() (uint64, uint64, error) { return 4, 100, nil }
	if err := f.run(context.Background()); err == nil || !strings.Contains(err.Error(), "not fetched") {
		t.Errorf("almost no inodes left: %v", err)
	}
	f.inodes = func() (uint64, uint64, error) { return 5, 100, nil }
	if err := f.run(context.Background()); err != nil {
		t.Error(err)
	}
}

func TestFetchList(t *testing.T) {
	t.Parallel()
	for list, want := range map[string]int{
		`{"files":[]}`: 0, `{"files":[{"id":"a"},{"id":"b"}]}`: 2,
		`{"files":[` + strings.Repeat(`{},`, 3*maxRunFiles): maxRunFiles, // stops before the missing end
		`{"files":[{"id":"a"}`:                              -1, `{"files":[{"id":"a"},`: -1, `{"files":null}`: -1, `[]`: -1, `{"error":"x"}`: -1, ``: -1,
	} {
		files, err := readList(strings.NewReader(list))
		if (err != nil) != (want < 0) || err == nil && len(files) != want {
			t.Errorf("%.30s: %d files, %v", list, len(files), err)
		}
	}
}
