package app

import (
	"bytes"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLargeFileOutOfOrderWithRetries(t *testing.T) {
	t.Parallel()
	e := newEnv(t, map[string]string{"DROPSLOT_CHUNK_SIZE": "8MiB"})
	b := e.loggedIn()
	data := randomBytes(120<<20 + 12345)
	_, id := b.begin("paperless", "scan.pdf", int64(len(data)))
	count := len(data)/(8<<20) + 1

	// A damaged piece, a short piece and a too long piece are refused, then retried.
	p := b.piece(data, 3)
	bad := bytes.Clone(p)
	bad[100] ^= 1
	for _, wrong := range [][]byte{bad, p[:len(p)-1]} {
		if code := b.chunk(id, 3, wrong, hexSum(p)); code != 422 {
			t.Fatalf("bad piece: %d", code)
		}
	}
	last := b.piece(data, count-1)
	if code := b.chunk(id, count-1, append(bytes.Clone(last), 'x'), hexSum(last)); code != 422 {
		t.Fatalf("long piece: %d", code)
	}
	b.want(409, "POST", "/api/uploads/"+id+"/finish", nil, nil)

	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for _, n := range rand.Perm(count) {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			p := b.piece(data, n)
			if code := b.chunk(id, n, p, hexSum(p)); code != 204 {
				t.Errorf("piece %d: %d", n, code)
			}
		})
	}
	wg.Wait()

	// An accepted piece can be repeated but not replaced.
	if code := b.chunk(id, 3, bad, hexSum(bad)); code != 204 {
		t.Fatalf("repeated piece: %d", code)
	}
	if len(e.listed(tokenA)) != 0 {
		t.Fatal("unfinished upload is listed")
	}
	b.finish(id)
	b.finish(id) // repeating it is harmless

	files := e.listed(tokenA)
	if len(files) != 1 || files[0].SHA256 != hexSum(data) || files[0].Size != int64(len(data)) || files[0].Name != "scan.pdf" {
		t.Fatalf("listed: %+v", files)
	}
	got := e.browser().want(200, "GET", "/fetch/v1/files/"+id, nil, bearer(tokenA))
	if !bytes.Equal(got, data) {
		t.Fatal("content differs")
	}
	h := bearer(tokenA)
	h["Range"] = "bytes=100-199"
	if got := e.browser().want(206, "GET", "/fetch/v1/files/"+id, nil, h); !bytes.Equal(got, data[100:200]) {
		t.Fatal("range differs")
	}
	e.browser().want(204, "DELETE", "/fetch/v1/files/"+id, nil, bearer(tokenA))
	e.browser().want(404, "GET", "/fetch/v1/files/"+id, nil, bearer(tokenA))
	if left, _ := filepath.Glob(filepath.Join(e.cfg.DataDir, "*", "*")); len(left) != 0 {
		t.Fatalf("left on disk: %v", left)
	}
}

func TestChunkNumbers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b := e.loggedIn()
	_, id := b.begin("paperless", "a", 1500)
	for _, n := range []int{-1, 2, 1 << 40} {
		if code := b.chunk(id, n, []byte("x"), hexSum([]byte("x"))); code != 422 {
			t.Errorf("piece %d: %d", n, code)
		}
	}
	if code := b.chunk(id, 0, make([]byte, 2048), ""); code != 422 {
		t.Errorf("oversized: %d", code)
	}
}

func TestEmptyFile(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.loggedIn().upload("paperless", "empty", nil)
	if f := e.listed(tokenA); len(f) != 1 || f[0].SHA256 != hexSum(nil) {
		t.Fatalf("%+v", f)
	}
}

func TestHostileNames(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("ä", 300) + ".pdf"
	for in, want := range map[string]string{
		"../../etc/passwd":         "passwd",
		`C:\Users\me\a.pdf`:        "a.pdf",
		"/etc/shadow":              "shadow",
		"..":                       "unnamed",
		"":                         "unnamed",
		"a/":                       "unnamed",
		"a\x00b\r\nSet-Cookie: x":  "abSet-Cookie: x",
		"gpj.\u202efdp.exe":        "gpj.fdp.exe",
		"bad\xffutf8.txt":          "bad_utf8.txt",
		"<img src=x onerror=1>":    "<img src=x onerror=1>",
		"Rechnung März 2026 ☂.pdf": "Rechnung März 2026 ☂.pdf",
	} {
		if got := cleanName(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	if got := cleanName(long); len(got) > 200 || !strings.HasSuffix(got, "ä.pdf") {
		t.Errorf("long name: %q", got)
	}

	e := newEnv(t, nil)
	b := e.loggedIn()
	id := b.upload("paperless", "../../../evil", []byte("x"))
	filepath.WalkDir(filepath.Dir(e.cfg.DataDir), func(p string, d os.DirEntry, _ error) error {
		if strings.Contains(d.Name(), "evil") {
			t.Errorf("client name used on disk: %s", p)
		}
		return nil
	})
	if _, err := os.Stat(filepath.Join(e.cfg.DataDir, "ready", id+".bin")); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"..%2f..%2fetc%2fpasswd", "%2e%2e", id + ".json", "..%2fready%2f" + id} {
		code, out, _ := e.browser().do("GET", "/fetch/v1/files/"+bad, nil, bearer(tokenA))
		if code == 200 && !bytes.Contains(out, []byte(`"files"`)) || bytes.Contains(out, []byte("root:")) {
			t.Errorf("%s: %d %s", bad, code, out)
		}
	}
	if code, _ := b.begin("../x", "a", 1); code != 400 {
		t.Errorf("unknown destination: %d", code)
	}
}

func TestCaps(t *testing.T) {
	t.Parallel()
	e := newEnv(t, map[string]string{
		"DROPSLOT_MAX_FILE_SIZE": "2KiB", "DROPSLOT_MAX_TOTAL_SIZE": "5KiB", "DROPSLOT_MAX_UPLOADS": "6", "DROPSLOT_MAX_FILES": "4",
	})
	b := e.loggedIn()
	check := func(size int64, want int) {
		t.Helper()
		if code, _ := b.begin("paperless", "a", size); code != want {
			t.Fatalf("size %d: got %d, want %d", size, code, want)
		}
	}
	check(2049, 413)
	check(-1, 413)
	check(1<<62, 413)
	b.upload("paperless", "a", make([]byte, 2048))
	check(2048, 201)
	check(1025, 507) // unfinished uploads count with their full size
	check(1024, 201)
	check(0, 201)
	check(0, 429) // three at once: half of the places
	e.advance(e.cfg.PartialTimeout)
	e.srv.store.cleanup()
	b = e.loggedIn()
	b.upload("paperless", "a", nil)
	b.upload("paperless", "a", nil)
	b.upload("paperless", "a", nil)
	check(0, 507) // number of files

	e2 := newEnv(t, map[string]string{"DROPSLOT_MIN_FREE_SPACE": "1KiB"})
	e2.srv.store.free = func() (int64, error) { return 2048, nil }
	b = e2.loggedIn()
	check(1025, 507)
	check(1024, 201)
}

func TestExpiryAndRestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b := e.loggedIn()
	id := b.upload("paperless", "keep.pdf", []byte("keep"))
	_, partial := b.begin("paperless", "partial", 100)
	path := filepath.Join(e.cfg.DataDir, "partial", partial)
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }

	e.advance(e.cfg.PartialTimeout - time.Second)
	e.srv.store.cleanup()
	if !exists(path) {
		t.Fatal("partial upload deleted too early")
	}
	e.advance(time.Second)
	e.srv.store.cleanup()
	if exists(path) {
		t.Fatal("abandoned upload not deleted")
	}

	// Restart: finished files stay, everything incomplete goes.
	_, partial = e.loggedIn().begin("paperless", "partial", 100)
	orphan := filepath.Join(e.cfg.DataDir, "ready", "orphan.bin")
	os.WriteFile(orphan, []byte("x"), 0o600)
	e.start()
	if exists(orphan) || exists(filepath.Join(e.cfg.DataDir, "partial", partial)) {
		t.Fatal("leftovers after restart")
	}
	if f := e.listed(tokenA); len(f) != 1 || f[0].ID != id || f[0].Name != "keep.pdf" {
		t.Fatalf("after restart: %+v", f)
	}

	e.advance(e.cfg.Retention)
	if len(e.listed(tokenA)) != 0 {
		t.Fatal("expired file listed")
	}
	e.srv.store.cleanup()
	if left, _ := filepath.Glob(filepath.Join(e.cfg.DataDir, "ready", "*")); len(left) != 0 {
		t.Fatalf("expired file kept: %v", left)
	}
}
