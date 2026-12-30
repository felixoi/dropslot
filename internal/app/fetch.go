package app

import (
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// workDir is a folder inside the output folder, so that a finished file can be
// moved out in one step. It holds unfinished downloads (<id>.part) and notes
// about files that can never be read (<id>.unreadable).
const workDir = ".dropslot"

// One run ends at some point, whatever the server does.
const (
	maxRunTime  = 24 * time.Hour
	maxRunFiles = 10_000
)

var fileID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// fetcher empties one destination into a folder. It doesn't trust the server:
// names, IDs and sizes from it are checked again.
type fetcher struct {
	base, token, dir string
	key              hpke.PrivateKey // nil: files are expected unencrypted
	client           *http.Client
	stall            time.Duration
	maxSize, minFree int64
	free             func() (int64, error)
	inodes           func() (free, total uint64, err error) // total 0: no limit
}

// Fetch downloads everything that waits in one destination, then ends.
func Fetch() error {
	f, err := newFetcher(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return f.run(ctx)
}

func newFetcher(getenv func(string) string) (*fetcher, error) {
	var errs []error
	get := func(name string) string {
		v, err := setting(getenv, name)
		if err != nil {
			errs = append(errs, err)
		}
		return v
	}
	f := &fetcher{
		base:  strings.TrimRight(get("URL"), "/"),
		token: get("TOKEN"),
		dir:   get("OUTPUT_DIR"),
		stall: stallTimeout,
		client: &http.Client{
			// A redirect could carry the token somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	f.free = func() (int64, error) { return freeSpace(f.dir) }
	f.inodes = func() (free, total uint64, err error) {
		var st syscall.Statfs_t
		err = syscall.Statfs(f.dir, &st)
		return st.Ffree, st.Files, err
	}
	for _, l := range []struct {
		name, def string
		to        *int64
	}{{"MAX_FILE_SIZE", "20GiB", &f.maxSize}, {"MIN_FREE_SPACE", "5GiB", &f.minFree}} {
		v := get(l.name)
		if v == "" {
			v = l.def
		}
		n, err := parseSize(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("DROPSLOT_%s: %w", l.name, err))
		}
		*l.to = n
	}
	u, err := url.Parse(f.base)
	if err != nil || u.Host == "" || u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		errs = append(errs, errors.New("DROPSLOT_URL: want an https:// address"))
	}
	if f.token == "" {
		errs = append(errs, errors.New("DROPSLOT_TOKEN is missing"))
	}
	if st, err := os.Stat(f.dir); err != nil || !st.IsDir() {
		errs = append(errs, errors.New("DROPSLOT_OUTPUT_DIR: want an existing folder"))
	}
	if s := get("PRIVATE_KEY"); s != "" {
		if f.key, err = parsePrivateKey(s); err != nil {
			errs = append(errs, fmt.Errorf("DROPSLOT_PRIVATE_KEY: %w", err))
		}
	}
	return f, errors.Join(errs...)
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

func (f *fetcher) run(ctx context.Context) error {
	// Only one job per folder at a time.
	d, err := os.Open(f.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("another fetch is using %s: %w", f.dir, err)
	}
	// Closing alone keeps the lock while a child process still holds a copy of d.
	defer syscall.Flock(int(d.Fd()), syscall.LOCK_UN)
	work := filepath.Join(f.dir, workDir)
	if err := os.Mkdir(work, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if st, err := os.Lstat(work); err != nil || !st.IsDir() {
		return fmt.Errorf("%s must be a folder", work)
	}
	old, err := os.ReadDir(work)
	if err != nil {
		return err
	}
	for _, e := range old {
		if strings.HasSuffix(e.Name(), ".part") {
			os.Remove(filepath.Join(work, e.Name()))
		}
	}

	ctx, cancel := context.WithTimeout(ctx, maxRunTime)
	defer cancel()
	files, err := f.list(ctx)
	if err != nil {
		return fmt.Errorf("list files: %w", err)
	}
	for _, e := range old { // forget notes about files that are gone
		id, ok := strings.CutSuffix(e.Name(), ".unreadable")
		if ok && !slices.ContainsFunc(files, func(s storedFile) bool { return s.ID == id }) {
			os.Remove(filepath.Join(work, e.Name()))
		}
	}
	failed := 0
	for _, file := range files {
		if fileID.MatchString(file.ID) {
			if sum, err := os.ReadFile(f.note(file.ID)); err == nil && string(sum) == file.SHA256 {
				slog.Warn("skipped: this file can't be decrypted and will expire on the server", "id", file.ID)
				continue
			}
		}
		if err := f.one(ctx, file); err != nil {
			slog.Error("file not fetched", "id", file.ID, "err", err)
			failed++
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d files not fetched", failed, len(files))
	}
	return nil
}

func (f *fetcher) note(id string) string {
	return filepath.Join(f.dir, workDir, id+".unreadable")
}

func (f *fetcher) request(ctx context.Context, method, path string, want int) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, f.base+"/fetch/v1/files"+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+f.token)
	req.Header.Set("User-Agent", "dropslot-fetch")
	res, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != want {
		res.Body.Close()
		return nil, fmt.Errorf("%s: server answered %s", method, res.Status)
	}
	return res, nil
}

func (f *fetcher) list(ctx context.Context) ([]storedFile, error) {
	ctx, cancel := context.WithTimeout(ctx, f.stall)
	defer cancel()
	res, err := f.request(ctx, "GET", "", http.StatusOK)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	return readList(io.LimitReader(res.Body, 64<<20))
}

// readList reads {"files": [...]} one entry at a time and stops after
// maxRunFiles, because millions of tiny entries would fill the memory.
func readList(r io.Reader) ([]storedFile, error) {
	dec := json.NewDecoder(r)
	for _, want := range []json.Token{json.Delim('{'), "files", json.Delim('[')} {
		if got, err := dec.Token(); err != nil {
			return nil, err
		} else if got != want {
			return nil, errors.New("the server sent something else than a list of files")
		}
	}
	files := []storedFile{}
	for dec.More() {
		if len(files) == maxRunFiles {
			slog.Warn("too many files, fetching only the oldest", "count", maxRunFiles)
			return files, nil
		}
		var file storedFile
		if err := dec.Decode(&file); err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	_, err := dec.Token() // a list that was cut off has no end
	return files, err
}

func (f *fetcher) one(ctx context.Context, file storedFile) error {
	if !fileID.MatchString(file.ID) || file.Size < 0 {
		return errors.New("server sent a malformed entry")
	}
	if file.Size > f.maxSize {
		return errors.New("larger than DROPSLOT_MAX_FILE_SIZE")
	}
	if free, err := f.free(); err != nil {
		return err
	} else if file.Size > free-f.minFree {
		return errors.New("not enough free space (DROPSLOT_MIN_FREE_SPACE)")
	}
	// Many tiny files can fill a disk that still has space.
	if free, total, err := f.inodes(); err != nil {
		return err
	} else if free < total/20 {
		return errors.New("the disk is almost out of inodes (too many files)")
	}
	if f.key == nil && file.Envelope != "" {
		return errors.New("file is encrypted, but DROPSLOT_PRIVATE_KEY is not set")
	}
	if f.key != nil && file.Envelope == "" {
		return errors.New("file is NOT encrypted, although a private key is set; left on the server")
	}
	name, size := file.Name, file.Size
	var o *opener
	if f.key != nil {
		var err error
		if o, err = openEnvelope(f.key, file.Envelope); err != nil {
			return err
		}
		name, size = o.meta.Name, o.meta.Size
	}

	temp := filepath.Join(f.dir, workDir, file.ID+".part")
	defer os.Remove(temp)
	if err := f.download(ctx, file, o, temp); err != nil {
		return err
	}
	path, err := place(temp, f.dir, cleanName(name))
	if err != nil {
		return err
	}
	if err := syncDir(f.dir); err != nil {
		return err
	}
	slog.Info("file fetched", "id", file.ID, "size", size, "path", path)

	ctx, cancel := context.WithTimeout(ctx, f.stall)
	defer cancel()
	res, err := f.request(ctx, "DELETE", "/"+file.ID, http.StatusNoContent)
	if err != nil {
		return fmt.Errorf("delivered, but not deleted on the server (it will be delivered again): %w", err)
	}
	return res.Body.Close()
}

// download checks size and SHA-256 of what arrives and writes the plain content.
func (f *fetcher) download(ctx context.Context, file storedFile, o *opener, temp string) error {
	// At least 50 KiB/s on average, so a server can't keep the job busy forever.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute+time.Duration(file.Size/(50<<10))*time.Second)
	defer cancel()
	idle := time.AfterFunc(f.stall, cancel)
	defer idle.Stop()
	res, err := f.request(ctx, "GET", "/"+file.ID, http.StatusOK)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	out, err := os.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	sum := sha256.New()
	body := &countingReader{r: io.TeeReader(io.LimitReader(res.Body, file.Size+1), sum), idle: idle, stall: f.stall}
	if o != nil {
		err = o.decrypt(out, body)
	} else {
		_, err = io.Copy(out, body)
	}
	unreadable := errors.Is(err, errUnreadable)
	if err != nil && !unreadable {
		return err
	}
	if unreadable { // find out whether the uploader or the transfer is to blame
		if _, err := io.Copy(io.Discard, body); err != nil {
			return err
		}
	}
	if body.n != file.Size || hex.EncodeToString(sum.Sum(nil)) != file.SHA256 {
		return errors.New("size or SHA-256 differs from the list")
	}
	if unreadable {
		// Exactly what was uploaded: downloading it again can't help.
		if err := os.WriteFile(f.note(file.ID), []byte(file.SHA256), 0o600); err != nil {
			return err
		}
		return err
	}
	return errors.Join(out.Sync(), out.Close())
}

type countingReader struct {
	r     io.Reader
	n     int64
	idle  *time.Timer
	stall time.Duration
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	c.idle.Reset(c.stall)
	return n, err
}

// place gives the finished file its name in one step and never overwrites.
func place(temp, dir, name string) (string, error) {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if stem == "" { // a name such as .config
		stem, ext = name, ""
	}
	for i := 1; i < 10_000; i++ {
		path := filepath.Join(dir, name)
		if i > 1 {
			path = filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		}
		err := os.Link(temp, path)
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.ENOSYS) {
			// No hard links here, as on some network shares.
			if _, err = os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
				err = os.Rename(temp, path)
			} else if err == nil {
				err = fs.ErrExist
			}
		}
		if err == nil {
			return path, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
	return "", errors.New("too many files with the same name")
}
