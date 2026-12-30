package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// Errors shown to clients.
var (
	errNotFound   = errors.New("not found")
	errTooLarge   = errors.New("file is larger than allowed")
	errFull       = errors.New("no space left in the drop box, try again later")
	errTooMany    = errors.New("too many uploads at once, try again later")
	errBusy       = errors.New("this piece is already being received")
	errBadChunk   = errors.New("piece has the wrong number, size or hash")
	errIncomplete = errors.New("some pieces are missing")
	errWithdrawn  = errors.New("the destination changed, reload the page and send the file again")
)

// storedFile is a completed upload. The JSON is both the file on disk and the
// entry in the fetch API.
type storedFile struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`               // empty if encrypted
	Envelope   string    `json:"envelope,omitempty"` // encrypted name and size, see seal.go
	Size       int64     `json:"size"`
	SHA256     string    `json:"sha256"`
	UploadedAt time.Time `json:"uploaded_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type diskMeta struct {
	storedFile
	Destination string `json:"destination"`
	Owner       string `json:"owner,omitempty"` // whose destination it was
}

// belongs keeps files from the next owner of a destination ID. Files without an
// owner are from a shared password, or from before version 1.3.
func (m *diskMeta) belongs(d destination) bool {
	return m.Destination == d.ID && (m.Owner == "" || m.Owner == d.owner)
}

const (
	stateUploading = "uploading"
	stateFinishing = "finishing"
	stateDone      = "done"
	stateFailed    = "failed"
)

const (
	chunkMissing = iota
	chunkBusy
	chunkDone
)

type upload struct {
	id, owner      string // the owner is a session
	dest           destination
	client         string
	name, envelope string
	size           int64
	f              *os.File
	chunks         []uint8
	missing, busy  int
	last           time.Time
	state          string
}

// store keeps files under generated IDs only:
//
//	partial/<id>      unfinished; forgotten and deleted on restart
//	ready/<id>.bin    completed
//	ready/<id>.json   its metadata, written last: without it the file doesn't exist
type store struct {
	cfg        *config
	partial    string
	ready      string
	now        func() time.Time
	free       func() (int64, error)
	alive      func(owner string) bool // is this session still logged in?
	finishing  chan struct{}           // one file is hashed at a time
	finalizers sync.WaitGroup

	mu      sync.Mutex
	uploads map[string]*upload
	files   map[string]*diskMeta
}

func openStore(cfg *config) (*store, error) {
	s := &store{
		cfg:       cfg,
		partial:   filepath.Join(cfg.DataDir, "partial"),
		ready:     filepath.Join(cfg.DataDir, "ready"),
		now:       time.Now,
		alive:     func(string) bool { return true },
		finishing: make(chan struct{}, 1),
		uploads:   map[string]*upload{},
		files:     map[string]*diskMeta{},
	}
	s.free = func() (int64, error) {
		return freeSpace(cfg.DataDir)
	}
	// Uploads can't continue after a restart: their sessions are gone too.
	if err := os.RemoveAll(s.partial); err != nil {
		return nil, err
	}
	for _, dir := range []string{s.partial, s.ready} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	entries, err := os.ReadDir(s.ready)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.ready, e.Name()))
		if err != nil {
			return nil, err
		}
		m := &diskMeta{}
		st, statErr := os.Stat(s.bin(id))
		if json.Unmarshal(b, m) != nil || m.ID != id || statErr != nil || st.Size() != m.Size {
			slog.Error("ignoring damaged file", "id", id)
			continue
		}
		s.files[id] = m
	}
	// A crash between the two writes of finish leaves a file without metadata.
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".bin")
		if _, err := os.Stat(filepath.Join(s.ready, id+".json")); strings.HasSuffix(e.Name(), ".tmp") || ok && errors.Is(err, os.ErrNotExist) {
			os.Remove(filepath.Join(s.ready, e.Name()))
		}
	}
	return s, nil
}

func (s *store) bin(id string) string { return filepath.Join(s.ready, id+".bin") }

// begin reserves space for a new upload. It has either a name or an envelope.
func (s *store) begin(client, owner string, dest destination, name, envelope string, size int64) (*upload, error) {
	if size < 0 || size > s.cfg.MaxFileSize {
		return nil, errTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	used, active, own := int64(0), 0, 0
	for _, f := range s.files {
		used += f.Size
	}
	for _, u := range s.uploads {
		if u.state == stateUploading || u.state == stateFinishing {
			used += u.size
			active++
			if u.client == client {
				own++
			}
		}
	}
	// One client gets at most half of the places.
	if active >= s.cfg.MaxUploads || own >= (s.cfg.MaxUploads+1)/2 {
		return nil, errTooMany
	}
	free, err := s.free()
	if err != nil {
		return nil, err
	}
	if size > s.cfg.MaxTotalSize-used || size > free-s.cfg.MinFreeSpace || len(s.files)+active >= s.cfg.MaxFiles {
		return nil, errFull
	}

	u := &upload{
		id: randomID(), client: client, owner: owner, dest: dest, envelope: envelope, size: size,
		last: s.now(), state: stateUploading,
	}
	if envelope == "" {
		u.name = cleanName(name)
	}
	u.missing = int((size + s.cfg.ChunkSize - 1) / s.cfg.ChunkSize)
	u.chunks = make([]uint8, u.missing)
	path := filepath.Join(s.partial, u.id)
	if u.f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600); err != nil {
		return nil, err
	}
	// Really allocate the space, so the free-space check above stays true.
	if size > 0 {
		err = syscall.Fallocate(int(u.f.Fd()), 0, 0, size)
		if errors.Is(err, syscall.EOPNOTSUPP) {
			err = u.f.Truncate(size)
		}
		if err != nil {
			u.f.Close()
			os.Remove(path)
			if errors.Is(err, syscall.ENOSPC) {
				return nil, errFull
			}
			return nil, err
		}
	}
	s.uploads[u.id] = u
	return u, nil
}

// find returns an upload only to the session that started it. Needs s.mu.
func (s *store) find(owner, id string) (*upload, error) {
	u := s.uploads[id]
	if u == nil || u.owner != owner {
		return nil, errNotFound
	}
	return u, nil
}

// writeChunk receives piece n. Pieces may come in any order and be repeated; a
// piece that was accepted once is never changed again.
func (s *store) writeChunk(owner, id string, n int, sum string, body io.Reader) error {
	s.mu.Lock()
	u, err := s.find(owner, id)
	if err == nil && s.now().Sub(u.last) >= s.cfg.PartialTimeout {
		err = errNotFound // overlapping bad pieces must not delay the cleanup
	}
	if err == nil && (n < 0 || n >= len(u.chunks)) {
		err = errBadChunk
	}
	if err != nil {
		s.mu.Unlock()
		return err
	}
	size := min(s.cfg.ChunkSize, u.size-int64(n)*s.cfg.ChunkSize)
	if u.chunks[n] == chunkDone {
		s.mu.Unlock()
		io.CopyN(io.Discard, body, size)
		return nil
	}
	if u.chunks[n] == chunkBusy || u.state != stateUploading {
		s.mu.Unlock()
		return errBusy
	}
	u.chunks[n] = chunkBusy
	u.busy++
	s.mu.Unlock()

	h := sha256.New()
	w := io.MultiWriter(io.NewOffsetWriter(u.f, int64(n)*s.cfg.ChunkSize), h)
	_, err = io.CopyN(w, body, size)
	if errors.Is(err, io.EOF) {
		err = errBadChunk
	}
	if err == nil {
		// Anything after the expected size makes the piece invalid.
		if extra, _ := body.Read(make([]byte, 1)); extra != 0 || hex.EncodeToString(h.Sum(nil)) != sum {
			err = errBadChunk
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	u.busy--
	if err != nil {
		u.chunks[n] = chunkMissing
		return err // doesn't count as activity, or bad pieces could hold the space forever
	}
	u.last = s.now()
	u.chunks[n] = chunkDone
	u.missing--
	return nil
}

// finish starts the final steps in the background, because hashing a large file
// can take longer than a proxy waits for an answer. Repeating it is harmless.
// valid tells whether the destination can still be used; it must not call the store.
func (s *store) finish(owner, id string, valid func(destination) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.find(owner, id)
	if err != nil {
		return err
	}
	if u.state != stateUploading {
		return nil
	}
	if u.missing > 0 {
		return errIncomplete
	}
	if !valid(u.dest) {
		return errWithdrawn // cleanup deletes it
	}
	u.state = stateFinishing
	s.finalizers.Go(func() {
		s.finishing <- struct{}{}
		defer func() { <-s.finishing }()
		meta, err := s.finalize(u)
		s.mu.Lock()
		defer s.mu.Unlock()
		u.last = s.now()
		if err != nil {
			slog.Error("could not store upload", "id", u.id, "err", err)
			u.state = stateFailed
			os.Remove(filepath.Join(s.partial, u.id))
			os.Remove(s.bin(u.id))
			os.Remove(filepath.Join(s.ready, u.id+".json"))
			return
		}
		s.files[u.id] = meta
		u.state = stateDone
		slog.Info("file received", "id", u.id, "destination", u.dest.ID, "size", u.size)
	})
	return nil
}

func (s *store) finalize(u *upload) (*diskMeta, error) {
	defer u.f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(u.f, 0, u.size)); err != nil {
		return nil, err
	}
	if err := u.f.Sync(); err != nil {
		return nil, err
	}
	now := s.now().UTC().Truncate(time.Second)
	m := &diskMeta{storedFile{
		ID: u.id, Name: u.name, Envelope: u.envelope, Size: u.size, SHA256: hex.EncodeToString(h.Sum(nil)),
		UploadedAt: now, ExpiresAt: now.Add(s.cfg.Retention),
	}, u.dest.ID, u.dest.owner}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if err := os.Rename(filepath.Join(s.partial, u.id), s.bin(u.id)); err != nil {
		return nil, err
	}
	final := filepath.Join(s.ready, u.id+".json")
	if err := writeSynced(final+".tmp", b); err != nil {
		return nil, err
	}
	if err := os.Rename(final+".tmp", final); err != nil {
		return nil, err
	}
	return m, syncDir(s.ready)
}

func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, bytes.NewReader(b))
	return errors.Join(err, f.Sync(), f.Close())
}

func freeSpace(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func (s *store) status(owner, id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.find(owner, id)
	if err != nil {
		return "", err
	}
	return u.state, nil
}

// --- Used by the fetch API ---

func (s *store) list(dest destination) []storedFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []storedFile{}
	for _, m := range s.files {
		if m.belongs(dest) && s.now().Before(m.ExpiresAt) {
			out = append(out, m.storedFile)
		}
	}
	slices.SortFunc(out, func(a, b storedFile) int {
		if c := a.UploadedAt.Compare(b.UploadedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func (s *store) open(dest destination, id string) (*os.File, storedFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.files[id]
	if m == nil || !m.belongs(dest) || !s.now().Before(m.ExpiresAt) {
		return nil, storedFile{}, errNotFound
	}
	f, err := os.Open(s.bin(id))
	return f, m.storedFile, err
}

func (s *store) remove(dest destination, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.files[id]
	if m == nil || !m.belongs(dest) {
		return errNotFound
	}
	return s.removeLocked(id)
}

func (s *store) removeLocked(id string) error {
	// The file first: if that fails it stays listed and can be deleted again.
	if err := os.Remove(s.bin(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(s.files, id)
	if err := os.Remove(filepath.Join(s.ready, id+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete metadata: %w", err)
	}
	return nil
}

// cleanup deletes abandoned uploads and files nobody fetched in time.
func (s *store) cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, u := range s.uploads {
		if u.busy > 0 || u.state == stateFinishing || now.Sub(u.last) < s.cfg.PartialTimeout && s.alive(u.owner) {
			continue
		}
		if u.state == stateUploading {
			u.f.Close()
			if err := os.Remove(filepath.Join(s.partial, id)); err != nil {
				slog.Error("could not delete abandoned upload", "id", id, "err", err)
			}
			slog.Info("abandoned upload deleted", "id", id)
		}
		delete(s.uploads, id)
	}
	for id, m := range s.files {
		if now.Before(m.ExpiresAt) {
			continue
		}
		if err := s.removeLocked(id); err != nil {
			slog.Error("could not delete expired file", "id", id, "err", err)
			continue
		}
		slog.Warn("file expired without being fetched", "id", id, "destination", m.Destination)
	}
}

// cleanName turns a client's file name into a single harmless path component.
// It is metadata only and never used as a path here.
func cleanName(name string) string {
	name = strings.ToValidUTF8(name, "_")
	name = name[strings.LastIndexAny(name, `/\`)+1:]
	name = strings.Map(func(r rune) rune {
		// Control and invisible formatting characters (e.g. right-to-left override).
		if unicode.In(r, unicode.C, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	const limit = 200 // file systems allow 255 bytes; leave room for a suffix
	if len(name) > limit {
		ext := filepath.Ext(name)
		if len(ext) > 20 {
			ext = ""
		}
		cut := limit - len(ext)
		for !utf8.RuneStart(name[cut]) {
			cut--
		}
		name = name[:cut] + ext
	}
	if strings.Trim(name, ".") == "" {
		return "unnamed"
	}
	return name
}
