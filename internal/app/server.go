package app

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web
var web embed.FS

const (
	stallTimeout  = 60 * time.Second // no byte moved for this long
	chunkTimeout  = 15 * time.Minute // one piece in total
	maxChunkConns = 32
	chunksPerIP   = 8 // the page uses 3
)

type server struct {
	cfg      *config
	store    *store
	sessions *sessions
	users    *directory
	guesses  *limiter // per address
	nets     *limiter // per IPv6 network
	guessed  *limiter // per user
	client   *clientIP
	hashing  chan struct{} // one password check at a time, they cost CPU on purpose
	chunks   *slots
}

func newServer(cfg *config, st *store, users *directory) *server {
	s := &server{
		cfg:      cfg,
		store:    st,
		users:    users,
		sessions: &sessions{byHash: map[[32]byte]*session{}, idle: cfg.SessionIdle, max: cfg.SessionMax, now: time.Now},
		guesses:  &limiter{window: guessWindow, each: guessesPerIP, overall: guessesOverall, now: time.Now},
		nets:     &limiter{window: guessWindow, each: guessesPerNet, overall: guessesOverall, now: time.Now},
		guessed:  &limiter{window: guessWindow, each: guessesPerUser, overall: guessesOverall, now: time.Now},
		client:   newClientIP(cfg.TrustedProxy, cfg.ClientIPHeader),
		hashing:  make(chan struct{}, 1),
		chunks:   &slots{used: map[string]int{}},
	}
	st.alive = s.sessions.alive
	return s
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	serveFiles(mux, map[string]string{"/{$}": "index.html", "/app.js": "app.js", "/hpke.js": "hpke.js"})

	// Web page. The password opens only these; none of them returns stored data.
	mux.HandleFunc("GET /api/info", s.info)
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.withSession(s.logout))
	mux.HandleFunc("POST /api/uploads", s.withSession(s.begin))
	mux.HandleFunc("PUT /api/uploads/{id}/chunks/{n}", s.withSession(s.chunk))
	mux.HandleFunc("POST /api/uploads/{id}/finish", s.withSession(s.finish))
	mux.HandleFunc("GET /api/uploads/{id}", s.withSession(s.status))

	// Fetching side. Needs a destination's token; sessions don't count here.
	mux.HandleFunc("GET /fetch/v1/files", s.withToken(s.fetchList))
	mux.HandleFunc("GET /fetch/v1/files/{id}", s.withToken(s.fetchFile))
	mux.HandleFunc("DELETE /fetch/v1/files/{id}", s.withToken(s.fetchDelete))

	// `dropslot manage` sends the users here. Needs its own token.
	if s.cfg.ManageToken != nil {
		mux.HandleFunc("PUT /manage/v1/users", s.replaceUsers)
	}

	// Rejects state-changing requests that a browser sends from another site.
	crossOrigin := http.NewCrossOriginProtection()
	return common(crossOrigin.Handler(mux))
}

// serveFiles adds the files of a page, those that both pages use, and the health check.
func serveFiles(mux *http.ServeMux, files map[string]string) {
	files["/style.css"], files["/icon.svg"] = "style.css", "icon.svg"
	for path, name := range files {
		body, err := web.ReadFile("web/" + name)
		if err != nil {
			panic(err)
		}
		kind := map[string]string{
			".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
			".css": "text/css; charset=utf-8", ".svg": "image/svg+xml",
		}[filepath.Ext(name)]
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", kind)
			w.Write(body)
		})
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
}

func common(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "+
			"connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Robots-Tag", "noindex, nofollow")
		h.Set("Cache-Control", "no-store")
		// The password must never travel unencrypted. Proxies, Cloudflare
		// included, say here how the visitor reached them.
		if strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "http") {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				fail(w, http.StatusForbidden, "HTTPS is required")
				return
			}
			http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusPermanentRedirect)
			return
		}
		// Short limits by default; the handlers that move files extend them.
		rc := http.NewResponseController(w)
		rc.SetReadDeadline(time.Now().Add(30 * time.Second))
		rc.SetWriteDeadline(time.Now().Add(stallTimeout))
		next.ServeHTTP(w, r)
	})
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	reply(w, code, map[string]string{"error": msg})
}

func failWith(w http.ResponseWriter, err error) {
	for e, code := range map[error]int{
		errNotFound:   http.StatusNotFound,
		errTooLarge:   http.StatusRequestEntityTooLarge,
		errFull:       http.StatusInsufficientStorage,
		errTooMany:    http.StatusTooManyRequests,
		errBusy:       http.StatusConflict,
		errBadChunk:   http.StatusUnprocessableEntity,
		errIncomplete: http.StatusConflict,
		errWithdrawn:  http.StatusConflict,
	} {
		if errors.Is(err, e) {
			fail(w, code, e.Error())
			return
		}
	}
	slog.Error("request failed", "err", err)
	fail(w, http.StatusInternalServerError, "internal error")
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "malformed request")
		return false
	}
	return true
}

// --- Web page ---

func (s *server) withSession(next func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return s.sessions.guard(next)
}

// guard lets only requests with a session through, and changes only with its CSRF token.
func (s *sessions) guard(next func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.get(r)
		if sess == nil {
			fail(w, http.StatusUnauthorized, "please log in again")
			return
		}
		if r.Method != http.MethodGet &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(sess.csrf)) != 1 {
			fail(w, http.StatusForbidden, "missing or wrong CSRF token")
			return
		}
		next(w, r, sess)
	}
}

func (s *server) sessionInfo(sess *session) map[string]any {
	return map[string]any{
		"csrf":         sess.csrf,
		"username":     sess.user,
		"destinations": s.users.destinationsOf(sess.user),
		"chunkSize":    s.cfg.ChunkSize,
		"maxFileSize":  s.cfg.MaxFileSize,
	}
}

func (s *server) info(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"title": s.cfg.Title, "accounts": s.cfg.ManageToken != nil}
	if sess := s.sessions.get(r); sess != nil {
		out["session"] = s.sessionInfo(sess)
	}
	reply(w, http.StatusOK, out)
}

// guess counts an attempt to log in as name, and answers the request if there
// were too many. The caller must undo it if the password was right.
func (s *server) guess(w http.ResponseWriter, client, name string) (undo func()) {
	type check struct {
		limit *limiter
		who   string
	}
	checks := []check{{s.guesses, client}}
	if net, ok := network(client); ok {
		checks = append(checks, check{s.nets, net})
	}
	if s.cfg.ManageToken != nil {
		// Unknown names count too, or the limit would tell which ones exist.
		checks = append(checks, check{s.guessed, hexSHA256(foldName(name))})
	}
	var undos []func()
	undo = func() {
		for _, f := range undos {
			f()
		}
	}
	for _, c := range checks {
		one, wait := c.limit.begin(c.who)
		if one == nil {
			undo() // a refused attempt must not use up the other limits
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			fail(w, http.StatusTooManyRequests, "too many wrong passwords, try again in a few minutes")
			return nil
		}
		undos = append(undos, one)
	}
	return undo
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Username, Password string }
	if !readJSON(w, r, &in) {
		return
	}
	client := s.client.of(r)
	undo := s.guess(w, client, in.Username)
	if undo == nil {
		return
	}
	select {
	case s.hashing <- struct{}{}:
	case <-r.Context().Done():
		return
	}
	user, hash, ok := "", s.cfg.PasswordHash, true
	if s.cfg.ManageToken != nil {
		user, hash, ok = s.users.find(in.Username)
	}
	ok = len(in.Password) <= maxPasswordSize && hash.matches(in.Password) && ok
	<-s.hashing
	if !ok {
		slog.Warn("wrong password", "client", client)
		msg := "wrong password"
		if s.cfg.ManageToken != nil {
			msg = "wrong username or password"
		}
		fail(w, http.StatusUnauthorized, msg)
		return
	}
	undo()
	s.sessions.drop(r)
	cookie, sess := s.sessions.create(client, user)
	// The password may have changed meanwhile, which ended the sessions before this one existed.
	if _, now, ok := s.users.find(user); s.cfg.ManageToken != nil && (!ok || !bytes.Equal(now.key, hash.key)) {
		s.sessions.dropUser(user)
		fail(w, http.StatusUnauthorized, "your password has just changed")
		return
	}
	setCookie(w, cookieName, cookie, 0, http.SameSiteStrictMode)
	slog.Info("login", "client", client, "user", user)
	reply(w, http.StatusOK, s.sessionInfo(sess))
}

// replaceUsers takes the complete list of users. Who is gone or has a new
// password is logged out.
func (s *server) replaceUsers(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	sum := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(sum[:], s.cfg.ManageToken[:]) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		fail(w, http.StatusUnauthorized, "missing or wrong token")
		return
	}
	members, err := readMembers(http.MaxBytesReader(w, r.Body, 1<<20))
	if err == nil {
		_, err = checkMembers(members)
	}
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	ended, err := s.users.replace(members)
	if err != nil {
		failWith(w, err)
		return
	}
	for _, user := range ended {
		s.sessions.dropUser(user)
		slog.Info("password changed or removed", "user", user)
	}
	w.WriteHeader(http.StatusNoContent)
}

func setCookie(w http.ResponseWriter, name, value string, maxAge int, sameSite http.SameSite) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: sameSite,
	})
}

func (s *server) logout(w http.ResponseWriter, r *http.Request, _ *session) {
	s.sessions.drop(r)
	s.store.cleanup() // frees the session's unfinished uploads
	setCookie(w, cookieName, "", -1, http.SameSiteStrictMode)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) begin(w http.ResponseWriter, r *http.Request, sess *session) {
	var in struct {
		Destination, Name, Envelope string
		PublicKey                   string // that the page used
		Size                        int64
	}
	if !readJSON(w, r, &in) {
		return
	}
	own := s.users.destinationsOf(sess.user)
	i := slices.IndexFunc(own, func(d destination) bool { return d.ID == in.Destination })
	if i < 0 {
		fail(w, http.StatusBadRequest, "unknown destination")
		return
	}
	if encrypted := own[i].PublicKey != ""; in.PublicKey != own[i].PublicKey || encrypted && (in.Name != "" || !validEnvelope(in.Envelope)) ||
		!encrypted && in.Envelope != "" {
		fail(w, http.StatusBadRequest, "the encryption settings changed, reload the page")
		return
	}
	u, err := s.store.begin(s.client.of(r), sess.id, own[i], in.Name, in.Envelope, in.Size)
	if err != nil {
		failWith(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]string{"id": u.id})
}

func (s *server) chunk(w http.ResponseWriter, r *http.Request, sess *session) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || r.ContentLength > s.cfg.ChunkSize {
		failWith(w, errBadChunk)
		return
	}
	client := s.client.of(r)
	if !s.chunks.take(client) {
		failWith(w, errTooMany)
		return
	}
	defer s.chunks.release(client)
	body := &movingReader{r.Body, http.NewResponseController(w), time.Now().Add(chunkTimeout)}
	err = s.store.writeChunk(sess.id, r.PathValue("id"), n, strings.ToLower(r.Header.Get("X-Chunk-SHA256")), body)
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(stallTimeout))
	if err != nil {
		failWith(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) finish(w http.ResponseWriter, r *http.Request, sess *session) {
	// The destination may have been withdrawn or got a new key since the start.
	valid := func(d destination) bool {
		return slices.ContainsFunc(s.users.destinationsOf(sess.user), func(now destination) bool {
			return now.ID == d.ID && now.PublicKey == d.PublicKey
		})
	}
	if err := s.store.finish(sess.id, r.PathValue("id"), valid); err != nil {
		failWith(w, err)
		return
	}
	s.status(w, r, sess)
}

func (s *server) status(w http.ResponseWriter, r *http.Request, sess *session) {
	state, err := s.store.status(sess.id, r.PathValue("id"))
	if err != nil {
		failWith(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]string{"state": state})
}

// --- Fetch API ---

func (s *server) withToken(next func(http.ResponseWriter, *http.Request, destination)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		sum := sha256.Sum256([]byte(token))
		var dest destination
		for _, d := range s.users.allDestinations() {
			if subtle.ConstantTimeCompare(sum[:], d.tokenHash[:]) == 1 {
				dest = d
			}
		}
		if dest.ID == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			fail(w, http.StatusUnauthorized, "missing or wrong token")
			return
		}
		next(w, r, dest)
	}
}

func (s *server) fetchList(w http.ResponseWriter, r *http.Request, dest destination) {
	reply(w, http.StatusOK, map[string]any{"files": s.store.list(dest)})
}

func (s *server) fetchFile(w http.ResponseWriter, r *http.Request, dest destination) {
	f, meta, err := s.store.open(dest, r.PathValue("id"))
	if err != nil {
		failWith(w, err)
		return
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+meta.ID+`.bin"`)
	h.Set("ETag", `"`+meta.SHA256+`"`)
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Time{})
	// ServeContent also answers Range requests, so downloads can be resumed.
	http.ServeContent(&movingWriter{w, rc}, r, "", time.Time{}, f)
}

func (s *server) fetchDelete(w http.ResponseWriter, r *http.Request, dest destination) {
	if err := s.store.remove(dest, r.PathValue("id")); err != nil {
		failWith(w, err)
		return
	}
	slog.Info("file fetched and deleted", "id", r.PathValue("id"), "destination", dest.ID)
	w.WriteHeader(http.StatusNoContent)
}

// slots limits pieces received at the same time, in total and per client.
type slots struct {
	mu    sync.Mutex
	total int
	used  map[string]int
}

func (s *slots) take(client string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= maxChunkConns || s.used[client] >= chunksPerIP {
		return false
	}
	s.total++
	s.used[client]++
	return true
}

func (s *slots) release(client string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.used[client]--; s.used[client] == 0 {
		delete(s.used, client)
	}
}

// movingReader and movingWriter allow long transfers but drop stalled ones.
type movingReader struct {
	io.Reader
	rc  *http.ResponseController
	end time.Time
}

func (m *movingReader) Read(p []byte) (int, error) {
	t := time.Now().Add(stallTimeout)
	if t.After(m.end) {
		t = m.end
	}
	m.rc.SetReadDeadline(t)
	return m.Reader.Read(p)
}

type movingWriter struct {
	http.ResponseWriter
	rc *http.ResponseController
}

func (m *movingWriter) Write(p []byte) (int, error) {
	m.rc.SetWriteDeadline(time.Now().Add(stallTimeout))
	return m.ResponseWriter.Write(p)
}
