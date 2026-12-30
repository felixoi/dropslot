package app

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// `dropslot manage` is the second part, for a network the public server can't
// reach. People log in there through an OpenID Connect provider, and turn their
// access to the drop page on and off. It sends the result to the public server,
// always as a whole, so the two can't drift apart.

const (
	minPasswordSize = 10
	resendAfter     = 15 * time.Minute // in case the public server lost its data
	stateCookie     = "__Host-dropslot-login"
)

type manageConfig struct {
	Listen, DataDir, Title       string
	URL                          string   // of this page
	Server                       string   // the public one
	Token                        string   // for the public server
	Users                        []member // who may turn it on, and their destinations
	Issuer, ClientID, Secret     string
	SessionIdle, SessionMax      time.Duration
	TrustedProxy, ClientIPHeader string
}

func loadManageConfig(getenv func(string) string) (*manageConfig, error) {
	var errs []error
	str := func(name, def string) string {
		v, err := setting(getenv, name)
		if err != nil {
			errs = append(errs, err)
		}
		if v == "" {
			return def
		}
		return v
	}
	need := func(name string) string {
		v := str(name, "")
		if v == "" {
			errs = append(errs, fmt.Errorf("DROPSLOT_%s is missing", name))
		}
		return v
	}
	address := func(name string) string {
		v := need(name)
		if v != "" && !secureURL(v) {
			errs = append(errs, fmt.Errorf("DROPSLOT_%s: want an address with https://", name))
		}
		return v
	}
	c := &manageConfig{
		Listen: str("LISTEN", ":8080"), DataDir: str("DATA_DIR", "/data"), Title: str("TITLE", "Drop files"),
		URL: strings.TrimRight(address("URL"), "/"), Server: strings.TrimRight(address("SERVER"), "/"), Token: need("MANAGE_TOKEN"),
		Issuer: address("OIDC_ISSUER"), ClientID: need("OIDC_CLIENT_ID"), Secret: need("OIDC_CLIENT_SECRET"),
		SessionIdle: 30 * time.Minute, SessionMax: 12 * time.Hour,
		TrustedProxy: str("TRUSTED_PROXY", ""), ClientIPHeader: str("CLIENT_IP_HEADER", ""),
	}
	var err error
	if c.Users, err = readMembers(strings.NewReader(need("USERS"))); err == nil {
		_, err = checkMembers(c.Users)
	}
	for _, u := range c.Users {
		if u.PasswordHash != "" {
			err = errors.Join(err, fmt.Errorf("%s has a password hash, people choose their password themselves", u.Username))
		}
	}
	if err != nil {
		errs = append(errs, fmt.Errorf("DROPSLOT_USERS: %w", err))
	}
	return c, errors.Join(errs...)
}

// access exists for people who turned it on.
type access struct {
	PasswordHash string    `json:"password_hash"`
	Since        time.Time `json:"since"`
}

type manager struct {
	cfg      *manageConfig
	path     string // access.json in the data folder
	sessions *sessions
	client   *clientIP
	oidc     *oidcClient
	http     *http.Client
	now      func() time.Time

	sending sync.Mutex // one after the other, or an old list could arrive last

	mu            sync.Mutex
	given         map[string]access // by username
	version, sent int               // equal: the public server has everything
	sentAt        time.Time
	problem       string // why the last sending failed
}

func newManager(cfg *manageConfig) (*manager, error) {
	web := &http.Client{
		Timeout: 15 * time.Second,
		// Neither the provider nor the server redirects, and secrets must not follow.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	m := &manager{
		cfg: cfg, path: filepath.Join(cfg.DataDir, "access.json"),
		sessions: &sessions{byHash: map[[32]byte]*session{}, idle: cfg.SessionIdle, max: cfg.SessionMax, now: time.Now},
		client:   newClientIP(cfg.TrustedProxy, cfg.ClientIPHeader),
		oidc: &oidcClient{
			issuer: cfg.Issuer, id: cfg.ClientID, secret: cfg.Secret, redirect: cfg.URL + "/callback",
			http: web, now: time.Now, pending: map[string]oidcLogin{},
		},
		http: web, now: time.Now, given: map[string]access{}, version: 1,
	}
	b, err := os.ReadFile(m.path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	} else if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &m.given); err != nil {
		return nil, fmt.Errorf("%s: %w", m.path, err)
	}
	// Who is no longer listed starts again if they come back.
	before := len(m.given)
	maps.DeleteFunc(m.given, func(name string, _ access) bool { return m.listed(name) == nil })
	if len(m.given) != before {
		return m, saveJSON(m.path, m.given)
	}
	return m, nil
}

func (m *manager) listed(username string) *member {
	if i := slices.IndexFunc(m.cfg.Users, func(u member) bool { return u.Username == username }); i >= 0 {
		return &m.cfg.Users[i]
	}
	return nil
}

func Manage() error {
	cfg, err := loadManageConfig(os.Getenv)
	if err != nil {
		return err
	}
	m, err := newManager(cfg)
	if err != nil {
		return err
	}
	return listen(cfg.Listen, m.handler(), m.work)
}

// work repeats what failed, every minute.
func (m *manager) work(ctx context.Context) {
	for {
		m.mu.Lock()
		due := m.sent != m.version || m.now().Sub(m.sentAt) >= resendAfter
		m.mu.Unlock()
		if due {
			m.trySend(ctx)
		}
		select {
		case <-time.After(time.Minute):
		case <-ctx.Done():
			return
		}
	}
}

// trySend logs when sending starts to fail, and when it works again.
func (m *manager) trySend(ctx context.Context) {
	text := ""
	if err := m.send(ctx); err != nil {
		text = err.Error()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if text != m.problem && text != "" {
		slog.Error("could not send the users to the public server, so people who were removed or turned it off may still "+
			"have access there; trying again every minute", "err", text)
	} else if text != m.problem {
		slog.Info("the public server has all users again")
	}
	m.problem = text
}

// send gives the public server the complete list. People who turned access off
// stay on it without a password, so files that still wait there can be fetched.
func (m *manager) send(ctx context.Context) error {
	m.sending.Lock()
	defer m.sending.Unlock()
	m.mu.Lock()
	version, list := m.version, slices.Clone(m.cfg.Users)
	for i := range list {
		list[i].PasswordHash = m.given[list[i].Username].PasswordHash
	}
	m.mu.Unlock()
	body, err := json.Marshal(list)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, m.cfg.Server+"/manage/v1/users", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+m.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "dropslot")
	res, err := m.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		text, _ := io.ReadAll(io.LimitReader(res.Body, 300))
		return fmt.Errorf("the server answered %s: %s", res.Status, bytes.TrimSpace(text))
	}
	m.mu.Lock()
	m.sent, m.sentAt = version, m.now()
	m.mu.Unlock()
	return nil
}

// update changes who has access, saves it and sends it. If only the sending
// fails, work repeats it.
func (m *manager) update(ctx context.Context, change func(map[string]access)) error {
	m.mu.Lock()
	next := maps.Clone(m.given)
	change(next)
	if err := saveJSON(m.path, next); err != nil {
		m.mu.Unlock()
		return err
	}
	m.given = next
	m.version++
	m.mu.Unlock()
	m.trySend(context.WithoutCancel(ctx)) // also if the browser goes away
	return nil
}

func (m *manager) handler() http.Handler {
	mux := http.NewServeMux()
	serveFiles(mux, map[string]string{"/{$}": "manage.html", "/manage.js": "manage.js"})
	mux.HandleFunc("GET /login", m.login)
	mux.HandleFunc("GET /callback", m.callback)
	mux.HandleFunc("GET /api/info", m.info)
	mux.HandleFunc("POST /api/on", m.sessions.guard(m.on))
	mux.HandleFunc("POST /api/off", m.sessions.guard(m.off))
	mux.HandleFunc("POST /api/logout", m.sessions.guard(m.logout))
	return common(http.NewCrossOriginProtection().Handler(mux))
}

func (m *manager) login(w http.ResponseWriter, r *http.Request) {
	state, address, err := m.oidc.begin(r.Context(), m.client.of(r))
	if err != nil {
		slog.Error("login doesn't work", "err", err)
		http.Redirect(w, r, "/?error=provider", http.StatusSeeOther)
		return
	}
	// Lax: the provider sends the browser back from another site.
	setCookie(w, stateCookie, state, int(loginTime.Seconds()), http.SameSiteLaxMode)
	http.Redirect(w, r, address, http.StatusSeeOther)
}

func (m *manager) callback(w http.ResponseWriter, r *http.Request) {
	setCookie(w, stateCookie, "", -1, http.SameSiteLaxMode)
	back := func(problem string) { http.Redirect(w, r, "/?error="+problem, http.StatusSeeOther) }
	q := r.URL.Query()
	cookie, err := r.Cookie(stateCookie)
	// Only the browser that started the login may finish it.
	if err != nil || q.Get("state") == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(q.Get("state"))) != 1 {
		back("again")
		return
	}
	if q.Get("error") != "" {
		slog.Warn("the provider refused a login", "error", q.Get("error"))
		back("refused")
		return
	}
	name, err := m.oidc.finish(r.Context(), q.Get("state"), q.Get("code"))
	if err != nil {
		slog.Error("login failed", "err", err)
		back("again")
		return
	}
	// Exactly as listed: "Anna" or a lookalike could be another account than "anna".
	if m.listed(name) == nil {
		slog.Warn("login by someone who isn't listed", "user", name)
		back("refused")
		return
	}
	m.sessions.drop(r)
	value, _ := m.sessions.create(m.client.of(r), name)
	setCookie(w, cookieName, value, 0, http.SameSiteStrictMode)
	slog.Info("login", "user", name)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (m *manager) info(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"title": m.cfg.Title}
	if sess := m.sessions.get(r); sess != nil {
		out["session"] = m.state(sess)
	}
	reply(w, http.StatusOK, out)
}

func (m *manager) state(sess *session) map[string]any {
	labels := []string{}
	for _, d := range m.listed(sess.user).Destinations {
		labels = append(labels, d.Label)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]any{
		"csrf": sess.csrf, "username": sess.user, "destinations": labels, "server": m.cfg.Server,
		"on": false, "sent": m.sent == m.version,
	}
	if a, ok := m.given[sess.user]; ok {
		out["on"], out["since"] = true, a.Since
	}
	return out
}

func checkPassword(username, password string) error {
	switch {
	case utf8.RuneCountInString(password) < minPasswordSize:
		return fmt.Errorf("use at least %d characters", minPasswordSize)
	case len(password) > maxPasswordSize:
		return errors.New("this password is too long")
	case strings.Contains(strings.ToLower(password), username):
		return errors.New("the password must not contain your username")
	}
	return nil
}

func (m *manager) on(w http.ResponseWriter, r *http.Request, sess *session) {
	var in struct{ Password string }
	if !readJSON(w, r, &in) {
		return
	}
	if err := checkPassword(sess.user, in.Password); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := hashPassword(in.Password)
	if err == nil {
		err = m.update(r.Context(), func(given map[string]access) {
			a := given[sess.user]
			if a.PasswordHash = hash; a.Since.IsZero() {
				a.Since = m.now().UTC().Truncate(time.Second)
			}
			given[sess.user] = a
		})
	}
	if err != nil {
		failWith(w, err)
		return
	}
	slog.Info("access turned on, or password changed", "user", sess.user)
	reply(w, http.StatusOK, m.state(sess))
}

func (m *manager) off(w http.ResponseWriter, r *http.Request, sess *session) {
	if err := m.update(r.Context(), func(given map[string]access) { delete(given, sess.user) }); err != nil {
		failWith(w, err)
		return
	}
	slog.Info("access turned off", "user", sess.user)
	reply(w, http.StatusOK, m.state(sess))
}

func (m *manager) logout(w http.ResponseWriter, r *http.Request, _ *session) {
	m.sessions.drop(r)
	setCookie(w, cookieName, "", -1, http.SameSiteStrictMode)
	w.WriteHeader(http.StatusNoContent)
}
