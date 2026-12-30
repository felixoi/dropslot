package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	manageToken = "token-for-managing"
	ownPassword = "my own long password"
)

func usersJSON(names ...string) string {
	list := []member{}
	for _, n := range names {
		list = append(list, member{Username: n, Destinations: []memberDestination{
			{ID: n + "-documents", Label: "Documents", TokenSHA256: hexSum([]byte("token-" + n))},
		}})
	}
	raw, _ := json.Marshal(list)
	return string(raw)
}

func newManagedEnv(t *testing.T) *env {
	return newEnv(t, map[string]string{
		"DROPSLOT_PASSWORD_HASH": "", "DROPSLOT_DESTINATIONS": "", "DROPSLOT_MANAGE_TOKEN_SHA256": hexSum([]byte(manageToken)),
	})
}

// provider is a tiny OpenID Connect provider that logs everyone in as user.
type provider struct {
	*httptest.Server
	mu     sync.Mutex
	user   string
	refuse bool
	asked  url.Values
	claims func(map[string]any)
	bad    string // what the token endpoint found wrong
}

func newProvider(t *testing.T) *provider {
	p := &provider{user: "anna"}
	mux := http.NewServeMux()
	p.Server = httptest.NewTLSServer(mux)
	t.Cleanup(p.Close)
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, map[string]string{"issuer": p.URL, "authorization_endpoint": p.URL + "/auth?tenant=1",
			"token_endpoint": p.URL + "/token", "userinfo_endpoint": p.URL + "/userinfo"})
	})
	mux.HandleFunc("GET /auth", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.asked = r.URL.Query()
		back := url.Values{"state": {p.asked.Get("state")}, "code": {"the-code"}}
		if p.refuse {
			back = url.Values{"state": {p.asked.Get("state")}, "error": {"access_denied"}}
		}
		http.Redirect(w, r, p.asked.Get("redirect_uri")+"?"+back.Encode(), http.StatusSeeOther)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		id, secret, _ := r.BasicAuth()
		challenge, _ := base64.RawURLEncoding.DecodeString(p.asked.Get("code_challenge"))
		if id != "drop" || secret != "s3cret%2F" || r.FormValue("code") != "the-code" || r.FormValue("redirect_uri") != p.asked.Get("redirect_uri") ||
			fmt.Sprintf("%x", challenge) != hexSum([]byte(r.FormValue("code_verifier"))) || p.asked.Get("tenant") != "1" {
			p.bad = fmt.Sprint(id, r.Form)
			fail(w, 401, "no")
			return
		}
		claims := map[string]any{"iss": p.URL, "sub": "subject-1", "aud": []string{"drop"}, "nonce": p.asked.Get("nonce"), "exp": time.Now().Add(time.Hour).Unix()}
		if p.claims != nil {
			p.claims(claims)
		}
		raw, _ := json.Marshal(claims)
		reply(w, 200, map[string]string{"access_token": "at", "id_token": "e30." + base64.RawURLEncoding.EncodeToString(raw) + ".x"})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at" {
			fail(w, 401, "no")
			return
		}
		reply(w, 200, map[string]string{"sub": "subject-1", "preferred_username": p.user})
	})
	return p
}

type home struct {
	t    *testing.T
	m    *manager
	ts   *httptest.Server
	vars map[string]string
}

func newHome(t *testing.T, e *env, p *provider, names ...string) *home {
	h := &home{t: t, vars: map[string]string{
		"DROPSLOT_DATA_DIR": t.TempDir(), "DROPSLOT_SERVER": e.ts.URL, "DROPSLOT_MANAGE_TOKEN": manageToken,
		"DROPSLOT_USERS": usersJSON(names...), "DROPSLOT_OIDC_ISSUER": p.URL, "DROPSLOT_OIDC_CLIENT_ID": "drop", "DROPSLOT_OIDC_CLIENT_SECRET": "s3cret/",
	}}
	h.start()
	return h
}

func (h *home) start() {
	h.t.Helper()
	var handler http.Handler
	h.ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	h.t.Cleanup(h.ts.Close)
	h.vars["DROPSLOT_URL"] = h.ts.URL + "/"
	cfg, err := loadManageConfig(func(k string) string { return h.vars[k] })
	if err != nil {
		h.t.Fatal(err)
	}
	if h.m, err = newManager(cfg); err != nil {
		h.t.Fatal(err)
	}
	h.m.http.Transport = h.ts.Client().Transport // trusts all test servers
	handler = h.m.handler()
}

// visitor is someone's browser on the home page.
type visitor struct {
	*home
	c    *http.Client
	csrf string
}

func (h *home) visitor() *visitor {
	jar, _ := cookiejar.New(nil)
	return &visitor{home: h, c: &http.Client{Transport: h.ts.Client().Transport, Jar: jar}}
}

func (v *visitor) call(method, path, body string) (int, string) {
	v.t.Helper()
	req, _ := http.NewRequest(method, v.ts.URL+path, strings.NewReader(body))
	req.Header.Set("X-CSRF-Token", v.csrf)
	res, err := v.c.Do(req)
	if err != nil {
		v.t.Fatal(err)
	}
	defer res.Body.Close()
	var out bytes.Buffer
	out.ReadFrom(res.Body)
	return res.StatusCode, out.String()
}

// login returns the error in the address it ends at, if any.
func (v *visitor) login() string {
	v.t.Helper()
	res, err := v.c.Get(v.ts.URL + "/login")
	if err != nil {
		v.t.Fatal(err)
	}
	res.Body.Close()
	_, out := v.call("GET", "/api/info", "")
	var info struct{ Session struct{ Csrf string } }
	json.Unmarshal([]byte(out), &info)
	v.csrf = info.Session.Csrf
	return res.Request.URL.Query().Get("error")
}

func (h *home) signedIn() *visitor {
	h.t.Helper()
	v := h.visitor()
	if problem := v.login(); problem != "" || v.csrf == "" {
		h.t.Fatalf("login: %q", problem)
	}
	return v
}

func (b *browser) userLogin(name, password string) int {
	in, _ := json.Marshal(map[string]string{"username": name, "password": password})
	code, out, _ := b.do("POST", "/api/login", bytes.NewReader(in), nil)
	var s struct{ Csrf string }
	if json.Unmarshal(out, &s); s.Csrf != "" {
		b.csrf = s.Csrf
	}
	return code
}

func TestTurnOnChangeAndOff(t *testing.T) {
	t.Parallel()
	e, p := newManagedEnv(t), newProvider(t)
	h := newHome(t, e, p, "anna", "ben")
	if err := h.m.send(context.Background()); err != nil {
		t.Fatal(err)
	}
	if code := e.browser().userLogin("anna", ""); code != 401 {
		t.Fatalf("login before turning it on: %d", code)
	}
	v := h.signedIn()
	if _, out := v.call("GET", "/api/info", ""); !strings.Contains(out, `"on":false`) || !strings.Contains(out, `"Documents"`) {
		t.Errorf("%s", out)
	}
	if err := checkPassword("anna", "ten chars!"); err != nil {
		t.Errorf("10 characters: %v", err)
	}
	for bad, why := range map[string]string{"nine char": "10 characters", "ANNA is my name": "username", strings.Repeat("x", 2000): "too long"} {
		if code, out := v.call("POST", "/api/on", `{"password":"`+bad+`"}`); code != 400 || !strings.Contains(out, why) {
			t.Errorf("%.20s: %d %s", bad, code, out)
		}
	}
	if code, out := v.call("POST", "/api/on", `{"password":"`+ownPassword+`"}`); code != 200 || !strings.Contains(out, `"on":true`) || !strings.Contains(out, `"sent":true`) {
		t.Fatalf("%d %s", code, out)
	}
	b := e.browser()
	if code := b.userLogin(" Anna ", ownPassword); code != 200 {
		t.Fatalf("login: %d", code)
	}
	if out := string(b.want(200, "GET", "/api/info", nil, nil)); !strings.Contains(out, "anna-documents") || strings.Contains(out, "ben") {
		t.Errorf("%s", out)
	}
	if code, _ := b.begin("ben-documents", "a", 1); code != 400 {
		t.Errorf("upload to someone else: %d", code)
	}
	b.upload("anna-documents", "a.pdf", []byte("a"))
	if len(e.listed("token-anna")) != 1 || len(e.listed("token-ben")) != 0 {
		t.Error("file is in the wrong place")
	}

	// Sending the same again changes nothing; a new password logs out everywhere.
	h.m.send(context.Background())
	if code, _ := b.begin("anna-documents", "b", 0); code != 201 {
		t.Errorf("logged out without a reason: %d", code)
	}
	since := h.m.given["anna"].Since
	if code, out := v.call("POST", "/api/on", `{"password":"another long password"}`); code != 200 {
		t.Fatalf("%d %s", code, out)
	}
	if h.m.given["anna"].Since != since {
		t.Error("changing the password changed the date")
	}
	if code, _ := b.begin("anna-documents", "b", 1); code != 401 {
		t.Errorf("still logged in after a new password: %d", code)
	}
	if e.browser().userLogin("anna", ownPassword) != 401 || b.userLogin("anna", "another long password") != 200 {
		t.Error("the wrong password works")
	}
	if code, out := v.call("POST", "/api/off", ""); code != 200 || !strings.Contains(out, `"on":false`) {
		t.Fatalf("%d %s", code, out)
	}
	if code, _ := b.begin("anna-documents", "b", 1); code != 401 {
		t.Errorf("still logged in after turning it off: %d", code)
	}
	if e.browser().userLogin("anna", "another long password") != 401 {
		t.Error("login works after turning it off")
	}
	// What was sent before can still be fetched.
	if len(e.listed("token-anna")) != 1 {
		t.Error("file is lost")
	}
}

func TestBothSidesSurviveRestarts(t *testing.T) {
	t.Parallel()
	e, p := newManagedEnv(t), newProvider(t)
	h := newHome(t, e, p, "anna", "ben")
	on := `{"password":"` + ownPassword + `"}`
	if code, out := h.signedIn().call("POST", "/api/on", on); code != 200 {
		t.Fatalf("%d %s", code, out)
	}
	e.start()
	if code := e.browser().userLogin("anna", ownPassword); code != 200 {
		t.Errorf("public server restarted: %d", code)
	}
	for _, path := range []string{h.m.path, filepath.Join(e.cfg.DataDir, "users.json")} {
		raw, err := os.ReadFile(path)
		if st, _ := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 || strings.Contains(string(raw), ownPassword) {
			t.Errorf("%s: %v", path, err)
		}
	}

	// The public server is away: the change is kept and sent later.
	h.vars["DROPSLOT_SERVER"] = "https://localhost:1"
	h.start()
	v := h.signedIn()
	if code, out := v.call("POST", "/api/on", `{"password":"another long password"}`); code != 200 || !strings.Contains(out, `"sent":false`) {
		t.Fatalf("%d %s", code, out)
	}
	h.m.cfg.Server = e.ts.URL
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { h.m.work(ctx); close(done) }()
	for range 100 {
		if _, out := v.call("GET", "/api/info", ""); strings.Contains(out, `"sent":true`) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	<-done
	if code := e.browser().userLogin("anna", "another long password"); code != 200 {
		t.Errorf("change never arrived: %d", code)
	}

	// Someone who is no longer listed loses access, and starts again later.
	h.vars["DROPSLOT_SERVER"] = e.ts.URL
	for _, names := range [][]string{{"ben"}, {"anna", "ben"}} {
		h.vars["DROPSLOT_USERS"] = usersJSON(names...)
		h.start()
		if err := h.m.send(context.Background()); err != nil {
			t.Fatal(err)
		}
		if code := e.browser().userLogin("anna", "another long password"); code != 401 {
			t.Errorf("listed %v: %d", names, code)
		}
	}
	os.WriteFile(h.m.path, []byte("{damaged"), 0o600)
	if _, err := newManager(h.m.cfg); err == nil {
		t.Error("started with damaged data")
	}
}

func TestHomeLogin(t *testing.T) {
	t.Parallel()
	e, p := newManagedEnv(t), newProvider(t)
	h := newHome(t, e, p, "anna", "kim")
	for name, c := range map[string]struct {
		set  func()
		want string
	}{
		"fine":           {func() {}, ""},
		"not listed":     {func() { p.user = "ben" }, "refused"},
		"capital letter": {func() { p.user = "Anna" }, "refused"},
		"space":          {func() { p.user = "anna " }, "refused"},
		"lookalike":      {func() { p.user = "\u212Aim" }, "refused"}, // the Kelvin sign, k in lower case
		"refused":        {func() { p.refuse = true }, "refused"},
		"other nonce":    {func() { p.claims = func(c map[string]any) { c["nonce"] = "x" } }, "again"},
		"other audience": {func() { p.claims = func(c map[string]any) { c["aud"] = "other" } }, "again"},
		"other issuer":   {func() { p.claims = func(c map[string]any) { c["iss"] = "https://evil.example" } }, "again"},
		"expired":        {func() { p.claims = func(c map[string]any) { c["exp"] = 1 } }, "again"},
		"other subject":  {func() { p.claims = func(c map[string]any) { c["sub"] = "subject-2" } }, "again"},
	} {
		p.user, p.refuse, p.claims = "anna", false, nil
		c.set()
		v := h.visitor()
		if got := v.login(); got != c.want || (v.csrf == "") != (c.want != "") {
			t.Errorf("%s: %q, session %v %s", name, got, v.csrf != "", p.bad)
		}
	}
	p.user, p.refuse, p.claims = "anna", false, nil

	// Someone else's login can't be finished in this browser, and none twice.
	open := len(h.m.oidc.pending)
	other := h.visitor()
	other.c.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if r.URL.Path == "/callback" {
			return http.ErrUseLastResponse
		}
		return nil
	}
	res, err := other.c.Get(h.ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	finish := strings.TrimPrefix(res.Header.Get("Location"), h.ts.URL)
	victim := h.visitor()
	victim.call("GET", finish, "")
	if _, out := victim.call("GET", "/api/info", ""); strings.Contains(out, "session") {
		t.Error("logged in through someone else's login")
	}
	if len(h.m.oidc.pending) != open+1 {
		t.Fatalf("%d logins open", len(h.m.oidc.pending))
	}
	h.m.oidc.finish(context.Background(), p.asked.Get("state"), "the-code")
	if _, err := h.m.oidc.finish(context.Background(), p.asked.Get("state"), "the-code"); err == nil {
		t.Error("a login works twice")
	}

	v := h.signedIn()
	token := v.csrf
	v.csrf = ""
	for _, path := range []string{"/api/on", "/api/off", "/api/logout"} {
		if code, _ := v.call("POST", path, "{}"); code != 403 {
			t.Errorf("%s without CSRF token: %d", path, code)
		}
		if code, _ := h.visitor().call("POST", path, "{}"); code != 401 {
			t.Errorf("%s without login: %d", path, code)
		}
	}
	v.csrf = token
	if code, _ := v.call("POST", "/api/logout", ""); code != 204 {
		t.Errorf("logout: %d", code)
	}
	if code, _ := v.call("POST", "/api/off", ""); code != 401 {
		t.Errorf("after logout: %d", code)
	}
}

func TestManageAPI(t *testing.T) {
	t.Parallel()
	e := newManagedEnv(t)
	send := func(token, body string) (int, string) {
		code, out, _ := e.browser().do("PUT", "/manage/v1/users", strings.NewReader(body), bearer(token))
		return code, string(out)
	}
	good := usersJSON("anna")
	if code, out := send(manageToken, good); code != 204 {
		t.Fatalf("%d %s", code, out)
	}
	for _, token := range []string{"", "wrong", "token-anna"} {
		if code, _ := send(token, "[]"); code != 401 {
			t.Errorf("token %q: %d", token, code)
		}
	}
	for body, want := range map[string]string{
		`{`: "malformed", `[{"username":"A b","destinations":[]}]`: "username", `[{"username":"a","admin":true}]`: "unknown field",
		`[{"username":"a"},{"username":"a"}]`:                                      "repeated",
		`[{"username":"a","password_hash":"plain"}]`:                               "password hash",
		strings.Replace(good, hexSum([]byte("token-anna")), "12", 1):               "64 hex",
		good[:len(good)-1] + "," + strings.Replace(good, `"anna"`, `"ben"`, 1)[1:]: "repeated destination",
	} {
		if code, out := send(manageToken, body); code != 400 || !strings.Contains(out, want) {
			t.Errorf("%s: %d %s", body, code, out)
		}
	}
	if len(e.listed("token-anna")) != 0 { // still valid after all the bad lists
		t.Error("files")
	}
	newEnv(t, nil).browser().want(404, "PUT", "/manage/v1/users", strings.NewReader("[]"), bearer(manageToken))
}

func TestGuessLimitPerUser(t *testing.T) {
	t.Parallel()
	s := newManagedEnv(t).srv
	try := func(i int, name string) bool {
		return s.guess(httptest.NewRecorder(), fmt.Sprint("client", i), name) != nil
	}
	for i := range guessesPerUser {
		if !try(i, []string{"anna", " ANNA"}[i%2]) {
			t.Fatalf("blocked at %d", i)
		}
	}
	if try(1000, "anna") {
		t.Error("no limit for one user from many addresses")
	}
	if !try(1001, "ben") {
		t.Error("others are blocked too")
	}
}

func TestGuessLimitPerNetwork(t *testing.T) {
	t.Parallel()
	s := newManagedEnv(t).srv
	try := func(client, name string) bool { return s.guess(httptest.NewRecorder(), client, name) != nil }
	for i := range 1000 { // one IPv6 customer with many /64 networks
		if got := try(fmt.Sprintf("2001:db8:1:%x::/64", i), "anna"); got != (i < guessesPerNet) {
			t.Fatalf("guess %d: %v", i, got)
		}
	}
	if n := len(s.guesses.attempts); n != guessesPerNet {
		t.Errorf("refused attempts count: %d", n)
	}
	if !try("2001:db8:2:1::/64", "anna") || !try("203.0.113.9", "anna") {
		t.Error("others are blocked too")
	}
}

func TestPendingLoginsPerClient(t *testing.T) {
	t.Parallel()
	h := newHome(t, newManagedEnv(t), newProvider(t), "anna")
	state, _, err := h.m.oidc.begin(context.Background(), "someone")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 * maxPending {
		h.m.oidc.begin(context.Background(), "attacker")
	}
	if _, ok := h.m.oidc.pending[state]; !ok || len(h.m.oidc.pending) != 1+maxPendingPerClient {
		t.Errorf("login still there: %v, %d open", ok, len(h.m.oidc.pending))
	}
}

func TestDestinationChangesHands(t *testing.T) {
	t.Parallel()
	e := newManagedEnv(t)
	list := func(owner string) {
		t.Helper()
		members := []member{{Username: "anna", PasswordHash: testHash}, {Username: "ben", PasswordHash: testHash}}
		for i := range members {
			members[i].Destinations = []memberDestination{{ID: members[i].Username, Label: "Own", TokenSHA256: hexSum([]byte(members[i].Username))}}
			if members[i].Username == owner {
				members[i].Destinations = append(members[i].Destinations, memberDestination{ID: "scans", Label: "Scans", TokenSHA256: hexSum([]byte("scans-" + owner))})
			}
		}
		raw, _ := json.Marshal(members)
		e.browser().want(204, "PUT", "/manage/v1/users", bytes.NewReader(raw), bearer(manageToken))
	}
	list("anna")
	b := e.browser()
	if code := b.userLogin("anna", testPassword); code != 200 {
		t.Fatal(code)
	}
	id := b.upload("scans", "private.pdf", []byte("a"))
	_, open := b.begin("scans", "late.pdf", 0)
	list("ben")
	if code, out, _ := b.do("POST", "/api/uploads/"+open+"/finish", nil, nil); code != 409 || !strings.Contains(string(out), "destination changed") {
		t.Errorf("finished for a withdrawn destination: %d %s", code, out)
	}
	e.start() // the owner is stored with the file
	if files := e.listed("scans-ben"); len(files) != 0 {
		t.Errorf("the new owner sees %v", files)
	}
	for _, method := range []string{"GET", "DELETE"} {
		e.browser().want(404, method, "/fetch/v1/files/"+id, nil, bearer("scans-ben"))
	}
	list("anna")
	if len(e.listed("scans-anna")) != 1 {
		t.Error("file is lost")
	}
	e.srv.store.files[id].Owner = "" // stored by an older version
	if len(e.listed("scans-anna")) != 1 {
		t.Error("older file is lost")
	}
}

func TestManageConfigErrors(t *testing.T) {
	t.Parallel()
	_, err := loadManageConfig(func(k string) string {
		return map[string]string{"DROPSLOT_URL": "http://drop.example.com",
			"DROPSLOT_USERS": `[{"username":"a","password_hash":"` + testHash + `"}]`}[k]
	})
	for _, want := range []string{"DROPSLOT_URL: want", "SERVER is missing", "MANAGE_TOKEN", "OIDC_ISSUER", "OIDC_CLIENT_SECRET", "choose their password"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("no complaint about %s: %v", want, err)
		}
	}
	_, err = loadConfig(func(k string) string {
		return map[string]string{"DROPSLOT_MANAGE_TOKEN_SHA256": "1", "DROPSLOT_PASSWORD_HASH": testHash}[k]
	})
	for _, want := range []string{"MANAGE_TOKEN_SHA256: want", "set either"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("no complaint about %s: %v", want, err)
		}
	}
}
