package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// oidcClient logs people in through an OpenID Connect provider such as
// Authelia: authorization code flow with PKCE, state and nonce.
type oidcClient struct {
	issuer, id, secret string
	redirect           string
	http               *http.Client
	now                func() time.Time

	mu       sync.Mutex
	provider *oidcProvider
	pending  map[string]oidcLogin // by state
}

type oidcProvider struct {
	Issuer        string `json:"issuer"`
	Authorization string `json:"authorization_endpoint"`
	Token         string `json:"token_endpoint"`
	Userinfo      string `json:"userinfo_endpoint"`
}

type oidcLogin struct {
	nonce, verifier string
	started         time.Time
	client          string
}

const (
	loginTime           = 10 * time.Minute // to enter a password and a second factor
	maxPending          = 1000
	maxPendingPerClient = 20
)

func secureURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Host != "" && (u.Scheme == "https" || u.Scheme == "http" && u.Hostname() == "localhost")
}

func (c *oidcClient) getJSON(req *http.Request, v any) error {
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", req.URL.Path, res.Status)
	}
	return json.Unmarshal(body, v)
}

// discover asks the provider for its addresses, once.
func (c *oidcClient) discover(ctx context.Context) (*oidcProvider, error) {
	c.mu.Lock()
	known := c.provider
	c.mu.Unlock()
	if known != nil {
		return known, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	p := &oidcProvider{}
	if err := c.getJSON(req, p); err != nil {
		return nil, err
	}
	if p.Issuer != c.issuer || !secureURL(p.Authorization) || !secureURL(p.Token) || !secureURL(p.Userinfo) {
		return nil, fmt.Errorf("the provider calls itself %q, or its addresses aren't HTTPS", p.Issuer)
	}
	c.mu.Lock()
	c.provider = p
	c.mu.Unlock()
	return p, nil
}

// begin returns the state, which the browser must bring back, and where to send it.
func (c *oidcClient) begin(ctx context.Context, client string) (state, address string, err error) {
	p, err := c.discover(ctx)
	if err != nil {
		return "", "", err
	}
	state = randomToken()
	login := oidcLogin{nonce: randomToken(), verifier: randomToken(), started: c.now(), client: client}
	c.mu.Lock()
	// A client that opens too many ends its own oldest one, not somebody else's.
	oldest, ownOldest, own := "", "", 0
	for s, l := range c.pending {
		if c.now().Sub(l.started) >= loginTime {
			delete(c.pending, s)
			continue
		}
		if oldest == "" || l.started.Before(c.pending[oldest].started) {
			oldest = s
		}
		if l.client == client {
			own++
			if ownOldest == "" || l.started.Before(c.pending[ownOldest].started) {
				ownOldest = s
			}
		}
	}
	if own >= maxPendingPerClient {
		delete(c.pending, ownOldest)
	} else if len(c.pending) >= maxPending {
		delete(c.pending, oldest)
	}
	c.pending[state] = login
	c.mu.Unlock()
	challenge := sha256.Sum256([]byte(login.verifier))
	u, err := url.Parse(p.Authorization)
	if err != nil {
		return "", "", err
	}
	q := u.Query()
	for k, v := range map[string]string{
		"response_type": "code", "client_id": c.id, "redirect_uri": c.redirect, "scope": "openid profile",
		"state": state, "nonce": login.nonce,
		"code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:]), "code_challenge_method": "S256",
	} {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return state, u.String(), nil
}

// finish trades the code for the username. Each state works once.
func (c *oidcClient) finish(ctx context.Context, state, code string) (username string, err error) {
	c.mu.Lock()
	login, ok := c.pending[state]
	delete(c.pending, state)
	c.mu.Unlock()
	if !ok || c.now().Sub(login.started) >= loginTime {
		return "", errors.New("unknown or expired login")
	}
	p, err := c.discover(ctx)
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {c.redirect}, "code_verifier": {login.verifier}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(c.id), url.QueryEscape(c.secret))
	var tokens struct {
		ID     string `json:"id_token"`
		Access string `json:"access_token"`
	}
	if err := c.getJSON(req, &tokens); err != nil {
		return "", err
	}
	subject, err := c.checkIDToken(tokens.ID, login.nonce)
	if err != nil {
		return "", err
	}
	if req, err = http.NewRequestWithContext(ctx, http.MethodGet, p.Userinfo, nil); err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+tokens.Access)
	var info struct {
		Subject  string `json:"sub"`
		Username string `json:"preferred_username"`
	}
	if err := c.getJSON(req, &info); err != nil {
		return "", err
	}
	if info.Subject != subject || info.Username == "" {
		return "", errors.New("the provider sent no username, or someone else's")
	}
	return info.Username, nil
}

// checkIDToken checks everything but the signature: the token comes straight
// from the provider over TLS, which vouches for it as well (OpenID Connect
// Core, 3.1.3.7, number 6).
func (c *oidcClient) checkIDToken(token, nonce string) (subject string, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed ID token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("malformed ID token")
	}
	var claims struct {
		Issuer   string   `json:"iss"`
		Subject  string   `json:"sub"`
		Audience audience `json:"aud"`
		Expires  float64  `json:"exp"`
		Nonce    string   `json:"nonce"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", errors.New("malformed ID token")
	}
	if claims.Issuer != c.issuer || claims.Subject == "" || !slices.Contains(claims.Audience, c.id) ||
		claims.Nonce != nonce || !c.now().Before(time.Unix(int64(claims.Expires), 0)) {
		return "", errors.New("the ID token is expired or for another login")
	}
	return claims.Subject, nil
}

// audience is one string or a list of them.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}
