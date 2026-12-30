package app

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// --- Password ---

const pbkdf2Iterations = 600_000 // OWASP recommendation for PBKDF2-HMAC-SHA256

// passwordHash is stored as pbkdf2-sha256:<iterations>:<salt>:<key>, base64url
// without padding. No "$", so it survives compose files and shells unescaped.
type passwordHash struct {
	iterations int
	salt, key  []byte
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, 32)
	if err != nil {
		return "", err
	}
	e := base64.RawURLEncoding
	return fmt.Sprintf("pbkdf2-sha256:%d:%s:%s", pbkdf2Iterations, e.EncodeToString(salt), e.EncodeToString(key)), nil
}

func parsePasswordHash(s string) (h passwordHash, err error) {
	bad := errors.New("missing or malformed hash")
	p := strings.Split(s, ":")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" {
		return h, bad
	}
	if h.iterations, err = strconv.Atoi(p[1]); err != nil || h.iterations < 100_000 || h.iterations > 10_000_000 {
		return h, errors.New("iterations must be 100000 to 10000000")
	}
	if h.salt, err = base64.RawURLEncoding.DecodeString(p[2]); err != nil || len(h.salt) < 16 {
		return h, bad
	}
	if h.key, err = base64.RawURLEncoding.DecodeString(p[3]); err != nil || len(h.key) != 32 {
		return h, bad
	}
	return h, nil
}

func (h passwordHash) matches(password string) bool {
	key, err := pbkdf2.Key(sha256.New, password, h.salt, h.iterations, len(h.key))
	return err == nil && subtle.ConstantTimeCompare(key, h.key) == 1
}

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func randomID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// --- Limiting password guesses ---

const (
	guessWindow     = 15 * time.Minute
	guessesPerIP    = 5
	guessesPerNet   = 10  // IPv6 only: one customer can have a whole /48, which is 65,536 clients
	guessesPerUser  = 30  // from all addresses together
	guessesOverall  = 600 // needs 120 IPv4 addresses or 60 IPv6 networks, so one visitor can't lock out the others
	maxPasswordSize = 1024
)

// limiter counts attempts, such as wrong passwords, in a sliding window. An
// attempt is counted before the password is checked, so parallel requests can't
// get extra guesses, and taken back when the password was right. The overall
// limit also bounds the size of the list.
type limiter struct {
	window        time.Duration
	each, overall int
	now           func() time.Time

	mu       sync.Mutex
	attempts []attempt
}

type attempt struct {
	who string // an address or a user
	at  time.Time
}

func (l *limiter) begin(who string) (undo func(), wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	keep := l.attempts[:0]
	var own []attempt
	for _, a := range l.attempts {
		if now.Sub(a.at) < l.window {
			keep = append(keep, a)
			if a.who == who {
				own = append(own, a)
			}
		}
	}
	l.attempts = keep
	if len(own) >= l.each {
		return nil, l.window - now.Sub(own[0].at)
	}
	if len(keep) >= l.overall {
		return nil, l.window - now.Sub(keep[0].at)
	}
	mine := attempt{who, now}
	l.attempts = append(l.attempts, mine)
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		for i, a := range l.attempts {
			if a == mine {
				l.attempts = append(l.attempts[:i], l.attempts[i+1:]...)
				return
			}
		}
	}, 0
}

// --- Sessions (memory only: a restart logs everyone out) ---

const (
	cookieName        = "__Host-dropslot"
	maxSessions       = 500
	sessionsPerClient = 20
)

type session struct {
	id, csrf      string
	client        string
	user          string // empty with one shared password
	created, used time.Time
}

type sessions struct {
	mu        sync.Mutex
	byHash    map[[32]byte]*session
	idle, max time.Duration
	now       func() time.Time
}

// create starts a session. A client that opens too many ends its own oldest
// one, not somebody else's.
func (s *sessions) create(client, user string) (cookie string, sess *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var oldest, ownOldest [32]byte
	own := 0
	for h, x := range s.byHash {
		if s.expired(x, now) {
			delete(s.byHash, h)
			continue
		}
		if o := s.byHash[oldest]; o == nil || x.used.Before(o.used) {
			oldest = h
		}
		if x.client == client {
			own++
			if o := s.byHash[ownOldest]; o == nil || x.used.Before(o.used) {
				ownOldest = h
			}
		}
	}
	if own >= sessionsPerClient {
		delete(s.byHash, ownOldest)
	} else if len(s.byHash) >= maxSessions {
		delete(s.byHash, oldest)
	}
	cookie = randomToken()
	sess = &session{id: randomID(), csrf: randomToken(), client: client, user: user, created: now, used: now}
	s.byHash[sha256.Sum256([]byte(cookie))] = sess
	return cookie, sess
}

func (s *sessions) expired(x *session, now time.Time) bool {
	return now.Sub(x.used) >= s.idle || now.Sub(x.created) >= s.max
}

// alive reports whether a session can still be used. The store calls it with
// its own lock held, so sessions must never call the store.
func (s *sessions) alive(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, x := range s.byHash {
		if x.id == id {
			return !s.expired(x, now)
		}
	}
	return false
}

func (s *sessions) get(r *http.Request) *session {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	h := sha256.Sum256([]byte(c.Value))
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.byHash[h]
	now := s.now()
	if x == nil {
		return nil
	}
	if s.expired(x, now) {
		delete(s.byHash, h)
		return nil
	}
	x.used = now
	return x
}

func (s *sessions) drop(r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.byHash, sha256.Sum256([]byte(c.Value)))
	}
}

// dropUser ends all sessions of a user.
func (s *sessions) dropUser(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, x := range s.byHash {
		if x.user == user {
			delete(s.byHash, h)
		}
	}
}

// --- Client address ---

// clientIP finds the address used for rate limiting. The configured header is
// believed only when the connection comes from the trusted proxy.
type clientIP struct {
	header string
	proxy  string // host name, IP or CIDR
	prefix netip.Prefix
	lookup func(context.Context, string) ([]string, error)

	mu       sync.Mutex
	resolved []string
	at       time.Time
	warn     sync.Once
}

func newClientIP(proxy, header string) *clientIP {
	c := &clientIP{header: header, proxy: proxy, lookup: net.DefaultResolver.LookupHost}
	if p, err := netip.ParsePrefix(proxy); err == nil {
		c.prefix = p.Masked()
	} else if a, err := netip.ParseAddr(proxy); err == nil {
		c.prefix = netip.PrefixFrom(a, a.BitLen())
	}
	return c
}

func (c *clientIP) of(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return "unknown"
	}
	peer := ap.Addr().Unmap().WithZone("")
	switch trusted := c.header != "" && c.trusted(r.Context(), peer); {
	case trusted:
		// Last entry of the last header line: the one the nearest proxy added.
		last := ""
		if v := r.Header.Values(c.header); len(v) > 0 {
			last = v[len(v)-1]
			last = strings.TrimSpace(last[strings.LastIndex(last, ",")+1:])
		}
		if a, err := netip.ParseAddr(last); err == nil {
			peer = a.Unmap().WithZone("")
		} else {
			c.warnOnce("the trusted proxy sends no valid " + c.header)
		}
	case c.header != "" && r.Header.Get(c.header) != "":
		c.warnOnce(c.header + " comes from " + peer.String() + ", which is not DROPSLOT_TRUSTED_PROXY")
	case c.header == "" && (r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("CF-Connecting-IP") != ""):
		c.warnOnce("DROPSLOT_TRUSTED_PROXY and DROPSLOT_CLIENT_IP_HEADER are not set")
	}
	if peer.Is6() { // one customer usually has a whole /64
		p, _ := peer.Prefix(64)
		return p.String()
	}
	return peer.String()
}

// network is the /48 around an IPv6 client. IPv4 clients have none.
func network(client string) (string, bool) {
	p, err := netip.ParsePrefix(client)
	if err != nil {
		return "", false
	}
	p, err = p.Addr().Prefix(48)
	return p.String(), err == nil
}

func (c *clientIP) warnOnce(why string) {
	c.warn.Do(func() {
		slog.Warn("proxy settings look wrong, visitors may share one limit for wrong passwords", "reason", why)
	})
}

func (c *clientIP) trusted(ctx context.Context, peer netip.Addr) bool {
	if c.prefix.IsValid() {
		return c.prefix.Contains(peer)
	}
	// A host name, e.g. a container whose address changes when it is recreated.
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.at) > 10*time.Second {
		// The result is for everyone, so a visitor who disconnects must not
		// cancel it, and a failed lookup must not replace a good one.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if found, err := c.lookup(ctx, c.proxy); err == nil {
			c.resolved = found
		} else {
			slog.Warn("could not look up the trusted proxy", "err", err)
		}
		c.at = time.Now()
	}
	for _, s := range c.resolved {
		if a, err := netip.ParseAddr(s); err == nil && a.Unmap() == peer {
			return true
		}
	}
	return false
}
