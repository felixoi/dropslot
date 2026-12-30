package app

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type destination struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	PublicKey string `json:"publicKey,omitempty"` // set: the browser must encrypt
	tokenHash [32]byte
	owner     string // the user it belongs to; empty with one shared password
}

type config struct {
	Listen         string
	DataDir        string
	Title          string
	PasswordHash   passwordHash  // one shared password
	Destinations   []destination // for everyone who knows it
	ManageToken    *[32]byte     // set instead of both: `dropslot manage` sends the users
	ChunkSize      int64
	MaxFileSize    int64
	MaxTotalSize   int64
	MinFreeSpace   int64
	MaxUploads     int
	MaxFiles       int
	Retention      time.Duration
	PartialTimeout time.Duration
	SessionIdle    time.Duration
	SessionMax     time.Duration
	TrustedProxy   string
	ClientIPHeader string
}

var destID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// setting reads DROPSLOT_<name>, or the file named by DROPSLOT_<name>_FILE
// (container secrets).
func setting(getenv func(string) string, name string) (string, error) {
	if path := getenv("DROPSLOT_" + name + "_FILE"); path != "" {
		b, err := os.ReadFile(path)
		return strings.TrimSpace(string(b)), err
	}
	return strings.TrimSpace(getenv("DROPSLOT_" + name)), nil
}

func loadConfig(getenv func(string) string) (*config, error) {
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
	size := func(name, def string) int64 {
		n, err := parseSize(str(name, def))
		if err != nil {
			errs = append(errs, fmt.Errorf("DROPSLOT_%s: %w", name, err))
		}
		return n
	}
	dur := func(name, def string) time.Duration {
		d, err := time.ParseDuration(str(name, def))
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("DROPSLOT_%s: want a duration such as 168h", name))
		}
		return d
	}
	count := func(name, def string) int {
		n, err := strconv.Atoi(str(name, def))
		if err != nil || n < 1 {
			errs = append(errs, fmt.Errorf("DROPSLOT_%s: want a positive number", name))
		}
		return n
	}

	c := &config{
		Listen:         str("LISTEN", ":8080"),
		DataDir:        str("DATA_DIR", "/data"),
		Title:          str("TITLE", "Drop files"),
		ChunkSize:      size("CHUNK_SIZE", "8MiB"),
		MaxFileSize:    size("MAX_FILE_SIZE", "5GiB"),
		MaxTotalSize:   size("MAX_TOTAL_SIZE", "10GiB"),
		MinFreeSpace:   size("MIN_FREE_SPACE", "2GiB"),
		MaxUploads:     count("MAX_UPLOADS", "8"),
		MaxFiles:       count("MAX_FILES", "5000"),
		Retention:      dur("RETENTION", "168h"),
		PartialTimeout: dur("PARTIAL_TIMEOUT", "20m"),
		SessionIdle:    dur("SESSION_IDLE", "30m"),
		SessionMax:     dur("SESSION_MAX", "12h"),
		TrustedProxy:   str("TRUSTED_PROXY", ""),
		ClientIPHeader: str("CLIENT_IP_HEADER", ""),
	}
	if c.ChunkSize < 1<<10 || c.ChunkSize > 64<<20 {
		errs = append(errs, errors.New("DROPSLOT_CHUNK_SIZE: want 1KiB to 64MiB"))
	}
	if (c.TrustedProxy == "") != (c.ClientIPHeader == "") {
		errs = append(errs, errors.New("set DROPSLOT_TRUSTED_PROXY and DROPSLOT_CLIENT_IP_HEADER together"))
	}

	if token := str("MANAGE_TOKEN_SHA256", ""); token != "" {
		for _, name := range []string{"PASSWORD_HASH", "DESTINATIONS"} {
			if str(name, "") != "" {
				errs = append(errs, fmt.Errorf("set either DROPSLOT_MANAGE_TOKEN_SHA256 or DROPSLOT_%s", name))
			}
		}
		if sum, err := parseSHA256(token); err != nil {
			errs = append(errs, fmt.Errorf("DROPSLOT_MANAGE_TOKEN_SHA256: %w", err))
		} else {
			c.ManageToken = &sum
		}
		return c, errors.Join(errs...)
	}

	var err error
	if c.PasswordHash, err = parsePasswordHash(str("PASSWORD_HASH", "")); err != nil {
		errs = append(errs, fmt.Errorf("DROPSLOT_PASSWORD_HASH: %w (create one with `dropslot hash-password`)", err))
	}

	set := newDestinationSet()
	for item := range strings.SplitSeq(str("DESTINATIONS", "inbox=Inbox"), ",") {
		id, label, ok := strings.Cut(strings.TrimSpace(item), "=")
		if !ok {
			label = id
		}
		suffix := strings.ToUpper(strings.ReplaceAll(id, "-", "_"))
		set.add(destination{ID: id, Label: label, PublicKey: str("PUBLIC_KEY_"+suffix, "")}, str("TOKEN_SHA256_"+suffix, ""))
	}
	c.Destinations = set.list
	errs = append(errs, set.errs...)
	return c, errors.Join(errs...)
}

func parseSHA256(s string) (sum [32]byte, err error) {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return sum, errors.New("want 64 hex digits (create a token with `dropslot new-token`)")
	}
	return [32]byte(raw), nil
}

// destinationSet collects destinations and what is wrong with them.
type destinationSet struct {
	list   []destination
	errs   []error
	ids    map[string]bool
	tokens map[[32]byte]bool
	keys   map[string]bool // decoded
}

func newDestinationSet() *destinationSet {
	return &destinationSet{ids: map[string]bool{}, tokens: map[[32]byte]bool{}, keys: map[string]bool{}}
}

func (s *destinationSet) add(d destination, tokenSHA256 string) {
	if !destID.MatchString(d.ID) || d.Label == "" || s.ids[d.ID] {
		s.errs = append(s.errs, fmt.Errorf("bad or repeated destination %q, want an ID (a-z, 0-9, -) and a label", d.ID))
		return
	}
	s.ids[d.ID] = true
	if d.PublicKey != "" {
		if err := parsePublicKey(d.PublicKey); err != nil {
			s.errs = append(s.errs, fmt.Errorf("public key of %s: %w", d.ID, err))
		}
		// With the same key, a hacked server could swap files between them unnoticed.
		raw, _ := base64.RawURLEncoding.DecodeString(d.PublicKey)
		if s.keys[string(raw)] {
			s.errs = append(s.errs, fmt.Errorf("every destination needs its own key pair, also %s", d.ID))
		}
		s.keys[string(raw)] = true
	}
	var err error
	if d.tokenHash, err = parseSHA256(tokenSHA256); err != nil {
		s.errs = append(s.errs, fmt.Errorf("token hash of %s: %w", d.ID, err))
		return
	}
	if s.tokens[d.tokenHash] {
		s.errs = append(s.errs, fmt.Errorf("every destination needs its own token, also %s", d.ID))
	}
	s.tokens[d.tokenHash] = true
	s.list = append(s.list, d)
}

func parseSize(s string) (int64, error) {
	mult := int64(1)
	for _, u := range []struct {
		suffix string
		mult   int64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40}} {
		if v, ok := strings.CutSuffix(s, u.suffix); ok {
			s, mult = strings.TrimSpace(v), u.mult
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > (1<<62)/mult {
		return 0, errors.New("want a size such as 500MiB or 10GiB")
	}
	return n * mult, nil
}
