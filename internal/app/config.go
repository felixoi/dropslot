package app

import (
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
	tokenHash [32]byte
}

type config struct {
	Listen         string
	DataDir        string
	Title          string
	PasswordHash   passwordHash
	Destinations   []destination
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

var destID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// loadConfig reads DROPSLOT_* variables. DROPSLOT_X_FILE reads the value of
// DROPSLOT_X from a file instead (container secrets).
func loadConfig(getenv func(string) string) (*config, error) {
	var errs []error
	str := func(name, def string) string {
		if path := getenv("DROPSLOT_" + name + "_FILE"); path != "" {
			b, err := os.ReadFile(path)
			if err != nil {
				errs = append(errs, err)
			}
			return strings.TrimSpace(string(b))
		}
		if v := strings.TrimSpace(getenv("DROPSLOT_" + name)); v != "" {
			return v
		}
		return def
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
		PartialTimeout: dur("PARTIAL_TIMEOUT", "1h"),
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

	var err error
	if c.PasswordHash, err = parsePasswordHash(str("PASSWORD_HASH", "")); err != nil {
		errs = append(errs, fmt.Errorf("DROPSLOT_PASSWORD_HASH: %w (create one with `dropslot hash-password`)", err))
	}

	seenID, seenToken := map[string]bool{}, map[[32]byte]bool{}
	for item := range strings.SplitSeq(str("DESTINATIONS", "inbox=Inbox"), ",") {
		id, label, ok := strings.Cut(strings.TrimSpace(item), "=")
		if !ok {
			label = id
		}
		if !destID.MatchString(id) || label == "" || seenID[id] {
			errs = append(errs, fmt.Errorf("DROPSLOT_DESTINATIONS: bad or repeated entry %q, want id=Label", item))
			continue
		}
		seenID[id] = true
		d := destination{ID: id, Label: label}
		name := "TOKEN_SHA256_" + strings.ToUpper(strings.ReplaceAll(id, "-", "_"))
		raw, err := hex.DecodeString(str(name, ""))
		if err != nil || len(raw) != 32 {
			errs = append(errs, fmt.Errorf("DROPSLOT_%s: want 64 hex digits (create a token with `dropslot new-token`)", name))
			continue
		}
		copy(d.tokenHash[:], raw)
		if seenToken[d.tokenHash] {
			errs = append(errs, fmt.Errorf("DROPSLOT_%s: every destination needs its own token", name))
		}
		seenToken[d.tokenHash] = true
		c.Destinations = append(c.Destinations, d)
	}
	return c, errors.Join(errs...)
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
