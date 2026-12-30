package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// member is a person with their own password and destinations, as sent by
// `dropslot manage`.
type member struct {
	Username     string              `json:"username"`
	PasswordHash string              `json:"password_hash,omitempty"` // missing: can't log in, but waiting files can still be fetched
	Destinations []memberDestination `json:"destinations"`
}

type memberDestination struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	TokenSHA256 string `json:"token_sha256"`
	PublicKey   string `json:"public_key,omitempty"`
}

var usernames = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

func foldName(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

func hexSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func readMembers(r io.Reader) ([]member, error) {
	members := []member{}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&members); err != nil {
		return nil, fmt.Errorf("the list of users is malformed: %w", err)
	}
	return members, nil
}

// checkMembers returns the destinations of all members.
func checkMembers(members []member) ([]destination, error) {
	set, seen := newDestinationSet(), map[string]bool{}
	for _, m := range members {
		if !usernames.MatchString(m.Username) || seen[m.Username] {
			set.errs = append(set.errs, fmt.Errorf("bad or repeated username %q, want a-z, 0-9, . _ -", m.Username))
		}
		seen[m.Username] = true
		if m.PasswordHash != "" {
			if _, err := parsePasswordHash(m.PasswordHash); err != nil {
				set.errs = append(set.errs, fmt.Errorf("password hash of %s: %w", m.Username, err))
			}
		}
		for _, d := range m.Destinations {
			set.add(destination{ID: d.ID, Label: d.Label, PublicKey: d.PublicKey, owner: m.Username}, d.TokenSHA256)
		}
	}
	return set.list, errors.Join(set.errs...)
}

// directory knows who may use the drop box. With one shared password there are
// no members, and the destinations never change.
type directory struct {
	path   string       // users.json in the data folder
	nobody passwordHash // checked for unknown names, so they take as long

	mu           sync.RWMutex
	members      []member
	destinations []destination
}

func openDirectory(cfg *config) (*directory, error) {
	d := &directory{destinations: cfg.Destinations}
	if cfg.ManageToken == nil {
		return d, nil
	}
	d.path = filepath.Join(cfg.DataDir, "users.json")
	hash, err := hashPassword(randomToken())
	if err != nil {
		return nil, err
	}
	if d.nobody, err = parsePasswordHash(hash); err != nil {
		return nil, err
	}
	f, err := os.Open(d.path)
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	} else if err != nil {
		return nil, err
	}
	defer f.Close()
	if d.members, err = readMembers(f); err == nil {
		d.destinations, err = checkMembers(d.members)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", d.path, err)
	}
	return d, nil
}

// replace returns the users whose sessions must end.
func (d *directory) replace(members []member) (ended []string, err error) {
	destinations, err := checkMembers(members)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	before, _ := json.Marshal(d.members)
	if after, _ := json.Marshal(members); string(before) == string(after) {
		return nil, nil
	}
	if err := saveJSON(d.path, members); err != nil {
		return nil, err
	}
	for _, old := range d.members {
		i := slices.IndexFunc(members, func(m member) bool { return m.Username == old.Username })
		if old.PasswordHash != "" && (i < 0 || members[i].PasswordHash != old.PasswordHash) {
			ended = append(ended, old.Username)
		}
	}
	d.members, d.destinations = members, destinations
	return ended, nil
}

func (d *directory) find(name string) (username string, hash passwordHash, ok bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, m := range d.members {
		if m.Username == foldName(name) && m.PasswordHash != "" {
			hash, err := parsePasswordHash(m.PasswordHash)
			return m.Username, hash, err == nil
		}
	}
	return "", d.nobody, false
}

func (d *directory) allDestinations() []destination {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.destinations // replaced as a whole, never changed
}

func (d *directory) destinationsOf(username string) []destination {
	own := []destination{}
	for _, x := range d.allDestinations() {
		if x.owner == username {
			own = append(own, x)
		}
	}
	return own
}

// saveJSON replaces a file in one step, so a crash leaves the old or the new one.
func saveJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}
