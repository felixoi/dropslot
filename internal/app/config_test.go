package app

import (
	"bytes"
	"strings"
	"testing"
)

func TestConfigErrors(t *testing.T) {
	t.Parallel()
	_, err := loadConfig(func(k string) string {
		return map[string]string{
			"DROPSLOT_DESTINATIONS":   "a=A,b=B,../x=X",
			"DROPSLOT_TOKEN_SHA256_A": hexSum([]byte("t")),
			"DROPSLOT_TOKEN_SHA256_B": hexSum([]byte("t")),
			"DROPSLOT_TRUSTED_PROXY":  "10.0.0.1",
			"DROPSLOT_MAX_FILE_SIZE":  "lots",
		}[k]
	})
	for _, want := range []string{"PASSWORD_HASH", "its own token", "../x", "CLIENT_IP_HEADER", "MAX_FILE_SIZE"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("no complaint about %s: %v", want, err)
		}
	}
}

func TestKeysAreNotShared(t *testing.T) {
	t.Parallel()
	_, public := newTestKey(t)
	_, err := loadConfig(func(k string) string {
		return map[string]string{
			"DROPSLOT_PASSWORD_HASH": testHash, "DROPSLOT_DESTINATIONS": "a=A,b=B",
			"DROPSLOT_TOKEN_SHA256_A": hexSum([]byte("1")), "DROPSLOT_TOKEN_SHA256_B": hexSum([]byte("2")),
			"DROPSLOT_PUBLIC_KEY_A": public, "DROPSLOT_PUBLIC_KEY_B": public,
		}[k]
	})
	if err == nil || !strings.Contains(err.Error(), "its own key pair, also b") {
		t.Error(err)
	}
}

func TestHashPasswordCommand(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := HashPassword(strings.NewReader("a long enough one\n"), &out); err != nil {
		t.Fatal(err)
	}
	h, err := parsePasswordHash(strings.TrimSpace(out.String()))
	if err != nil || !h.matches("a long enough one") || h.matches("another one") {
		t.Fatal("hash doesn't work", err)
	}
	if HashPassword(strings.NewReader("short\n"), &out) == nil {
		t.Error("short password accepted")
	}
}
