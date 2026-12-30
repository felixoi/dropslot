package app

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Files for a destination with a public key are encrypted in the browser
// (web/hpke.js) with HPKE, RFC 9180. The server never has the private key.
//
//	envelope = base64url(encapsulated key || message 0: sealedMeta as JSON)
//	content  = message 1 || message 2 || ...   one per piece of sealedMeta.Piece bytes
//
// Messages have fixed numbers and sealedMeta has the total size, so removed,
// reordered or cut pieces are noticed.
const (
	sealInfo        = "dropslot v1"
	sealOverhead    = 16
	encapsulated    = 32
	maxEnvelopeSize = 4096
)

// errUnreadable means that the content doesn't belong to its envelope.
var errUnreadable = errors.New("can't decrypt the content")

type sealedMeta struct {
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	Piece int64  `json:"piece"`
}

var kem = hpke.DHKEM(ecdh.X25519())

func parsePublicKey(s string) error {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err == nil {
		_, err = kem.NewPublicKey(raw)
	}
	if err != nil {
		return errors.New("not a public key (create a key pair with `dropslot new-key`)")
	}
	return nil
}

func parsePrivateKey(s string) (hpke.PrivateKey, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("not a private key")
	}
	key, err := kem.NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("not a private key")
	}
	return key, nil
}

// NewKey prints a key pair for a destination.
func NewKey(out io.Writer) error {
	key, err := kem.GenerateKey()
	if err != nil {
		return err
	}
	private, err := key.Bytes()
	if err != nil {
		return err
	}
	e := base64.RawURLEncoding
	_, err = fmt.Fprintf(out, "private: %s\npublic:  %s\n", e.EncodeToString(private), e.EncodeToString(key.PublicKey().Bytes()))
	return err
}

// validEnvelope checks only the shape; the server can't look inside.
func validEnvelope(s string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(s) <= maxEnvelopeSize && len(raw) > encapsulated+sealOverhead && !strings.ContainsAny(s, "\r\n")
}

type opener struct {
	recipient *hpke.Recipient
	meta      sealedMeta
}

func openEnvelope(key hpke.PrivateKey, envelope string) (*opener, error) {
	raw, err := base64.RawURLEncoding.DecodeString(envelope)
	if err != nil || len(raw) <= encapsulated {
		return nil, errors.New("malformed envelope")
	}
	r, err := hpke.NewRecipient(raw[:encapsulated], key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(sealInfo))
	if err != nil {
		return nil, err
	}
	b, err := r.Open(nil, raw[encapsulated:])
	if err != nil {
		return nil, errors.New("can't decrypt: wrong private key or damaged data")
	}
	o := &opener{recipient: r}
	if err := json.Unmarshal(b, &o.meta); err != nil {
		return nil, err
	}
	if o.meta.Size < 0 || o.meta.Piece < 1 || o.meta.Piece > 64<<20 {
		return nil, errors.New("envelope has impossible sizes")
	}
	return o, nil
}

// decrypt writes the plain content of src, which must end exactly where the
// envelope says. Nothing may be used before it returns without an error.
func (o *opener) decrypt(dst io.Writer, src io.Reader) error {
	buf := make([]byte, min(o.meta.Piece, o.meta.Size)+sealOverhead)
	for left := o.meta.Size; left > 0; {
		n := min(left, o.meta.Piece)
		if _, err := io.ReadFull(src, buf[:n+sealOverhead]); err != nil {
			return fmt.Errorf("%w: cut short: %w", errUnreadable, err)
		}
		plain, err := o.recipient.Open(nil, buf[:n+sealOverhead])
		if err != nil {
			return errUnreadable
		}
		if _, err := dst.Write(plain); err != nil {
			return err
		}
		left -= n
	}
	if n, err := io.ReadFull(src, make([]byte, 1)); n != 0 || err != io.EOF {
		return fmt.Errorf("%w: too long", errUnreadable)
	}
	return nil
}
