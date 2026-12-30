package app

import (
	"bytes"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func newTestKey(t *testing.T) (private hpke.PrivateKey, public string) {
	t.Helper()
	var out bytes.Buffer
	if err := NewKey(&out); err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(out.String()) // private: X public: Y
	key, err := parsePrivateKey(f[1])
	if err != nil || parsePublicKey(f[3]) != nil {
		t.Fatal("new-key prints unusable keys", err)
	}
	return key, f[3]
}

// seal does in Go what web/hpke.js does in the browser.
func seal(t *testing.T, public string, meta sealedMeta, data []byte) (envelope string, content []byte) {
	t.Helper()
	raw, _ := base64.RawURLEncoding.DecodeString(public)
	pk, err := kem.NewPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(sealInfo))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(meta)
	sealed, err := s.Seal(nil, b)
	if err != nil {
		t.Fatal(err)
	}
	for len(data) > 0 {
		n := min(int(meta.Piece), len(data))
		c, err := s.Seal(nil, data[:n])
		if err != nil {
			t.Fatal(err)
		}
		content, data = append(content, c...), data[n:]
	}
	return base64.RawURLEncoding.EncodeToString(append(enc, sealed...)), content
}

const nodeSeal = `
const fs = require("fs");
(0, eval)(fs.readFileSync("web/hpke.js", "utf8") + ";globalThis.newSealer = newSealer;");
(async () => {
  const [key, piece] = [process.argv[1], Number(process.argv[2])];
  const data = fs.readFileSync(0);
  const s = await newSealer(key);
  const envelope = await s.envelope({ name: "Prüfung ☂.pdf", size: data.length, piece });
  const count = Math.ceil(data.length / piece);
  // In parallel and backwards, like pieces that overtake each other.
  const out = await Promise.all([...Array(count).keys()].reverse().map((n) => s.piece(n, data.subarray(n * piece, (n + 1) * piece))));
  let reused = false;
  if (count) await s.piece(0, data).then(() => { reused = true; }, () => {});
  console.log(JSON.stringify({ envelope, reused, content: Buffer.concat(out.reverse()).toString("base64") }));
})();`

// The browser code and Go's crypto/hpke must agree.
func TestBrowserEncryption(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is missing")
		}
		t.Skip("needs node")
	}
	key, public := newTestKey(t)
	for _, size := range []int{0, 1, 1000, 1001, 300_000} { // over 256 pieces: the counter carries
		data := randomBytes(size)
		cmd := exec.Command("node", "-e", nodeSeal, public, "1000")
		cmd.Stdin = bytes.NewReader(data)
		b, err := cmd.Output()
		if err != nil {
			t.Fatalf("node: %v", err)
		}
		var out struct {
			Envelope string
			Reused   bool
			Content  []byte
		}
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		if out.Reused {
			t.Error("a message number could be used twice")
		}
		if !validEnvelope(out.Envelope) {
			t.Error("server would refuse the envelope")
		}
		o, err := openEnvelope(key, out.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		var plain bytes.Buffer
		if err := o.decrypt(&plain, bytes.NewReader(out.Content)); err != nil {
			t.Fatal(err)
		}
		if o.meta.Name != "Prüfung ☂.pdf" || !bytes.Equal(plain.Bytes(), data) {
			t.Fatalf("size %d: content or name differs", size)
		}
	}
}

func TestDamagedEncryptedFiles(t *testing.T) {
	t.Parallel()
	key, public := newTestKey(t)
	data := randomBytes(2500)
	envelope, content := seal(t, public, sealedMeta{"a", 2500, 1000}, data)
	const c = 1000 + sealOverhead
	flipped := bytes.Clone(content)
	flipped[1500] ^= 1
	swapped := append(append(bytes.Clone(content[c:2*c]), content[:c]...), content[2*c:]...)
	for name, bad := range map[string][]byte{
		"cut at a piece": content[:2*c], "cut": content[:len(content)-1], "empty": nil,
		"longer": append(bytes.Clone(content), 0), "changed": flipped, "swapped": swapped,
	} {
		o, err := openEnvelope(key, envelope)
		if err != nil {
			t.Fatal(err)
		}
		if o.decrypt(&bytes.Buffer{}, bytes.NewReader(bad)) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	other, _ := newTestKey(t)
	if _, err := openEnvelope(other, envelope); err == nil {
		t.Error("opened with the wrong key")
	}
	for _, bad := range []sealedMeta{{"a", -1, 1000}, {"a", 1, 0}, {"a", 1, 1 << 40}} {
		e, _ := seal(t, public, bad, nil)
		if _, err := openEnvelope(key, e); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestServerRequiresEncryption(t *testing.T) {
	t.Parallel()
	_, public := newTestKey(t)
	e := newEnv(t, map[string]string{"DROPSLOT_PUBLIC_KEY_PAPERLESS": public})
	b := e.loggedIn()
	envelope, _ := seal(t, public, sealedMeta{"secret name", 1, 1000}, nil)
	for _, c := range []struct {
		dest, name, envelope string
		want                 int
	}{
		{"paperless", "a.pdf", "", 400},
		{"paperless", "a.pdf", envelope, 400}, // the name must not be sent in the clear
		{"paperless", "", "", 400},
		{"paperless", "", "!", 400},
		{"paperless", "", strings.Repeat("A", maxEnvelopeSize+4), 400},
		{"my-cloud", "a", envelope, 400},
		{"paperless", "", envelope, 201},
		{"my-cloud", "a", "", 201},
	} {
		key := map[string]string{"paperless": public}[c.dest]
		in, _ := json.Marshal(map[string]any{"destination": c.dest, "publicKey": key, "name": c.name, "envelope": c.envelope, "size": 17})
		b.want(c.want, "POST", "/api/uploads", bytes.NewReader(in), nil)
	} // A page that was open while the key was replaced still uses the old one.
	_, old := newTestKey(t)
	for _, key := range []string{old, ""} {
		in, _ := json.Marshal(map[string]any{"destination": "paperless", "publicKey": key, "envelope": envelope, "size": 17})
		if out := b.want(400, "POST", "/api/uploads", bytes.NewReader(in), nil); !strings.Contains(string(out), "reload") {
			t.Errorf("%s", out)
		}
	}
}
