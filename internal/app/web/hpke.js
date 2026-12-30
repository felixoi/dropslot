"use strict";

// Encrypts a file for one recipient with HPKE (RFC 9180, base mode):
// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.
// The receiving side is Go's crypto/hpke; see internal/app/seal.go.
//
// Message 0 of the HPKE context is the metadata, message n+1 is piece n.

const SEAL_INFO = "dropslot v1";
const SEAL_OVERHEAD = 16; // GCM tag per piece

const utf8 = (text) => new TextEncoder().encode(text);
const base64url = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const fromBase64url = (text) => Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

async function hmac(key, data) {
  // An empty salt means 32 zero bytes (RFC 5869).
  const k = await crypto.subtle.importKey("raw", key.length ? key : new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}
const labeledExtract = (suite, salt, label, ikm) => hmac(salt, concat(utf8("HPKE-v1"), suite, utf8(label), ikm));
async function labeledExpand(suite, prk, label, info, length) { // length <= 32: a single HKDF block
  const block = await hmac(prk, concat(new Uint8Array([0, length]), utf8("HPKE-v1"), suite, utf8(label), info, new Uint8Array([1])));
  return block.slice(0, length);
}

// newSealer makes a fresh key for one file. Every message number must be
// sealed only once: the same number with other content would break AES-GCM.
async function newSealer(publicKey) {
  const none = new Uint8Array(0);
  const recipient = fromBase64url(publicKey);
  const pair = await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
  const enc = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const dh = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "X25519", public: await crypto.subtle.importKey("raw", recipient, { name: "X25519" }, false, []) }, pair.privateKey, 256));

  const kem = concat(utf8("KEM"), new Uint8Array([0, 0x20]));
  const eaePrk = await labeledExtract(kem, none, "eae_prk", dh);
  const shared = await labeledExpand(kem, eaePrk, "shared_secret", concat(enc, recipient), 32);

  const suite = concat(utf8("HPKE"), new Uint8Array([0, 0x20, 0, 1, 0, 2]));
  const context = concat(new Uint8Array([0]),
    await labeledExtract(suite, none, "psk_id_hash", none),
    await labeledExtract(suite, none, "info_hash", utf8(SEAL_INFO)));
  const secret = await labeledExtract(suite, shared, "secret", none);
  const key = await crypto.subtle.importKey("raw", await labeledExpand(suite, secret, "key", context, 32), "AES-GCM", false, ["encrypt"]);
  const baseNonce = await labeledExpand(suite, secret, "base_nonce", context, 12);

  const used = new Set();
  const seal = async (number, data) => {
    if (used.has(number)) throw new Error("message number used twice");
    used.add(number);
    const iv = baseNonce.slice();
    const view = new DataView(iv.buffer);
    view.setUint32(8, (view.getUint32(8) ^ number) >>> 0); // far below 2^32 pieces
    return new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data));
  };
  return {
    envelope: async (meta) => base64url(concat(enc, await seal(0, utf8(JSON.stringify(meta))))),
    piece: (n, data) => seal(n + 1, data),
  };
}
