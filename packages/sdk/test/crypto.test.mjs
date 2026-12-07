import test from "node:test";
import assert from "node:assert/strict";
import { inspect } from "node:util";

import { gcm } from "@noble/ciphers/aes";
import { x25519 } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";

import {
  fingerprintsMatch,
  publicKeyFingerprint,
  E2EE_ALG,
  bytesToText,
  exportSecret,
  fromBase64,
  generateIdentity,
  identityFromSecret,
  open,
  seal,
  toBase64,
} from "../dist/index.js";

test("identities survive export and restore", () => {
  const identity = generateIdentity();
  const restored = identityFromSecret(exportSecret(identity));
  assert.equal(restored.publicKey, identity.publicKey);
  assert.deepEqual(restored.secretKey, identity.secretKey);
});

test("two identities exchange encrypted messages both ways", () => {
  const alice = generateIdentity();
  const bob = generateIdentity();

  const toBob = seal(bob.publicKey, new TextEncoder().encode("hello bob"), "m1", "chat.send");
  assert.equal(toBob.enc.alg, E2EE_ALG);
  const plaintext = open(bob, toBob.enc, toBob.payload, "m1", "chat.send");
  assert.equal(new TextDecoder().decode(plaintext), "hello bob");

  const toAlice = seal(alice.publicKey, new TextEncoder().encode("hi alice"), "m2", "chat.reply");
  assert.equal(
    new TextDecoder().decode(open(alice, toAlice.enc, toAlice.payload, "m2", "chat.reply")),
    "hi alice",
  );
});

test("a ciphertext is bound to its message id and event", () => {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const sealed = seal(bob.publicKey, new TextEncoder().encode("secret"), "m1", "chat.send");

  assert.throws(() => open(bob, sealed.enc, sealed.payload, "m2", "chat.send"));
  assert.throws(() => open(bob, sealed.enc, sealed.payload, "m1", "other.event"));
  assert.throws(() => open(alice, sealed.enc, sealed.payload, "m1", "chat.send"));
});

// Fixed inputs shared with crates/device-cli/src/crypto.rs. The Rust test
// asserts it derives this exact ciphertext, so the two implementations are
// pinned to one another rather than only tested against themselves.
const VECTOR = {
  secret: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
  publicKey: "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw=",
  epk: "WGmv9FBUlzLLqu1eXfmzCm2jHLDldCutWtShp2jxpns=",
  nonce: "ZWZnaGlqa2xtbm9w",
  ciphertext: "6Nvfk/FLf4DVHokr0VjdOrehkMjBuStfx82UcTuo0OYhWj7TcjQ=",
};

test("matches the shared Rust interoperability vector", () => {
  const encoder = new TextEncoder();
  const recipient = x25519.getPublicKey(fromBase64(VECTOR.secret));
  assert.equal(toBase64(recipient), VECTOR.publicKey);

  const ephemeral = Uint8Array.from({ length: 32 }, (_, index) => index + 33);
  const shared = x25519.getSharedSecret(ephemeral, recipient);
  const key = hkdf(
    sha256,
    shared,
    encoder.encode("airport-e2ee-v1"),
    encoder.encode(E2EE_ALG),
    32,
  );
  const ciphertext = gcm(
    key,
    fromBase64(VECTOR.nonce),
    encoder.encode("airport-e2ee-v1|msg_interop_1|chat.send"),
  ).encrypt(encoder.encode("Airport interop vector"));
  assert.equal(toBase64(ciphertext), VECTOR.ciphertext);

  const identity = identityFromSecret(VECTOR.secret);
  const plaintext = open(
    identity,
    { alg: E2EE_ALG, epk: VECTOR.epk, nonce: VECTOR.nonce },
    VECTOR.ciphertext,
    "msg_interop_1",
    "chat.send",
  );
  assert.equal(bytesToText(plaintext), "Airport interop vector");
  assert.equal(toBase64(x25519.getPublicKey(fromBase64(VECTOR.secret))), identity.publicKey);
});

test("tampered ciphertext and headers are rejected", () => {
  const bob = generateIdentity();
  const sealed = seal(bob.publicKey, new TextEncoder().encode("secret"), "m1", "chat.send");

  const bytes = Buffer.from(sealed.payload, "base64");
  bytes[0] ^= 1;
  assert.throws(() => open(bob, sealed.enc, bytes.toString("base64"), "m1", "chat.send"));

  assert.throws(() =>
    open(
      bob,
      { ...sealed.enc, alg: "none" },
      sealed.payload,
      "m1",
      "chat.send",
    ),
  );
});

test("a private key stays out of JSON.stringify and console.log", () => {
  const identity = generateIdentity();
  const serialized = JSON.stringify(identity);

  assert.equal(serialized.includes("secretKey"), false);
  assert.equal(serialized, JSON.stringify({ publicKey: identity.publicKey }));
  assert.deepEqual(Object.keys(identity), ["publicKey"]);
  assert.equal(inspect(identity).includes("secretKey"), false);

  // Direct property access still works: the secret round-trips unchanged.
  assert.equal(identity.secretKey.length, 32);
  const restored = identityFromSecret(exportSecret(identity));
  assert.deepEqual(restored.secretKey, identity.secretKey);
  assert.equal(restored.publicKey, identity.publicKey);
});

test("a fingerprint is stable, grouped in fours, and matches the Rust vector", () => {
  // The same key and digest the Rust server, device CLI, and SDK tests assert.
  const key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
  const expected =
    "ebba d97f 4787 55d9 0c8f 34be c044 44dc 8b00 25d5 fc09 ed35 23aa 5d17 e605 9d86";

  assert.equal(publicKeyFingerprint(key), expected);
  assert.equal(publicKeyFingerprint(key), publicKeyFingerprint(key));
  const groups = publicKeyFingerprint(key).split(" ");
  assert.equal(groups.length, 16);
  assert.ok(groups.every((group) => /^[0-9a-f]{4}$/.test(group)));

  // A different key never shares a fingerprint.
  assert.notEqual(
    publicKeyFingerprint("CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="),
    expected,
  );

  // Pins compare ignoring case and whitespace, but never match an empty pin.
  assert.ok(fingerprintsMatch(expected.replaceAll(" ", "").toUpperCase(), expected));
  assert.ok(!fingerprintsMatch(expected, ""));
  assert.ok(!fingerprintsMatch("", ""));
});
