import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import {
  encryptCampaignSlice,
  generateRawToken,
  sha256Base64Url,
  solveProofOfWork,
  verifyProofOfWork,
} from "../extension/crypto.js";

if (!globalThis.crypto) globalThis.crypto = webcrypto;
if (!globalThis.btoa) globalThis.btoa = (value) => Buffer.from(value, "binary").toString("base64");
if (!globalThis.atob) globalThis.atob = (value) => Buffer.from(value, "base64").toString("binary");

const fromB64Url = (value) => new Uint8Array(Buffer.from(value, "base64url"));
const toB64Url = (value) => Buffer.from(value).toString("base64url");

async function keyPair() {
  return crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["wrapKey", "unwrapKey"],
  );
}

async function decryptForTest(encoded, campaignId, privateKey) {
  const envelope = JSON.parse(new TextDecoder().decode(fromB64Url(encoded)));
  const aesKey = await crypto.subtle.unwrapKey(
    "raw", fromB64Url(envelope.wrappedKey), privateKey, { name: "RSA-OAEP" },
    { name: "AES-GCM", length: 256 }, false, ["decrypt"],
  );
  const plaintext = await crypto.subtle.decrypt({
    name: "AES-GCM",
    iv: fromB64Url(envelope.iv),
    additionalData: new TextEncoder().encode(JSON.stringify({ v: 1, campaign_id: campaignId })),
    tagLength: 128,
  }, aesKey, fromB64Url(envelope.ciphertext));
  return JSON.parse(new TextDecoder().decode(plaintext));
}

test("generates a 256-bit raw token and a 43-character SHA-256 base64url hash", async () => {
  const token = generateRawToken();
  const hash = await sha256Base64Url(token);
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  assert.match(hash, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(token, hash);
});

test("hybrid envelope round-trips the approved campaign slice", async () => {
  const campaignId = "6e99ce1b-c74e-4a0d-8b72-0cd5eac0c001";
  const pair = await keyPair();
  const publicSpki = toB64Url(new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey)));
  const payload = {
    schemaVersion: 1,
    campaignId,
    category: "Electronics / Smartphones",
    records: [{ platform: "Amazon.in", intentType: "VIEW_DEEP", productTitle: "Test phone", priceBucket: "10000-20000" }],
  };
  const encrypted = await encryptCampaignSlice(publicSpki, campaignId, payload);
  assert.ok(encrypted.length >= 32 && encrypted.length <= 32768);
  const decrypted = await decryptForTest(encrypted, campaignId, pair.privateKey);
  assert.deepEqual(decrypted, payload);
  assert.equal(Object.hasOwn(decrypted, "raw_token"), false,
    "the brand payload must not contain the shopper's claim token");
});

test("hybrid envelope cannot be opened by another brand private key", async () => {
  const campaignId = "6e99ce1b-c74e-4a0d-8b72-0cd5eac0c001";
  const pair = await keyPair();
  const wrongPair = await keyPair();
  const publicSpki = toB64Url(new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey)));
  const encrypted = await encryptCampaignSlice(publicSpki, campaignId, {
    schemaVersion: 1, campaignId, category: "Books", records: [],
  });
  await assert.rejects(() => decryptForTest(encrypted, campaignId, wrongPair.privateKey));
});

test("AES-GCM detects ciphertext tampering and campaign AAD mismatch", async () => {
  const campaignId = "6e99ce1b-c74e-4a0d-8b72-0cd5eac0c001";
  const pair = await keyPair();
  const publicSpki = toB64Url(new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey)));
  const encrypted = await encryptCampaignSlice(publicSpki, campaignId, {
    schemaVersion: 1, campaignId, category: "Books", records: [],
  });
  const envelope = JSON.parse(new TextDecoder().decode(fromB64Url(encrypted)));
  const cipher = fromB64Url(envelope.ciphertext);
  cipher[cipher.length - 1] ^= 1;
  envelope.ciphertext = toB64Url(cipher);
  await assert.rejects(() => decryptForTest(toB64Url(new TextEncoder().encode(JSON.stringify(envelope))), campaignId, pair.privateKey));
  await assert.rejects(() => decryptForTest(encrypted, "6e99ce1b-c74e-4a0d-8b72-0cd5eac0c002", pair.privateKey));
});

test("proof-of-work solution verifies only for its exact challenge and campaign", async () => {
  const challenge = generateRawToken();
  const campaignId = "6e99ce1b-c74e-4a0d-8b72-0cd5eac0c001";
  const proof = await solveProofOfWork(challenge, campaignId, 12);
  assert.equal(await verifyProofOfWork(challenge, campaignId, proof.counter, 12), true);
  assert.equal(await verifyProofOfWork(challenge, "6e99ce1b-c74e-4a0d-8b72-0cd5eac0c002", proof.counter, 12), false);
});

test("rejects envelopes exceeding the database column limit", async () => {
  const campaignId = "6e99ce1b-c74e-4a0d-8b72-0cd5eac0c001";
  const pair = await keyPair();
  const publicSpki = toB64Url(new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey)));
  const huge = { schemaVersion: 1, campaignId, category: "Test", records: [{ text: "x".repeat(30_000) }] };
  await assert.rejects(() => encryptCampaignSlice(publicSpki, campaignId, huge), /supported size/);
});
