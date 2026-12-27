const encoder = new TextEncoder();

function toBase64Url(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new TypeError("Invalid base64url value");
  }
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64 + "=".repeat((4 - base64.length % 4) % 4));
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

export function generateRawToken() {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}

export async function sha256Base64Url(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return toBase64Url(new Uint8Array(digest));
}

export async function encryptCampaignSlice(publicKeySpki, campaignId, payload) {
  if (typeof publicKeySpki !== "string" || publicKeySpki.length < 100 ||
      typeof campaignId !== "string") {
    throw new TypeError("Missing campaign encryption key or identifier");
  }
  const publicKey = await crypto.subtle.importKey(
    "spki",
    fromBase64Url(publicKeySpki),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["wrapKey"],
  );
  const aesKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = encoder.encode(JSON.stringify({ v: 1, campaign_id: campaignId }));
  const plaintext = encoder.encode(JSON.stringify(payload));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    aesKey,
    plaintext,
  );
  const wrappedKey = await crypto.subtle.wrapKey("raw", aesKey, publicKey, {
    name: "RSA-OAEP",
  });
  const envelope = {
    v: 1,
    alg: "RSA-OAEP-256+A256GCM",
    wrappedKey: toBase64Url(new Uint8Array(wrappedKey)),
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ciphertext)),
  };
  const serialized = toBase64Url(encoder.encode(JSON.stringify(envelope)));
  if (serialized.length < 32 || serialized.length > 32768) {
    throw new RangeError("Encrypted submission exceeds the supported size");
  }
  return serialized;
}

function hasLeadingZeroBits(bytes, bits) {
  let remaining = bits;
  for (const byte of bytes) {
    if (remaining >= 8) {
      if (byte !== 0) return false;
      remaining -= 8;
      continue;
    }
    if (remaining <= 0) return true;
    return (byte >>> (8 - remaining)) === 0;
  }
  return remaining <= 0;
}

export async function solveProofOfWork(nonce, campaignId, difficultyBits, onProgress = () => {}) {
  if (typeof nonce !== "string" || typeof campaignId !== "string" ||
      !Number.isInteger(difficultyBits) || difficultyBits < 8 || difficultyBits > 22) {
    throw new TypeError("Invalid proof-of-work challenge");
  }
  const startedAt = Date.now();
  for (let counter = 0; counter < 0xffffffff; counter++) {
    const digest = await crypto.subtle.digest(
      "SHA-256",
      encoder.encode(nonce + ":" + campaignId + ":" + counter),
    );
    if (hasLeadingZeroBits(new Uint8Array(digest), difficultyBits)) {
      return { counter, elapsedMs: Date.now() - startedAt };
    }
    if ((counter & 1023) === 1023) {
      onProgress(counter + 1);
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  }
  throw new Error("Could not solve the proof-of-work challenge");
}

export async function verifyProofOfWork(nonce, campaignId, counter, difficultyBits) {
  if (!Number.isSafeInteger(counter) || counter < 0 || counter > 0xffffffff) return false;
  if (!Number.isInteger(difficultyBits) || difficultyBits < 8 || difficultyBits > 22) return false;
  const digest = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(nonce + ":" + campaignId + ":" + counter),
  );
  return hasLeadingZeroBits(new Uint8Array(digest), difficultyBits);
}
