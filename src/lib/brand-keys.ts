const DB_NAME = "dsec_brand_keys_v1";
const DB_VERSION = 1;
const STORE = "campaign_private_keys";
const ITERATIONS = 310_000;
const encoder = new TextEncoder();

type BackupFile = {
  format: "dsec-key-backup";
  version: 1;
  campaignId: string;
  publicKey: string;
  kdf: { name: "PBKDF2"; hash: "SHA-256"; iterations: number; salt: string };
  cipher: { name: "AES-GCM"; iv: string; ciphertext: string };
};

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid key backup encoding.");
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64 + "=".repeat((4 - base64.length % 4) % 4));
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(STORE)) {
        request.result.createObjectStore(STORE);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("Could not open the brand key store."));
  });
}

async function savePrivateKey(campaignId: string, privateKey: CryptoKey): Promise<void> {
  const db = await openDb();
  try {
    await new Promise<void>((resolve, reject) => {
      const transaction = db.transaction(STORE, "readwrite");
      transaction.objectStore(STORE).put(privateKey, campaignId);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error ?? new Error("Could not save the private key."));
      transaction.onabort = () => reject(transaction.error ?? new Error("Private key save was aborted."));
    });
  } finally {
    db.close();
  }
}

export async function loadBrandPrivateKey(campaignId: string): Promise<CryptoKey | null> {
  const db = await openDb();
  try {
    return await new Promise((resolve, reject) => {
      const request = db.transaction(STORE, "readonly").objectStore(STORE).get(campaignId);
      request.onsuccess = () => resolve(request.result ?? null);
      request.onerror = () => reject(request.error ?? new Error("Could not load the private key."));
    });
  } finally {
    db.close();
  }
}

async function deriveBackupKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey(
    "raw", encoder.encode(passphrase), "PBKDF2", false, ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: toArrayBuffer(salt), iterations: ITERATIONS },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function createBrandKeyBackup(
  campaignId: string,
  passphrase: string,
): Promise<{ publicKey: string; backup: Blob; filename: string }> {
  if (passphrase.length < 12) throw new Error("Use a backup passphrase of at least 12 characters.");
  const pair = await crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["wrapKey", "unwrapKey", "encrypt", "decrypt"],
  ) as CryptoKeyPair;

  const publicSpki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  const privatePkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const publicKey = toBase64Url(publicSpki);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const backupKey = await deriveBackupKey(passphrase, salt);
  // Bind the backup's public-key metadata to its encrypted private-key bytes.
  const aad = encoder.encode("dsec-key-backup:v1:" + campaignId + ":" + publicKey);
  const encryptedPrivateKey = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad), tagLength: 128 },
    backupKey,
    privatePkcs8,
  );
  const backup: BackupFile = {
    format: "dsec-key-backup",
    version: 1,
    campaignId,
    publicKey,
    kdf: { name: "PBKDF2", hash: "SHA-256", iterations: ITERATIONS, salt: toBase64Url(salt) },
    cipher: { name: "AES-GCM", iv: toBase64Url(iv), ciphertext: toBase64Url(new Uint8Array(encryptedPrivateKey)) },
  };

  const nonExtractablePrivateKey = await crypto.subtle.importKey(
    "pkcs8",
    privatePkcs8,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt", "unwrapKey"],
  );
  await savePrivateKey(campaignId, nonExtractablePrivateKey);

  return {
    publicKey: toBase64Url(publicSpki),
    backup: new Blob([JSON.stringify(backup, null, 2)], { type: "application/json" }),
    filename: "dsec-campaign-" + campaignId + ".dsec-key",
  };
}

export async function importBrandKeyBackup(file: File, passphrase: string, expectedPublicKey?: string | null): Promise<string> {
  if (passphrase.length < 12) throw new Error("Use the passphrase created with this backup.");
  if (file.size > 64 * 1024) throw new Error("Key backup file is unexpectedly large.");
  const backup = JSON.parse(await file.text()) as BackupFile;
  if (backup.format !== "dsec-key-backup" || backup.version !== 1 ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(backup.campaignId) ||
      typeof backup.publicKey !== "string" || backup.publicKey.length < 100 || backup.publicKey.length > 4096 ||
      !/^[A-Za-z0-9_-]+$/.test(backup.publicKey) ||
      (expectedPublicKey && backup.publicKey !== expectedPublicKey) ||
      backup.kdf?.name !== "PBKDF2" || backup.kdf.hash !== "SHA-256" ||
      backup.kdf.iterations !== ITERATIONS || backup.cipher?.name !== "AES-GCM") {
    throw new Error("This is not a supported Dsec key backup.");
  }
  const salt = fromBase64Url(backup.kdf.salt);
  const iv = fromBase64Url(backup.cipher.iv);
  const ciphertext = fromBase64Url(backup.cipher.ciphertext);
  if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 32 || ciphertext.length > 8192) {
    throw new Error("The key backup file is incomplete or invalid.");
  }
  const backupKey = await deriveBackupKey(passphrase, salt);
  const aad = encoder.encode("dsec-key-backup:v1:" + backup.campaignId + ":" + backup.publicKey);
  let privatePkcs8: ArrayBuffer;
  try {
    privatePkcs8 = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad), tagLength: 128 },
      backupKey,
      toArrayBuffer(ciphertext),
    );
  } catch {
    throw new Error("Could not unlock this backup. Check the passphrase and file integrity.");
  }
  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    privatePkcs8,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt", "unwrapKey"],
  );
  const publicKey = await crypto.subtle.importKey(
    "spki",
    toArrayBuffer(fromBase64Url(backup.publicKey)),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
  // Verify this decrypted backup key is the private half of the campaign's
  // advertised SPKI key before persisting it in IndexedDB.
  const probe = crypto.getRandomValues(new Uint8Array(32));
  const wrappedProbe = await crypto.subtle.encrypt(
    { name: "RSA-OAEP" },
    publicKey,
    toArrayBuffer(probe),
  );
  const openedProbe = new Uint8Array(await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    wrappedProbe,
  ));
  if (openedProbe.length !== probe.length ||
      openedProbe.some((byte, index) => byte !== probe[index])) {
    throw new Error("The backup private key does not match its campaign public key.");
  }
  await savePrivateKey(backup.campaignId, privateKey);
  return backup.campaignId;
}

export async function decryptCampaignEnvelope(
  campaignId: string,
  encryptedSlice: string,
  privateKey: CryptoKey,
): Promise<{ schemaVersion: number; campaignId: string; category: string; records: unknown[] }> {
  const envelopeBytes = fromBase64Url(encryptedSlice);
  if (envelopeBytes.length > 24576) throw new Error("Encrypted submission exceeds the supported size.");
  const envelope = JSON.parse(new TextDecoder().decode(envelopeBytes)) as {
    v: number; alg: string; wrappedKey: string; iv: string; ciphertext: string;
  };
  if (envelope.v !== 1 || envelope.alg !== "RSA-OAEP-256+A256GCM") {
    throw new Error("Unsupported encrypted submission format.");
  }
  const aesKey = await crypto.subtle.unwrapKey(
    "raw",
    toArrayBuffer(fromBase64Url(envelope.wrappedKey)),
    privateKey,
    { name: "RSA-OAEP" },
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(fromBase64Url(envelope.iv)),
      additionalData: toArrayBuffer(encoder.encode(JSON.stringify({ v: 1, campaign_id: campaignId }))),
      tagLength: 128,
    },
    aesKey,
    toArrayBuffer(fromBase64Url(envelope.ciphertext)),
  );
  const payload = JSON.parse(new TextDecoder().decode(plaintext));
  if (payload?.schemaVersion !== 1 || payload?.campaignId !== campaignId ||
      !Array.isArray(payload?.records) ||
      payload.records.length > 10) {
    throw new Error("Decrypted submission failed schema validation.");
  }
  return payload;
}
