const DB = "dsec_local_vault_v1";
const VERSION = 2;
const KEYS = "keys";
const SIGNALS = "signals";
const SECRETS = "secrets";
const KEY_ID = "aes_gcm_master_v1";
const TTL = 60 * 24 * 60 * 60 * 1000;
const MAX_SIGNAL_BYTES = 4_096;
const MAX_SECRET_BYTES = 48_000;
let keyPromise;

function openDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB, VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(KEYS)) db.createObjectStore(KEYS);
      if (!db.objectStoreNames.contains(SIGNALS)) {
        const store = db.createObjectStore(SIGNALS, { keyPath: "id" });
        store.createIndex("by_category", "category");
        store.createIndex("by_expiry", "expires_at");
      }
      if (!db.objectStoreNames.contains(SECRETS)) {
        const store = db.createObjectStore(SECRETS, { keyPath: "id" });
        store.createIndex("by_expiry", "expires_at");
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function requestResult(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function vaultKey() {
  if (!keyPromise) {
    keyPromise = (async () => {
      const db = await openDb();
      try {
        const existing = await requestResult(
          db.transaction(KEYS, "readonly").objectStore(KEYS).get(KEY_ID),
        );
        if (existing) return existing;
        const generated = await crypto.subtle.generateKey(
          { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
        );
        try {
          const transaction = db.transaction(KEYS, "readwrite");
          transaction.objectStore(KEYS).add(generated, KEY_ID);
          await new Promise((resolve, reject) => {
            transaction.oncomplete = resolve;
            transaction.onerror = () => reject(transaction.error);
            transaction.onabort = () => reject(transaction.error || Error("key save aborted"));
          });
          return generated;
        } catch {
          const winner = await requestResult(
            db.transaction(KEYS, "readonly").objectStore(KEYS).get(KEY_ID),
          );
          if (winner) return winner;
          throw Error("Unable to persist local vault key");
        }
      } finally {
        db.close();
      }
    })().catch((error) => {
      keyPromise = undefined;
      throw error;
    });
  }
  return keyPromise;
}

const aad = (id, category, expiresAt) => new TextEncoder().encode(
  JSON.stringify({ v: 1, id, category, expires_at: expiresAt }),
);
const secretAad = (id, expiresAt) => new TextEncoder().encode(
  JSON.stringify({ v: 1, id, category: "private_secret", expires_at: expiresAt }),
);

export async function saveSignal(category, signal) {
  if (typeof category !== "string" || !category.trim() || category.length > 180) {
    throw TypeError("Invalid category");
  }
  if (!signal || typeof signal !== "object" || Array.isArray(signal)) throw TypeError("Invalid signal");
  const plaintext = new TextEncoder().encode(JSON.stringify(signal));
  if (plaintext.byteLength > MAX_SIGNAL_BYTES) throw TypeError("Signal is too large");

  const id = crypto.randomUUID();
  const expiresAt = Date.now() + TTL;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await vaultKey();
  const ciphertext = await crypto.subtle.encrypt({
    name: "AES-GCM", iv, additionalData: aad(id, category, expiresAt), tagLength: 128,
  }, key, plaintext);

  const db = await openDb();
  try {
    const transaction = db.transaction(SIGNALS, "readwrite");
    transaction.objectStore(SIGNALS).put({ id, category, expires_at: expiresAt, iv, ciphertext });
    await new Promise((resolve, reject) => {
      transaction.oncomplete = resolve;
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error || Error("vault write aborted"));
    });
    return id;
  } finally {
    db.close();
  }
}

export async function saveSecret(id, value) {
  if (typeof id !== "string" || id.length < 8 || id.length > 180) throw TypeError("Invalid private item ID");
  const plaintext = new TextEncoder().encode(JSON.stringify(value));
  if (plaintext.byteLength > MAX_SECRET_BYTES) throw TypeError("Private item is too large");
  const expiresAt = Date.now() + TTL;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await vaultKey();
  const ciphertext = await crypto.subtle.encrypt({
    name: "AES-GCM", iv, additionalData: secretAad(id, expiresAt), tagLength: 128,
  }, key, plaintext);
  const db = await openDb();
  try {
    const transaction = db.transaction(SECRETS, "readwrite");
    transaction.objectStore(SECRETS).put({ id, expires_at: expiresAt, iv, ciphertext });
    await new Promise((resolve, reject) => {
      transaction.oncomplete = resolve;
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error || Error("private item save aborted"));
    });
  } finally {
    db.close();
  }
}

export async function readSecrets() {
  const db = await openDb();
  try {
    const store = db.transaction(SECRETS, "readonly").objectStore(SECRETS);
    const rows = await requestResult(store.getAll());
    const key = await vaultKey();
    const output = [];
    for (const row of rows) {
      if (!row || typeof row.id !== "string" || row.expires_at <= Date.now()) continue;
      try {
        const plaintext = await crypto.subtle.decrypt({
          name: "AES-GCM", iv: row.iv,
          additionalData: secretAad(row.id, row.expires_at), tagLength: 128,
        }, key, row.ciphertext);
        output.push({ id: row.id, expires_at: row.expires_at, value: JSON.parse(new TextDecoder().decode(plaintext)) });
      } catch {
        // Never return a secret whose authenticated ciphertext cannot be opened.
      }
    }
    return output;
  } finally {
    db.close();
  }
}

export async function removeSecret(id) {
  const db = await openDb();
  try {
    const transaction = db.transaction(SECRETS, "readwrite");
    transaction.objectStore(SECRETS).delete(id);
    await new Promise((resolve, reject) => {
      transaction.oncomplete = resolve;
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error || Error("private item deletion aborted"));
    });
  } finally {
    db.close();
  }
}

export async function countSignals() {
  const db = await openDb();
  try {
    const index = db.transaction(SIGNALS, "readonly").objectStore(SIGNALS).index("by_expiry");
    return await requestResult(index.count(IDBKeyRange.lowerBound(Date.now(), true)));
  } finally {
    db.close();
  }
}

export async function readSignals(category = null) {
  const db = await openDb();
  try {
    const store = db.transaction(SIGNALS, "readonly").objectStore(SIGNALS);
    const rows = category
      ? await requestResult(store.index("by_category").getAll(IDBKeyRange.only(category)))
      : await requestResult(store.getAll());
    if (rows.length === 0) return [];
    const key = await vaultKey();
    const output = [];
    for (const row of rows) {
      if (row.expires_at <= Date.now()) continue;
      try {
        const plaintext = await crypto.subtle.decrypt({
          name: "AES-GCM", iv: row.iv,
          additionalData: aad(row.id, row.category, row.expires_at), tagLength: 128,
        }, key, row.ciphertext);
        output.push({
          id: row.id, category: row.category, expires_at: row.expires_at,
          signal: JSON.parse(new TextDecoder().decode(plaintext)),
        });
      } catch {
        // Fail closed on tampered records.
      }
    }
    return output;
  } finally {
    db.close();
  }
}

export async function purgeExpired() {
  const db = await openDb();
  let deleted = 0;
  try {
    const transaction = db.transaction([SIGNALS, SECRETS], "readwrite");
    for (const name of [SIGNALS, SECRETS]) {
      const request = transaction.objectStore(name).index("by_expiry").openCursor(IDBKeyRange.upperBound(Date.now()));
      request.onsuccess = () => {
        const cursor = request.result;
        if (cursor) { cursor.delete(); deleted++; cursor.continue(); }
      };
    }
    await new Promise((resolve, reject) => {
      transaction.oncomplete = resolve;
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error || Error("purge aborted"));
    });
    return deleted;
  } finally {
    db.close();
  }
}

export async function wipeVault() {
  const db = await openDb();
  try {
    const transaction = db.transaction([KEYS, SIGNALS, SECRETS], "readwrite");
    transaction.objectStore(KEYS).delete(KEY_ID);
    transaction.objectStore(SIGNALS).clear();
    transaction.objectStore(SECRETS).clear();
    await new Promise((resolve, reject) => {
      transaction.oncomplete = resolve;
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error || Error("wipe aborted"));
    });
    keyPromise = undefined;
  } finally {
    db.close();
  }
}
