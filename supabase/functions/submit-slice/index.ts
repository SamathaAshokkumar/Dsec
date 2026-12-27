import { createClient } from "npm:@supabase/supabase-js@2.121.0";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

type RelayClient = {
  rpc(name: string, args?: Record<string, unknown>): Promise<{ data: any; error: any }>;
  from(table: string): any;
};

async function readLimitedBody(request: Request, maximumBytes: number): Promise<string> {
  const lengthHeader = request.headers.get("content-length");
  if (lengthHeader && /^[0-9]+$/.test(lengthHeader) && Number(lengthHeader) > maximumBytes) {
    throw new RangeError("request_too_large");
  }
  const reader = request.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maximumBytes) {
      await reader.cancel();
      throw new RangeError("request_too_large");
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

function response(body: unknown, status = 200, extra: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, ...extra },
  });
}

function b64url(bytes: Uint8Array) {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}


function decodeBase64Url(value: string) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  return atob(base64 + "=".repeat((4 - base64.length % 4) % 4));
}

function validEnvelope(encoded: string) {
  try {
    const binary = decodeBase64Url(encoded);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    const envelope = JSON.parse(new TextDecoder().decode(bytes));
    if (envelope?.v !== 1 || envelope?.alg !== "RSA-OAEP-256+A256GCM") return false;
    if (typeof envelope.wrappedKey !== "string" || !BASE64URL_RE.test(envelope.wrappedKey)) return false;
    if (typeof envelope.iv !== "string" || !BASE64URL_RE.test(envelope.iv)) return false;
    if (typeof envelope.ciphertext !== "string" || !BASE64URL_RE.test(envelope.ciphertext)) return false;
    const wrapped = decodeBase64Url(envelope.wrappedKey);
    const iv = decodeBase64Url(envelope.iv);
    const ciphertext = decodeBase64Url(envelope.ciphertext);
    return wrapped.length === 256 && iv.length === 12 && ciphertext.length >= 16 && ciphertext.length <= 24000;
  } catch {
    return false;
  }
}

function leadingZeroBits(bytes: Uint8Array, bits: number) {
  let remaining = bits;
  for (const byte of bytes) {
    if (remaining >= 8) {
      if (byte !== 0) return false;
      remaining -= 8;
    } else {
      return remaining <= 0 || (byte >>> (8 - remaining)) === 0;
    }
  }
  return remaining <= 0;
}

async function digestProof(nonce: string, campaignId: string, counter: number) {
  return new Uint8Array(await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(nonce + ":" + campaignId + ":" + counter),
  ));
}

async function fingerprintIp(ip: string, pepper: string) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(pepper), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(ip));
  return b64url(new Uint8Array(digest));
}

async function rateKey(scope: string, ip: string, pepper: string) {
  return fingerprintIp(scope + ":" + ip, pepper);
}

function trustedClientIp(request: Request): string | null {
  // Supabase's Cloudflare edge normally injects this header. Do not trust a
  // client-supplied X-Forwarded-For value for abuse controls.
  const candidate = request.headers.get("cf-connecting-ip")?.trim();
  if (!candidate || candidate.length > 64 || candidate.includes(",")) return null;
  return candidate;
}

function makeAdmin(): RelayClient {
  const url = Deno.env.get("SUPABASE_URL");
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !key) throw new Error("Server configuration is incomplete.");
  return createClient(url, key, { auth: { autoRefreshToken: false, persistSession: false } }) as unknown as RelayClient;
}

async function consumeRateLimit(admin: RelayClient, key: string, limit: number, seconds: number) {
  const { data, error } = await admin.rpc("consume_dsec_rate_limit", {
    p_rate_key: key,
    p_limit: limit,
    p_window_seconds: seconds,
  });
  if (error) throw new Error("Rate-limit service unavailable.");
  return data === true;
}

async function handleChallenge(admin: RelayClient, body: Record<string, unknown>, ip: string, pepper: string) {
  if (typeof body.campaign_id !== "string" || !UUID_RE.test(body.campaign_id)) {
    return response({ error: "invalid_campaign_id" }, 400);
  }
  const ipFingerprint = await fingerprintIp(ip, pepper);
  if (!await consumeRateLimit(admin, await rateKey("challenge", ip, pepper), 20, 600)) {
    return response({ error: "challenge_rate_limited" }, 429, { "Retry-After": "600" });
  }
  const bitsRaw = Number(Deno.env.get("DSEC_POW_DIFFICULTY_BITS") ?? "12");
  const difficultyBits = Number.isInteger(bitsRaw) ? Math.min(18, Math.max(12, bitsRaw)) : 12;
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const campaignRateKey = await fingerprintIp("campaign-challenge:" + body.campaign_id, pepper);
  const { data, error } = await admin.rpc("issue_dsec_pow_challenge", {
    p_campaign_id: body.campaign_id,
    p_ip_fingerprint: ipFingerprint,
    p_nonce: nonce,
    p_difficulty_bits: difficultyBits,
    p_campaign_rate_key: campaignRateKey,
  });
  if (error || !data?.[0]) {
    if (String(error?.message ?? "").includes("campaign_challenge_rate_limited")) {
      return response({ error: "campaign_challenge_rate_limited" }, 429, { "Retry-After": "3600" });
    }
    return response({ error: "campaign_unavailable" }, 409);
  }
  return response({
    challengeId: data[0].challenge_id,
    nonce: data[0].nonce,
    difficultyBits: data[0].difficulty_bits,
    expiresAt: data[0].expires_at,
  });
}

async function handleSubmission(admin: RelayClient, body: Record<string, unknown>, ip: string, pepper: string) {
  const campaignId = body.campaign_id;
  const tokenHash = body.blind_token_hash;
  const encryptedSlice = body.encrypted_slice;
  const challengeId = body.challenge_id;
  const counter = body.proof_counter;
  if (typeof campaignId !== "string" || !UUID_RE.test(campaignId) ||
      typeof tokenHash !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(tokenHash) ||
      typeof encryptedSlice !== "string" || encryptedSlice.length < 32 ||
      encryptedSlice.length > 32768 || !BASE64URL_RE.test(encryptedSlice) || !validEnvelope(encryptedSlice) ||
      typeof challengeId !== "string" || !UUID_RE.test(challengeId) ||
      !Number.isSafeInteger(counter) || Number(counter) < 0 || Number(counter) > 0xffffffff) {
    return response({ error: "invalid_submission_payload" }, 400);
  }

  const ipFingerprint = await fingerprintIp(ip, pepper);
  if (!await consumeRateLimit(admin, await rateKey("submit-global", ip, pepper), 15, 600) ||
      !await consumeRateLimit(admin, await rateKey("submit-campaign:" + campaignId, ip, pepper), 5, 3600)) {
    return response({ error: "submission_rate_limited" }, 429, { "Retry-After": "3600" });
  }

  const { data: challengeRows, error: challengeError } = await admin.rpc("get_dsec_pow_challenge", {
    p_challenge_id: challengeId,
    p_campaign_id: campaignId,
    p_ip_fingerprint: ipFingerprint,
  });
  const challenge = Array.isArray(challengeRows) ? challengeRows[0] : null;
  if (challengeError || !challenge || new Date(challenge.expires_at).getTime() <= Date.now()) {
    return response({ error: "pow_challenge_invalid_or_expired" }, 400);
  }
  const digest = await digestProof(challenge.nonce, campaignId, Number(counter));
  if (!leadingZeroBits(digest, challenge.difficulty_bits)) {
    return response({ error: "pow_solution_invalid" }, 400);
  }

  const { data: consumed, error: consumeError } = await admin.rpc("consume_dsec_pow_challenge", {
    p_challenge_id: challengeId,
    p_campaign_id: campaignId,
    p_ip_fingerprint: ipFingerprint,
  });
  if (consumeError || consumed !== true) {
    return response({ error: "pow_challenge_already_used" }, 409);
  }

  // A campaign-wide sliding window limits distributed attempts that rotate
  // across many source IPs. This is an additional budget guard, not proof of
  // human presence. Failed retries count as attempts; keep the cap configurable.
  const campaignCapRaw = Number(Deno.env.get("DSEC_CAMPAIGN_SUBMISSIONS_PER_HOUR") ?? "25");
  const campaignCap = Number.isInteger(campaignCapRaw)
    ? Math.min(1000, Math.max(1, campaignCapRaw))
    : 25;
  const campaignRateKey = await fingerprintIp("campaign-global:" + campaignId, pepper);
  if (!await consumeRateLimit(admin, campaignRateKey, campaignCap, 3600)) {
    return response({ error: "campaign_hourly_limit_reached" }, 429, { "Retry-After": "3600" });
  }

  const { data: submissionId, error } = await admin.rpc("submit_campaign_submission", {
    p_campaign_id: campaignId,
    p_blind_token_hash: tokenHash,
    p_encrypted_slice: encryptedSlice,
    p_encryption_algorithm: "RSA-OAEP-256+A256GCM",
    p_expires_at: null,
  });
  if (error) {
    const message = String(error.message ?? "");
    if (message.includes("campaign_unavailable")) return response({ error: "campaign_unavailable" }, 409);
    if (message.includes("submission_token_already_used")) return response({ error: "submission_token_already_used" }, 409);
    return response({ error: "submission_failed" }, 400);
  }
  return response({ ok: true, submission_id: submissionId });
}

Deno.serve(async (request: Request) => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return response({ error: "method_not_allowed" }, 405);
  const expectedKey = Deno.env.get("DSEC_PUBLISHABLE_KEY");
  if (!expectedKey || request.headers.get("apikey") !== expectedKey) {
    return response({ error: "invalid_api_key" }, 401);
  }
  const ip = trustedClientIp(request);
  if (!ip) return response({ error: "trusted_client_ip_unavailable" }, 503);
  const pepper = Deno.env.get("DSEC_POW_PEPPER");
  if (!pepper || pepper.length < 32) return response({ error: "abuse_protection_not_configured" }, 503);

  let body: Record<string, unknown>;
  try {
    const raw = await readLimitedBody(request, 40_000);
    body = JSON.parse(raw);
  } catch (error) {
    if (error instanceof RangeError) return response({ error: "request_too_large" }, 413);
    return response({ error: "invalid_json" }, 400);
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return response({ error: "invalid_request" }, 400);
  }

  try {
    const admin = makeAdmin();
    if (body.action === "challenge") return await handleChallenge(admin, body, ip, pepper);
    if (body.action === "submit") return await handleSubmission(admin, body, ip, pepper);
    return response({ error: "unsupported_action" }, 400);
  } catch {
    return response({ error: "relay_unavailable" }, 503);
  }
});
