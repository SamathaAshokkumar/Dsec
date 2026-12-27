import { createClient } from "npm:@supabase/supabase-js@2.121.0";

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

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};

function response(body: unknown, status = 200, extra: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, ...extra } });
}

function base64url(bytes: Uint8Array) {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function hashToken(token: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return base64url(new Uint8Array(digest));
}

async function hmac(value: string, pepper: string) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(pepper), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  return base64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value))));
}

Deno.serve(async (request: Request) => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return response({ error: "method_not_allowed" }, 405);
  const expectedKey = Deno.env.get("DSEC_PUBLISHABLE_KEY");
  if (!expectedKey || request.headers.get("apikey") !== expectedKey) return response({ error: "invalid_api_key" }, 401);
  const ip = request.headers.get("cf-connecting-ip")?.trim();
  if (!ip || ip.length > 64 || ip.includes(",")) return response({ error: "trusted_client_ip_unavailable" }, 503);

  const pepper = Deno.env.get("DSEC_POW_PEPPER");
  const url = Deno.env.get("SUPABASE_URL");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!pepper || pepper.length < 32 || !url || !serviceKey) {
    return response({ error: "server_configuration_incomplete" }, 503);
  }

  let body: Record<string, unknown>;
  try {
    const raw = await readLimitedBody(request, 8192);
    body = JSON.parse(raw);
  } catch (error) {
    if (error instanceof RangeError) return response({ error: "request_too_large" }, 413);
    return response({ error: "invalid_json" }, 400);
  }
  if (!body || typeof body !== "object" || Array.isArray(body) ||
      !Array.isArray(body.tokens) || body.tokens.length < 1 || body.tokens.length > 50 ||
      !body.tokens.every((token) => typeof token === "string" && /^[A-Za-z0-9_-]{43}$/.test(token))) {
    return response({ error: "invalid_tokens" }, 400);
  }

  const admin = createClient(url, serviceKey, { auth: { autoRefreshToken: false, persistSession: false } }) as unknown as RelayClient;
  try {
    const rateKey = await hmac("claim:" + ip, pepper);
    const { data: allowed, error: rateError } = await admin.rpc("consume_dsec_rate_limit", {
      p_rate_key: rateKey, p_limit: 30, p_window_seconds: 3600,
    });
    if (rateError) return response({ error: "rate_limit_service_unavailable" }, 503);
    if (allowed !== true) return response({ error: "rate_limited" }, 429, { "Retry-After": "3600" });

    const hashes = [...new Set(await Promise.all((body.tokens as string[]).map(hashToken)))];
    const { data: submissions, error: submissionError } = await admin
      .from("campaign_submissions")
      .select("id")
      .in("blind_token_hash", hashes)
      .gt("expires_at", new Date().toISOString());
    if (submissionError) return response({ error: "offer_lookup_unavailable" }, 503);
    if (!submissions?.length) return response({ offers: [] });

    const submissionRows = submissions as Array<{ id: string }>;
    const submissionIds = submissionRows.map((submission: { id: string }) => submission.id);
    const { data: offers, error: offerError } = await admin
      .from("token_offers")
      .select("submission_id,coupon_code,reward_paise,status,created_at,expires_at")
      .in("submission_id", submissionIds)
      .in("status", ["pending", "claimed"]);
    if (offerError) return response({ error: "offer_lookup_unavailable" }, 503);

    const now = Date.now();
    const offerRows = (offers ?? []) as Array<{
      submission_id: string;
      coupon_code: string | null;
      reward_paise: number;
      status: string;
      created_at: string;
      expires_at: string | null;
    }>;
    const activeOffers = offerRows
      .filter((offer: { expires_at: string | null }) => !offer.expires_at || new Date(offer.expires_at).getTime() > now)
      .map((offer: {
        submission_id: string;
        coupon_code: string | null;
        reward_paise: number;
        status: string;
        created_at: string;
        expires_at: string | null;
      }) => ({
        submission_id: offer.submission_id,
        coupon_code: offer.coupon_code,
        reward_paise: offer.reward_paise,
        status: offer.status,
        created_at: offer.created_at,
        expires_at: offer.expires_at,
      }));
    return response({ offers: activeOffers });
  } catch {
    return response({ error: "offer_lookup_unavailable" }, 503);
  }
});
