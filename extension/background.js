import {
  countSignals,
  purgeExpired,
  readSignals,
  saveSignal,
  wipeVault,
} from "./vault.js";
import { SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY } from "./config.js";

const ALARM = "dsec-purge-expired";
const MAX_SIGNAL_BYTES = 2_048;
const MAX_CATEGORY_LENGTH = 180;
const CAMPAIGN_CONSENTS_KEY = "campaignConsents";
const MAX_PREVIEW_SIGNALS = 10;
const MAX_CAMPAIGN_RESULTS = 100;

async function ensureAlarm() {
  if (!(await chrome.alarms.get(ALARM))) {
    chrome.alarms.create(ALARM, { delayInMinutes: 1, periodInMinutes: 360 });
  }
}

function isExtensionPopup(sender) {
  return sender.id === chrome.runtime.id &&
    !sender.tab &&
    sender.url === chrome.runtime.getURL("popup.html");
}

function isAllowedCaptureSender(sender) {
  if (sender.id !== chrome.runtime.id || !sender.tab || !Number.isInteger(sender.tab.id)) {
    return false;
  }
  if (sender.frameId !== 0 || typeof sender.url !== "string") return false;

  try {
    const url = new URL(sender.url);
    if (url.protocol !== "https:") return false;
    const host = url.hostname.toLowerCase();
    return host === "amazon.in" || host.endsWith(".amazon.in") ||
      host === "flipkart.com" || host.endsWith(".flipkart.com");
  } catch {
    return false;
  }
}

function boundedText(value, maxLength) {
  if (typeof value !== "string") return "";
  return value.slice(0, maxLength * 4).replace(/\s+/g, " ").trim().slice(0, maxLength);
}

function sanitizeCapture(message) {
  if (!message || typeof message !== "object" || Array.isArray(message)) return null;
  const category = boundedText(message.category, MAX_CATEGORY_LENGTH);
  const source = message.signal;
  if (!category || !source || typeof source !== "object" || Array.isArray(source)) return null;

  const platform = source.platform;
  const intentType = source.intentType;
  if (!["Amazon.in", "Flipkart"].includes(platform)) return null;
  if (!["SEARCH", "VIEW_DEEP"].includes(intentType)) return null;

  const signal = {
    brand: boundedText(source.brand, 100),
    productTitle: boundedText(source.productTitle, 220),
    priceBucket: boundedText(source.priceBucket, 24),
    platform,
    intentType,
    dayBucket: boundedText(source.dayBucket, 10),
  };

  if (!/^(unknown|[0-9]{1,7}-[0-9]{1,7})$/.test(signal.priceBucket)) return null;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(signal.dayBucket)) return null;
  if (intentType === "SEARCH") signal.searchTerms = boundedText(source.searchTerms, 120);
  if (!signal.productTitle && !signal.searchTerms) return null;

  const size = new TextEncoder().encode(JSON.stringify(signal)).byteLength;
  if (size > MAX_SIGNAL_BYTES) return null;
  return { category, signal };
}

function canonicalCategory(value) {
  const normalized = boundedText(value, MAX_CATEGORY_LENGTH).toLowerCase();
  const rules = [
    [/smartphone|mobile phone|mobiles|cell phone/, "electronics / smartphones"],
    [/laptop|notebook|chromebook/, "electronics / laptops"],
    [/headphone|earphone|earbud|speaker|audio|soundbar/, "electronics / audio"],
    [/shoe|footwear|sneaker|sandal|slipper|flip flop/, "footwear"],
    [/clothing|apparel|fashion|kurta|shirt|jeans|dress/, "fashion / clothing"],
    [/home|kitchen|cookware|furniture|appliance/, "home & kitchen"],
    [/beauty|personal care|skin care|hair care|cosmetic/, "beauty & personal care"],
    [/book|novel|textbook/, "books"],
  ];
  for (const [pattern, category] of rules) {
    if (pattern.test(normalized)) return category;
  }
  return normalized.replace(/\s+/g, " ").trim();
}

function validCampaign(row) {
  if (!row || typeof row !== "object") return false;
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(row.id)) return false;
  if (row.status !== "active") return false;
  if (typeof row.name !== "string" || row.name.length < 2 || row.name.length > 100) return false;
  if (typeof row.brand_name !== "string" || row.brand_name.length < 2 || row.brand_name.length > 80) return false;
  if (typeof row.target_category !== "string" || row.target_category.length < 2 || row.target_category.length > 180) return false;
  if (!Number.isInteger(row.base_reward_paise) || row.base_reward_paise < 0 || row.base_reward_paise > 1_000_000) return false;
  if (!Number.isInteger(row.remaining_slots) || row.remaining_slots < 0 || row.remaining_slots > 100_000) return false;
  if (!Number.isInteger(row.max_slots) || row.max_slots < 1 || row.max_slots > 100_000) return false;
  if (row.expires_at !== null && row.expires_at !== undefined) {
    const expires = Date.parse(row.expires_at);
    if (!Number.isFinite(expires) || expires <= Date.now()) return false;
  }
  return true;
}

async function fetchActiveCampaigns() {
  if (!SUPABASE_URL || !SUPABASE_PUBLISHABLE_KEY) {
    throw new Error("Campaign discovery is not configured.");
  }

  const endpoint = new URL("/rest/v1/campaigns", SUPABASE_URL);
  endpoint.searchParams.set(
    "select",
    "id,name,brand_name,target_category,base_reward_paise,max_slots,remaining_slots,status,expires_at",
  );
  endpoint.searchParams.set("status", "eq.active");
  endpoint.searchParams.set("order", "created_at.desc");
  endpoint.searchParams.set("limit", String(MAX_CAMPAIGN_RESULTS));

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);
  try {
    const response = await fetch(endpoint, {
      method: "GET",
      cache: "no-store",
      signal: controller.signal,
      headers: {
        apikey: SUPABASE_PUBLISHABLE_KEY,
        Authorization: "Bearer " + SUPABASE_PUBLISHABLE_KEY,
        Accept: "application/json",
      },
    });

    if (!response.ok) {
      const detail = (await response.text()).slice(0, 240);
      throw new Error("Campaign service returned HTTP " + response.status + (detail ? ": " + detail : ""));
    }

    const rows = await response.json();
    if (!Array.isArray(rows)) throw new Error("Campaign service returned an invalid response.");
    return rows.filter(validCampaign).filter((row) => row.remaining_slots > 0);
  } finally {
    clearTimeout(timeout);
  }
}

function makeShareSlice(campaign, matchedSignals) {
  const sorted = [...matchedSignals].sort((a, b) => {
    const expiryOrder = Number(b.expires_at || 0) - Number(a.expires_at || 0);
    if (expiryOrder !== 0) return expiryOrder;
    return String(b.signal?.dayBucket || "").localeCompare(String(a.signal?.dayBucket || ""));
  });
  const selected = sorted.slice(0, MAX_PREVIEW_SIGNALS);
  const signals = selected.map(({ signal }) => {
    const item = {
      platform: signal.platform,
      intentType: signal.intentType,
      dayBucket: signal.dayBucket,
      priceBucket: signal.priceBucket || "unknown",
    };
    if (signal.brand) item.brand = signal.brand;
    if (signal.productTitle) item.productTitle = signal.productTitle;
    if (signal.searchTerms) item.searchTerms = signal.searchTerms;
    return item;
  });

  return {
    preview: {
      schemaVersion: 1,
      campaignId: campaign.id,
      category: campaign.target_category,
      signals,
    },
    signalIds: selected.map((entry) => entry.id),
    totalMatches: matchedSignals.length,
    selectedCount: selected.length,
  };
}

async function readCampaignDecisions() {
  const values = await chrome.storage.local.get(CAMPAIGN_CONSENTS_KEY);
  return Array.isArray(values[CAMPAIGN_CONSENTS_KEY]) ? values[CAMPAIGN_CONSENTS_KEY] : [];
}

async function getCampaignMatches() {
  const [campaigns, signals, decisions] = await Promise.all([
    fetchActiveCampaigns(),
    readSignals(),
    readCampaignDecisions(),
  ]);

  const matches = [];
  for (const campaign of campaigns) {
    const target = canonicalCategory(campaign.target_category);
    const matchedSignals = signals.filter((entry) =>
      canonicalCategory(entry.category) === target,
    );
    if (!matchedSignals.length) continue;

    const share = makeShareSlice(campaign, matchedSignals);
    const prior = decisions.find((decision) =>
      decision.campaignId === campaign.id &&
      JSON.stringify(decision.signalIds) === JSON.stringify(share.signalIds),
    );

    matches.push({
      campaign: {
        id: campaign.id,
        name: campaign.name,
        brandName: campaign.brand_name,
        category: campaign.target_category,
        baseRewardPaise: campaign.base_reward_paise,
        remainingSlots: campaign.remaining_slots,
        expiresAt: campaign.expires_at || null,
      },
      preview: share.preview,
      signalIds: share.signalIds,
      totalMatches: share.totalMatches,
      selectedCount: share.selectedCount,
      decision: prior?.decision || "pending",
      decidedAt: prior?.decidedAt || null,
    });
  }
  return { matches, localSignalCount: signals.length };
}

async function recordCampaignDecision(campaignId, decision) {
  if (typeof campaignId !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(campaignId)) {
    throw new TypeError("Invalid campaign identifier.");
  }
  if (!["allow_local_only", "blocked_local"].includes(decision)) {
    throw new TypeError("Unsupported consent decision.");
  }

  // Re-fetch and re-match at click time so the decision is tied to the exact
  // currently active campaign and exact locally selected record IDs.
  const result = await getCampaignMatches();
  const current = result.matches.find((entry) => entry.campaign.id === campaignId);
  if (!current) throw new Error("This campaign no longer matches your local signals.");

  const decisions = await readCampaignDecisions();
  const next = decisions.filter((entry) => entry.campaignId !== campaignId);
  next.unshift({
    campaignId,
    signalIds: current.signalIds,
    decision,
    decidedAt: new Date().toISOString(),
  });
  await chrome.storage.local.set({
    [CAMPAIGN_CONSENTS_KEY]: next.slice(0, 100),
  });

  return {
    campaignId,
    decision,
    selectedCount: current.selectedCount,
    shared: false,
  };
}

chrome.runtime.onInstalled.addListener(() => {
  void ensureAlarm();
  void purgeExpired().catch(() => {});
});

chrome.runtime.onStartup.addListener(() => {
  void ensureAlarm();
  void purgeExpired().catch(() => {});
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM) void purgeExpired().catch(() => {});
});

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  (async () => {
    if (sender.id !== chrome.runtime.id) {
      return { ok: false, reason: "untrusted_sender" };
    }

    if (message?.type === "DSEC_CAPTURE") {
      if (!isAllowedCaptureSender(sender)) {
        return { ok: false, reason: "capture_sender_not_allowed" };
      }
      const prefs = await chrome.storage.local.get("trackingEnabled");
      if (prefs.trackingEnabled !== true) {
        return { ok: false, reason: "tracking_disabled" };
      }
      const cleaned = sanitizeCapture(message);
      if (!cleaned) return { ok: false, reason: "invalid_capture_payload" };
      return { ok: true, id: await saveSignal(cleaned.category, cleaned.signal) };
    }

    if (message?.type === "DSEC_STATS") {
      if (!isExtensionPopup(sender)) return { ok: false, reason: "popup_only" };
      return { ok: true, count: await countSignals() };
    }

    if (message?.type === "DSEC_GET_MATCHES") {
      if (!isExtensionPopup(sender)) return { ok: false, reason: "popup_only" };
      return { ok: true, ...(await getCampaignMatches()) };
    }

    if (message?.type === "DSEC_CAMPAIGN_DECISION") {
      if (!isExtensionPopup(sender)) return { ok: false, reason: "popup_only" };
      const result = await recordCampaignDecision(message.campaignId, message.decision);
      return { ok: true, ...result };
    }

    if (message?.type === "DSEC_WIPE") {
      if (!isExtensionPopup(sender)) return { ok: false, reason: "popup_only" };
      await wipeVault();
      await chrome.storage.local.remove(CAMPAIGN_CONSENTS_KEY);
      return { ok: true };
    }

    return { ok: false, reason: "unsupported_message" };
  })().then(reply).catch((error) => {
    reply({ ok: false, reason: String(error?.message || error) });
  });

  return true;
});

void ensureAlarm();
