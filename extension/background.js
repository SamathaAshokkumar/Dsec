import { countSignals, purgeExpired, saveSignal, wipeVault } from "./vault.js";

const ALARM = "dsec-purge-expired";
const MAX_SIGNAL_BYTES = 2_048;
const MAX_CATEGORY_LENGTH = 180;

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
      if (!isExtensionPopup(sender)) {
        return { ok: false, reason: "popup_only" };
      }
      return { ok: true, count: await countSignals() };
    }

    if (message?.type === "DSEC_WIPE") {
      if (!isExtensionPopup(sender)) {
        return { ok: false, reason: "popup_only" };
      }
      await wipeVault();
      return { ok: true };
    }

    return { ok: false, reason: "unsupported_message" };
  })().then(reply).catch((error) => {
    reply({ ok: false, reason: String(error?.message || error) });
  });

  return true;
});

void ensureAlarm();
