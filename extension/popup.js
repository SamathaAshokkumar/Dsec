const enabled = document.getElementById("enabled");
const count = document.getElementById("count");
const status = document.getElementById("status");
const campaignContainer = document.getElementById("campaigns");
const refreshButton = document.getElementById("refresh-campaigns");

function sendMessage(message) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(message, (response) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message || "Extension service unavailable."));
        return;
      }
      if (!response?.ok) {
        reject(new Error(response?.reason || "The request could not be completed."));
        return;
      }
      resolve(response);
    });
  });
}

function money(paise) {
  return new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency: "INR",
    maximumFractionDigits: 2,
  }).format((Number(paise) || 0) / 100);
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function renderEmpty(message) {
  campaignContainer.replaceChildren(element("p", "empty", message));
}

function renderCampaign(match) {
  const campaign = match.campaign;
  const card = element("article", "campaign");
  const title = element("h3", "", campaign.name);
  const brand = element("div", "muted", campaign.brandName + " · " + campaign.category);
  const meta = element("div", "meta");
  const reward = element("span", "reward", "Listed base reward: " + money(campaign.baseRewardPaise));
  const slots = element("span", "muted", campaign.remainingSlots.toLocaleString("en-IN") + " slots left");
  meta.append(reward, slots);

  const matchInfo = element(
    "p",
    "muted",
    match.totalMatches + " local record(s) match. The preview below contains " +
      match.selectedCount + " record(s)" +
      (match.totalMatches > match.selectedCount ? " (limited to the 10 most recent)." : "."),
  );

  const previewTitle = element("div", "preview-title", "Exact preview JSON");
  const preview = element("pre", "preview");
  preview.textContent = JSON.stringify(match.preview, null, 2);

  card.append(title, brand, meta, matchInfo, previewTitle, preview);

  if (match.decision === "allow_local_only") {
    card.append(element("p", "decision", "Approved on this device. Nothing has been uploaded or shared."));
  } else if (match.decision === "blocked_local") {
    card.append(element("p", "decision", "Blocked on this device. Nothing was uploaded or shared."));
  }

  const explanation = element(
    "p",
    "muted",
    "Review every field above. Approving records your decision locally; it does not submit this data. You can change this choice later.",
  );
  const actions = element("div", "actions");
  const allow = element("button", "button primary", match.decision === "allow_local_only" ? "Approved locally" : "Approve locally");
  const block = element("button", "button secondary", match.decision === "blocked_local" ? "Blocked" : "Block");
  allow.type = "button";
  block.type = "button";
  allow.disabled = match.decision === "allow_local_only";
  block.disabled = match.decision === "blocked_local";

  const decide = async (decision) => {
    allow.disabled = true;
    block.disabled = true;
    try {
      await sendMessage({
        type: "DSEC_CAMPAIGN_DECISION",
        campaignId: campaign.id,
        decision,
      });
      status.textContent = decision === "allow_local_only"
        ? "Decision saved locally. No shopping data was uploaded."
        : "Blocked. No shopping data was uploaded.";
      await loadCampaigns();
    } catch (error) {
      status.textContent = error.message;
      allow.disabled = match.decision === "allow_local_only";
      block.disabled = match.decision === "blocked_local";
    }
  };

  allow.addEventListener("click", () => void decide("allow_local_only"));
  block.addEventListener("click", () => void decide("blocked_local"));
  actions.append(allow, block);
  card.append(explanation, actions);

  return card;
}

async function refreshStats() {
  const response = await sendMessage({ type: "DSEC_STATS" });
  count.textContent = String(response.count ?? 0);
}

async function loadCampaigns() {
  refreshButton.disabled = true;
  renderEmpty("Checking active campaigns and matching them against the local vault…");
  try {
    const response = await sendMessage({ type: "DSEC_GET_MATCHES" });
    const matches = Array.isArray(response.matches) ? response.matches : [];
    if (!matches.length) {
      renderEmpty(response.localSignalCount === 0
        ? "Your local vault has no active shopping records yet. Enable capture and browse supported retailer pages to build a local match. No shopping data was sent."
        : "No active campaign currently matches your local categories. No shopping data was sent.");
      return;
    }
    campaignContainer.replaceChildren(...matches.map(renderCampaign));
  } catch (error) {
    renderEmpty("Campaign check unavailable: " + error.message);
  } finally {
    refreshButton.disabled = false;
  }
}

enabled.addEventListener("change", async () => {
  try {
    await chrome.storage.local.set({ trackingEnabled: enabled.checked });
    status.textContent = enabled.checked
      ? "Local capture enabled."
      : "Local capture disabled. Existing records remain on this device.";
    await refreshStats();
    await loadCampaigns();
  } catch {
    status.textContent = "Could not update local capture settings.";
  }
});

refreshButton.addEventListener("click", () => void loadCampaigns());

document.getElementById("wipe").addEventListener("click", async () => {
  if (!confirm("Delete the vault key, all encrypted records and local campaign decisions on this browser?")) return;
  try {
    await sendMessage({ type: "DSEC_WIPE" });
    count.textContent = "0";
    renderEmpty("The local vault is empty. No campaign previews can be matched.");
    status.textContent = "Local vault and local campaign decisions wiped.";
  } catch (error) {
    status.textContent = "Wipe failed: " + error.message;
  }
});

async function initialize() {
  try {
    const settings = await chrome.storage.local.get("trackingEnabled");
    enabled.checked = settings.trackingEnabled === true;
    await refreshStats();
  } catch (error) {
    count.textContent = "—";
    status.textContent = "Vault unavailable: " + error.message;
  }
  await loadCampaigns();
}

void initialize();
