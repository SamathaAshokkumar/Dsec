const enabled = document.getElementById("enabled");
const count = document.getElementById("count");
const status = document.getElementById("status");
const campaignContainer = document.getElementById("campaigns");
const rewardsContainer = document.getElementById("rewards");
const refreshButton = document.getElementById("refresh-campaigns");
const refreshRewardsButton = document.getElementById("refresh-rewards");
const campaignsSection = document.getElementById("campaign-section");
const rewardsSection = document.getElementById("rewards-section");

function sendMessage(message) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(message, (response) => {
      if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message || "Extension service unavailable."));
      if (!response?.ok) return reject(new Error(response?.reason || "The request could not be completed."));
      resolve(response);
    });
  });
}

function money(paise) {
  return new Intl.NumberFormat("en-IN", { style: "currency", currency: "INR", maximumFractionDigits: 2 })
    .format((Number(paise) || 0) / 100);
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function renderEmpty(container, message) {
  container.replaceChildren(element("p", "empty", message));
}

function renderCampaign(match) {
  const campaign = match.campaign;
  const card = element("article", "campaign");
  card.append(
    element("h3", "", campaign.name),
    element("div", "muted", campaign.brandName + " · " + campaign.category),
  );
  const meta = element("div", "meta");
  meta.append(
    element("span", "reward", "Listed base reward: " + money(campaign.baseRewardPaise)),
    element("span", "muted", campaign.remainingSlots.toLocaleString("en-IN") + " slots left"),
  );
  card.append(meta);

  const matchInfo = element("p", "muted",
    match.totalMatches + " local record(s) match. This preview contains " + match.selectedCount +
    " record(s)" + (match.totalMatches > match.selectedCount ? " (10 most recent)." : "."));
  const previewTitle = element("div", "preview-title", "Exact preview JSON");
  const preview = element("pre", "preview");
  preview.textContent = JSON.stringify(match.preview, null, 2);
  card.append(matchInfo, previewTitle, preview);

  if (match.submissionStatus === "submitted") {
    card.append(element("p", "decision", "Submitted successfully. Your reviewed data was encrypted before upload."));
    const rewardHint = element("p", "muted", "Check My Rewards for any coupon or offer from this brand.");
    card.append(rewardHint);
    return card;
  }

  if (match.submissionStatus === "pending_retry") {
    card.append(element("p", "decision", "A previous attempt may have reached the relay. Retrying uses the same encrypted payload and token to avoid consuming another slot."));
  } else if (match.decision === "blocked_local") {
    card.append(element("p", "decision", "You previously blocked this campaign locally. No data was sent."));
  } else if (match.decision === "allow_local_only") {
    card.append(element("p", "muted", "You previously approved locally, but that did not submit anything. Review and submit explicitly below."));
  }

  card.append(element("p", "muted",
    "Review the exact records above. Approve & Submit sends this preview encrypted to the campaign brand. The relay still receives network metadata and a token hash."));

  const actions = element("div", "actions");
  const submit = element("button", "button primary",
    match.submissionStatus === "pending_retry" ? "Retry submission" : "Approve & Submit");
  const block = element("button", "button secondary", "Block locally");
  submit.type = "button";
  block.type = "button";
  submit.addEventListener("click", async () => {
    if (!confirm("Submit these " + match.selectedCount + " reviewed record(s) to " + campaign.brandName +
        "? They will be encrypted for the brand, which can decrypt them. This cannot be recalled after submission.")) return;
    submit.disabled = true;
    block.disabled = true;
    status.textContent = "Preparing encryption and solving the abuse-protection check…";
    try {
      const response = await sendMessage({
        type: "DSEC_SUBMIT_CAMPAIGN",
        campaignId: campaign.id,
        signalIds: match.signalIds,
      });
      status.textContent = response.alreadySubmitted
        ? "This exact selection was already submitted."
        : "Encrypted submission accepted. Your raw reward token remains in your encrypted local vault.";
      await loadCampaigns();
    } catch (error) {
      status.textContent = "Submission not confirmed: " + error.message + ". You can safely retry the same preview.";
      submit.disabled = false;
      block.disabled = false;
    }
  });
  block.addEventListener("click", async () => {
    submit.disabled = true;
    block.disabled = true;
    try {
      await sendMessage({ type: "DSEC_CAMPAIGN_DECISION", campaignId: campaign.id, decision: "blocked_local" });
      status.textContent = "Blocked locally. No shopping data was uploaded.";
      await loadCampaigns();
    } catch (error) {
      status.textContent = error.message;
      submit.disabled = false;
      block.disabled = false;
    }
  });
  actions.append(submit, block);
  card.append(actions);
  return card;
}

function renderOffer(item) {
  const card = element("article", "offer");
  card.append(element("h3", "", item.campaignName || "Dsec campaign"));
  card.append(element("div", "muted", "Reward status: " + item.offer.status));
  if (item.offer.coupon_code) {
    card.append(element("div", "coupon", item.offer.coupon_code));
    const copy = element("button", "button secondary", "Copy coupon");
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(item.offer.coupon_code);
        status.textContent = "Coupon copied.";
      } catch {
        status.textContent = "Could not copy automatically. Select the coupon text instead.";
      }
    });
    card.append(copy);
  }
  if (Number(item.offer.reward_paise) > 0) {
    card.append(element("p", "reward", "Listed reward value: " + money(item.offer.reward_paise)));
  }
  if (item.offer.expires_at) {
    card.append(element("p", "muted", "Expires: " + new Date(item.offer.expires_at).toLocaleString()));
  }
  return card;
}

async function refreshStats() {
  const response = await sendMessage({ type: "DSEC_STATS" });
  count.textContent = String(response.count ?? 0);
}

async function loadCampaigns() {
  refreshButton.disabled = true;
  renderEmpty(campaignContainer, "Checking active campaigns and matching them against the local vault…");
  try {
    const response = await sendMessage({ type: "DSEC_GET_MATCHES" });
    const matches = Array.isArray(response.matches) ? response.matches : [];
    if (!matches.length) {
      renderEmpty(campaignContainer, response.localSignalCount === 0
        ? "Your local vault has no active shopping records yet. Enable capture and browse supported retailer pages to build a local match. No shopping data was sent."
        : "No active campaign with a valid brand encryption key currently matches your local categories.");
      return;
    }
    campaignContainer.replaceChildren(...matches.map(renderCampaign));
  } catch (error) {
    renderEmpty(campaignContainer, "Campaign check unavailable: " + error.message);
  } finally {
    refreshButton.disabled = false;
  }
}

async function loadRewards() {
  refreshRewardsButton.disabled = true;
  renderEmpty(rewardsContainer, "Checking offers linked to locally stored submission tokens…");
  try {
    const response = await sendMessage({ type: "DSEC_GET_REWARDS" });
    const offers = Array.isArray(response.offers) ? response.offers : [];
    if (!offers.length) {
      renderEmpty(rewardsContainer, "No active offer found yet. Check again after the brand has reviewed your submission.");
      return;
    }
    rewardsContainer.replaceChildren(...offers.map(renderOffer));
  } catch (error) {
    renderEmpty(rewardsContainer, "Rewards check unavailable: " + error.message);
  } finally {
    refreshRewardsButton.disabled = false;
  }
}

function switchTab(tab) {
  const campaignsActive = tab === "campaigns";
  campaignsSection.hidden = !campaignsActive;
  rewardsSection.hidden = campaignsActive;
  document.getElementById("tab-campaigns").setAttribute("aria-selected", String(campaignsActive));
  document.getElementById("tab-rewards").setAttribute("aria-selected", String(!campaignsActive));
  if (!campaignsActive) void loadRewards();
}
document.getElementById("tab-campaigns").addEventListener("click", () => switchTab("campaigns"));
document.getElementById("tab-rewards").addEventListener("click", () => switchTab("rewards"));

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
refreshRewardsButton.addEventListener("click", () => void loadRewards());

document.getElementById("wipe").addEventListener("click", async () => {
  if (!confirm("Delete the local vault, encryption key, pending submissions, reward claim tokens and local campaign decisions? Unclaimed rewards may become inaccessible.")) return;
  try {
    await sendMessage({ type: "DSEC_WIPE" });
    count.textContent = "0";
    renderEmpty(campaignContainer, "The local vault is empty. No campaign previews can be matched.");
    renderEmpty(rewardsContainer, "Local claim tokens deleted.");
    status.textContent = "Local vault, pending submissions and reward claim tokens wiped.";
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
