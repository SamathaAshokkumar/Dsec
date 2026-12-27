import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import type { Session } from "@supabase/supabase-js";
import { isSupabaseConfigured, supabase } from "./lib/supabase";
import {
  createBrandKeyBackup,
  decryptCampaignEnvelope,
  importBrandKeyBackup,
  loadBrandPrivateKey,
} from "./lib/brand-keys";

type Campaign = {
  id: string;
  owner_id: string;
  name: string;
  brand_name: string;
  target_category: string;
  base_reward_paise: number;
  max_slots: number;
  remaining_slots: number;
  brand_public_key: string | null;
  status: "draft" | "active" | "paused" | "completed";
  created_at: string;
  updated_at: string;
};
type InboxItem = {
  id: string;
  campaign_id: string;
  submitted_at: string;
  expires_at: string;
  records: Array<Record<string, unknown>>;
};
const money = (paise: number) => new Intl.NumberFormat("en-IN", {
  style: "currency", currency: "INR", maximumFractionDigits: 2,
}).format(paise / 100);
const emptyForm = { brand_name: "", name: "", target_category: "", reward: "10", slots: "100" };

function canonicalCategory(value: string) {
  const normalized = value.trim().replace(/\s+/g, " ").toLowerCase();
  const rules: Array<[RegExp, string]> = [
    [/smartphone|mobile phone|mobiles|cell phone/, "Electronics / Smartphones"],
    [/laptop|notebook|chromebook/, "Electronics / Laptops"],
    [/headphone|earphone|earbud|speaker|audio|soundbar/, "Electronics / Audio"],
    [/shoe|footwear|sneaker|sandal|slipper|flip flop/, "Footwear"],
    [/clothing|apparel|fashion|kurta|shirt|jeans|dress/, "Fashion / Clothing"],
    [/home|kitchen|cookware|furniture|appliance/, "Home & Kitchen"],
    [/beauty|personal care|skin care|hair care|cosmetic/, "Beauty & Personal Care"],
    [/book|novel|textbook/, "Books"],
  ];
  for (const [pattern, canonical] of rules) if (pattern.test(normalized)) return canonical;
  return value.trim().replace(/\s+/g, " ");
}

function competitorSummary(records: Array<Record<string, unknown>>) {
  const counts = new Map<string, number>();
  for (const record of records) {
    const brand = typeof record.brand === "string" ? record.brand.trim() : "";
    if (brand) counts.set(brand, (counts.get(brand) ?? 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
}

function downloadBackup(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
}

export default function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [email, setEmail] = useState("");
  const [authMessage, setAuthMessage] = useState("");
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState("");
  const [notice, setNotice] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState(emptyForm);
  const [passphrases, setPassphrases] = useState<Record<string, string>>({});
  const [confirmPassphrases, setConfirmPassphrases] = useState<Record<string, string>>({});
  const [keyFiles, setKeyFiles] = useState<Record<string, File | null>>({});
  const [inbox, setInbox] = useState<Record<string, InboxItem[]>>({});
  const [offerCodes, setOfferCodes] = useState<Record<string, string>>({});
  const [offerRewards, setOfferRewards] = useState<Record<string, string>>({});
  const [offered, setOffered] = useState<Record<string, boolean>>({});

  useEffect(() => {
    if (!supabase) return;
    void supabase.auth.getSession().then(({ data }) => setSession(data.session));
    const { data } = supabase.auth.onAuthStateChange((_event, nextSession) => setSession(nextSession));
    return () => data.subscription.unsubscribe();
  }, []);

  const loadCampaigns = useCallback(async () => {
    if (!supabase || !session?.user.id) {
      setCampaigns([]);
      return;
    }
    setLoading(true);
    const { data, error } = await supabase.from("campaigns")
      .select("id,owner_id,name,brand_name,target_category,base_reward_paise,max_slots,remaining_slots,brand_public_key,status,created_at,updated_at")
      .eq("owner_id", session.user.id)
      .order("created_at", { ascending: false }).limit(50);
    if (error) setNotice(error.message);
    else setCampaigns((data ?? []) as Campaign[]);
    setLoading(false);
  }, [session?.user.id]);

  useEffect(() => { void loadCampaigns(); }, [loadCampaigns]);
  const activeCount = useMemo(() => campaigns.filter((campaign) =>
    campaign.status === "active").length, [campaigns]);

  function resetForm() {
    setEditingId(null);
    setForm(emptyForm);
  }

  function startEditing(campaign: Campaign) {
    setEditingId(campaign.id);
    setForm({
      brand_name: campaign.brand_name,
      name: campaign.name,
      target_category: campaign.target_category,
      reward: (campaign.base_reward_paise / 100).toFixed(2),
      slots: String(campaign.max_slots),
    });
    setNotice("Editing draft. Only draft fields can be changed from this console.");
  }

  async function sendMagicLink(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!supabase) return;
    setAuthMessage("");
    const { error } = await supabase.auth.signInWithOtp({
      email: email.trim(), options: { emailRedirectTo: window.location.origin },
    });
    setAuthMessage(error ? error.message : "Sign-in link sent. Open it in this browser. Avoid repeated sends; Supabase applies email rate limits.");
  }

  async function saveDraft(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!supabase || !session?.user) return;
    const brandName = form.brand_name.trim();
    const campaignName = form.name.trim();
    const targetCategory = canonicalCategory(form.target_category);
    const rupees = Number(form.reward);
    const slots = Number(form.slots);
    if (brandName.length < 2 || brandName.length > 80 ||
        campaignName.length < 2 || campaignName.length > 100 ||
        targetCategory.length < 2 || targetCategory.length > 180 ||
        !Number.isFinite(rupees) || rupees < 0 || rupees > 10000 ||
        !Number.isInteger(slots) || slots < 1 || slots > 100000) {
      setNotice("Check the fields: brand 2–80 chars, campaign 2–100, category 2–180, reward ₹0–₹10,000 and 1–100,000 whole-number slots.");
      return;
    }

    setLoading(true);
    setNotice("");
    const values = {
      brand_name: brandName,
      name: campaignName,
      target_category: targetCategory,
      base_reward_paise: Math.round(rupees * 100),
      max_slots: slots,
    };
    if (editingId) {
      const { data, error } = await supabase.from("campaigns").update(values)
        .eq("id", editingId).eq("owner_id", session.user.id).eq("status", "draft")
        .select("id").maybeSingle();
      setLoading(false);
      if (error) setNotice(error.message);
      else if (!data) setNotice("Draft not updated. It may no longer be editable; refresh and try again.");
      else {
        setNotice("Draft updated. It remains unpublished.");
        resetForm();
        await loadCampaigns();
      }
      return;
    }

    const { error } = await supabase.from("campaigns").insert({ owner_id: session.user.id, ...values });
    setLoading(false);
    if (error) setNotice(error.message);
    else {
      setNotice("Draft saved. It is not visible to shoppers and no reward is promised.");
      resetForm();
      await loadCampaigns();
    }
  }

  async function prepareCampaignKey(campaign: Campaign) {
    if (!supabase || !session?.user.id) return;
    const passphrase = passphrases[campaign.id] ?? "";
    if (passphrase.length < 12 || passphrase !== (confirmPassphrases[campaign.id] ?? "")) {
      setNotice("Enter the same backup passphrase twice (at least 12 characters). Keep it separate from the downloaded key file.");
      return;
    }
    setBusy("key:" + campaign.id);
    setNotice("");
    try {
      const bundle = await createBrandKeyBackup(campaign.id, passphrase);
      // The backup download is initiated before publishing the public key.
      downloadBackup(bundle.backup, bundle.filename);
      if (!window.confirm("The encrypted .dsec-key backup download has been started. Save it somewhere safe and keep the passphrase separately. Continue to attach the public key to this draft?")) {
        setNotice("Public key not attached. Keep the backup only if you plan to retry; this campaign remains a draft.");
        return;
      }
      const { data, error } = await supabase.from("campaigns")
        .update({ brand_public_key: bundle.publicKey })
        .eq("id", campaign.id).eq("owner_id", session.user.id).eq("status", "draft")
        .select("id").maybeSingle();
      if (error) throw error;
      if (!data) throw new Error("Campaign is no longer an editable draft. The private key is stored locally; keep the downloaded backup.");
      setNotice("Encryption key prepared. The public key is attached to this draft; the private key remains in this browser and in your downloaded encrypted backup. Campaign remains a draft.");
      await loadCampaigns();
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Could not prepare campaign encryption keys.");
    } finally {
      setBusy("");
    }
  }

  async function loadAndDecryptInbox(campaign: Campaign, importBackup: boolean) {
    if (!supabase) return;
    setBusy("inbox:" + campaign.id);
    setNotice("");
    try {
      if (importBackup) {
        const file = keyFiles[campaign.id];
        if (!file) throw new Error("Choose this campaign's .dsec-key backup first.");
        const importedCampaignId = await importBrandKeyBackup(file, passphrases[campaign.id] ?? "", campaign.brand_public_key);
        if (importedCampaignId !== campaign.id) throw new Error("This backup belongs to a different campaign.");
      }
      const privateKey = await loadBrandPrivateKey(campaign.id);
      if (!privateKey) throw new Error("No private key is available in this browser. Import the matching .dsec-key backup.");
      const { data, error } = await supabase.from("campaign_submissions")
        .select("id,campaign_id,encrypted_slice,encryption_algorithm,submitted_at,expires_at")
        .eq("campaign_id", campaign.id)
        .order("submitted_at", { ascending: false }).limit(100);
      if (error) throw error;
      const decrypted: InboxItem[] = [];
      const failed: string[] = [];
      for (const row of data ?? []) {
        try {
          const payload = await decryptCampaignEnvelope(campaign.id, row.encrypted_slice, privateKey);
          decrypted.push({
            id: row.id,
            campaign_id: row.campaign_id,
            submitted_at: row.submitted_at,
            expires_at: row.expires_at,
            records: payload.records as Array<Record<string, unknown>>,
          });
        } catch {
          failed.push(row.id);
        }
      }
      setInbox((previous) => ({ ...previous, [campaign.id]: decrypted }));
      setNotice("Inbox loaded: " + decrypted.length + " submission(s) decrypted." +
        (failed.length ? " " + failed.length + " submission(s) could not be decrypted with this key." : ""));
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Could not load or decrypt the inbox.");
    } finally {
      setBusy("");
    }
  }

  async function createOffer(submission: InboxItem) {
    if (!supabase) return;
    const couponCode = (offerCodes[submission.id] ?? "").trim();
    const rupees = Number(offerRewards[submission.id] ?? "0");
    if (couponCode.length > 128 || !Number.isFinite(rupees) || rupees < 0 || rupees > 10000 ||
        (!couponCode && rupees <= 0)) {
      setNotice("Enter a coupon code (up to 128 characters) or a positive reward value.");
      return;
    }
    setBusy("offer:" + submission.id);
    setNotice("");
    const { error } = await supabase.from("token_offers").insert({
      submission_id: submission.id,
      coupon_code: couponCode || null,
      reward_paise: Math.round(rupees * 100),
    });
    if (error) setNotice(error.message);
    else {
      setOffered((previous) => ({ ...previous, [submission.id]: true }));
      setNotice("Offer saved. The matching shopper can discover it from My Rewards using their local claim token.");
    }
    setBusy("");
  }

  async function signOut() {
    if (!supabase) return;
    await supabase.auth.signOut();
    setCampaigns([]);
    setInbox({});
    resetForm();
  }

  return (
    <main className="shell">
      <header className="topbar">
        <a className="brand" href="/"><span className="mark">D</span>Dsec</a>
        <div className="top-actions"><span className="live">PRIVACY-FIRST PROTOTYPE</span>
          {session && <button className="quiet" onClick={() => void signOut()}>Sign out</button>}
        </div>
      </header>
      <section className="hero">
        <div className="eyebrow">THE USER OWNS THE SIGNAL</div>
        <h1>Commerce insights,<br /><em>without the data trail.</em></h1>
        <p>Shopping signals are matched locally and only shared after explicit approval. Campaign owners decrypt submissions in their own browser.</p>
        <div className="pills"><span>⌁ Local encrypted vault</span><span>◈ Explicit consent</span><span>↗ Hybrid encrypted relay</span></div>
      </section>
      <section className="metrics">
        <article><small>LOCAL ENCRYPTION</small><b>AES-256-GCM</b><span>Authenticated encryption</span></article>
        <article><small>USER CONTROL</small><b>Opt-in only</b><span>Submit only after review</span></article>
        <article><small>LOCAL RETENTION</small><b>60 days</b><span>Encrypted local records</span></article>
        <article><small>ACTIVE CAMPAIGNS</small><b>{activeCount}</b><span>Visible to this brand</span></article>
      </section>
      {!isSupabaseConfigured && <div className="notice warn">Set VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY in deployment settings.</div>}
      {notice && <div className="notice" role="status">{notice}</div>}
      <section className="workspace">
        <div className="section-head">
          <div><div className="eyebrow">BRAND WORKSPACE</div><h2>Campaign console</h2></div>
          <span>Campaigns remain drafts until trusted activation and funding review.</span>
        </div>
        {!session ? (
          <div className="auth panel">
            <div><h3>Sign in to manage campaigns</h3><p>Use an email magic link. This application does not store passwords.</p></div>
            <form onSubmit={(event) => void sendMagicLink(event)}>
              <label htmlFor="email">Work email</label>
              <div className="inline">
                <input id="email" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@brand.com" />
                <button className="primary" disabled={!supabase}>Send sign-in link</button>
              </div>
              {authMessage && <p className="message">{authMessage}</p>}
            </form>
          </div>
        ) : (
          <>
            <div className="grid">
              <form className="panel form" onSubmit={(event) => void saveDraft(event)}>
                <div className="panel-head"><span className="step">01</span><div><h3>{editingId ? "Edit draft campaign" : "Create a campaign"}</h3><p>{editingId ? "Changes are saved to this draft only." : "New campaigns are saved as drafts."}</p></div></div>
                <label>Brand name<input required maxLength={80} minLength={2} value={form.brand_name} onChange={(e) => setForm({ ...form, brand_name: e.target.value })} placeholder="Northstar Audio" /></label>
                <label>Campaign name<input required maxLength={100} minLength={2} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Wireless audio interest" /></label>
                <label>Target category<input list="dsec-categories" required maxLength={180} minLength={2} value={form.target_category} onChange={(e) => setForm({ ...form, target_category: e.target.value })} placeholder="Electronics / Audio" />
                  <datalist id="dsec-categories">
                    <option value="Electronics / Smartphones" /><option value="Electronics / Laptops" /><option value="Electronics / Audio" />
                    <option value="Footwear" /><option value="Fashion / Clothing" /><option value="Home & Kitchen" />
                    <option value="Beauty & Personal Care" /><option value="Books" />
                  </datalist></label>
                <div className="two">
                  <label>Base reward (₹)<input type="number" min="0" max="10000" step=".01" value={form.reward} onChange={(e) => setForm({ ...form, reward: e.target.value })} /></label>
                  <label>Target slots<input type="number" min="1" max="100000" step="1" value={form.slots} onChange={(e) => setForm({ ...form, slots: e.target.value })} /></label>
                </div>
                <button className="primary wide" disabled={loading}>{loading ? "Saving…" : editingId ? "Update draft" : "Save draft campaign"}</button>
                {editingId && <button type="button" className="quiet wide" onClick={resetForm}>Cancel editing</button>}
                <p className="helper">A base reward is only campaign metadata, not a guaranteed payout. Campaign activation remains a separate trusted review/funding action.</p>
              </form>
              <div className="panel">
                <div className="panel-head"><span className="step">02</span><div><h3>Your campaigns</h3><p>Only campaign owners can view these records.</p></div><button className="quiet" onClick={() => void loadCampaigns()}>Refresh</button></div>
                {loading && <p className="empty">Loading…</p>}
                {!loading && campaigns.length === 0 && <p className="empty">No campaigns yet. Create your first draft.</p>}
                {campaigns.map((campaign) => (
                  <article className="campaign" key={campaign.id}>
                    <div>
                      <span className={"tag " + campaign.status}>{campaign.status}</span>
                      <h4>{campaign.name}</h4>
                      <p>{campaign.brand_name} · {campaign.target_category}</p>
                      {campaign.status === "draft" && <button className="quiet" type="button" onClick={() => startEditing(campaign)}>Edit draft</button>}
                      <p className="helper">{campaign.brand_public_key ? "Encryption public key attached" : "Encryption key not prepared"}</p>
                    </div>
                    <div className="reward"><b>{money(campaign.base_reward_paise)}</b><small>{campaign.remaining_slots.toLocaleString("en-IN")} slots remaining</small></div>
                  </article>
                ))}
              </div>
            </div>

            <section className="inbox-workspace">
              <div className="section-head">
                <div><div className="eyebrow">SECURE BRAND INBOX</div><h2>Keys, submissions & offers</h2></div>
                <span>Decryption happens in this browser, not on the server.</span>
              </div>
              {campaigns.filter((campaign) => campaign.status === "draft" || campaign.brand_public_key).map((campaign) => (
                <article className="panel inbox-panel" key={"inbox-" + campaign.id}>
                  <div className="panel-head">
                    <span className="step">03</span>
                    <div><h3>{campaign.name}</h3><p>{campaign.brand_name} · {campaign.target_category}</p></div>
                    <span className={"tag " + campaign.status}>{campaign.status}</span>
                  </div>

                  {!campaign.brand_public_key ? (
                    <>
                      <p className="helper">Prepare the campaign's RSA-OAEP-256 keypair. A passphrase-encrypted .dsec-key backup downloads before the public key is attached to this draft.</p>
                      <label>Backup passphrase (minimum 12 characters)
                        <input type="password" autoComplete="new-password" value={passphrases[campaign.id] ?? ""} onChange={(e) => setPassphrases((previous) => ({ ...previous, [campaign.id]: e.target.value }))} />
                      </label>
                      <label>Confirm backup passphrase
                        <input type="password" autoComplete="new-password" value={confirmPassphrases[campaign.id] ?? ""} onChange={(e) => setConfirmPassphrases((previous) => ({ ...previous, [campaign.id]: e.target.value }))} />
                      </label>
                      <button className="primary wide" type="button" disabled={busy === "key:" + campaign.id} onClick={() => void prepareCampaignKey(campaign)}>
                        {busy === "key:" + campaign.id ? "Preparing key and backup…" : "Generate keypair & download backup"}
                      </button>
                    </>
                  ) : (
                    <>
                      <p className="helper">Public key is attached. The matching private key is non-extractable in this browser; retain the encrypted .dsec-key backup for recovery. Do not lose both.</p>
                      <div className="key-actions">
                        <label>Import encrypted .dsec-key backup (on a new browser)
                          <input type="file" accept=".dsec-key,application/json" onChange={(e) => setKeyFiles((previous) => ({ ...previous, [campaign.id]: e.target.files?.[0] ?? null }))} />
                        </label>
                        <label>Backup passphrase
                          <input type="password" autoComplete="current-password" value={passphrases[campaign.id] ?? ""} onChange={(e) => setPassphrases((previous) => ({ ...previous, [campaign.id]: e.target.value }))} />
                        </label>
                      </div>
                      <div className="actions">
                        <button className="quiet" type="button" disabled={busy === "inbox:" + campaign.id} onClick={() => void loadAndDecryptInbox(campaign, false)}>Unlock local key & load inbox</button>
                        <button className="primary" type="button" disabled={busy === "inbox:" + campaign.id || !keyFiles[campaign.id]} onClick={() => void loadAndDecryptInbox(campaign, true)}>Import backup & load inbox</button>
                      </div>
                    </>
                  )}

                  {(inbox[campaign.id] ?? []).length > 0 && (
                    <div className="inbox-list">
                      <h4>Decrypted submissions ({inbox[campaign.id].length})</h4>
                      {inbox[campaign.id].map((item) => {
                        const competitors = competitorSummary(item.records);
                        return (
                          <article className="submission" key={item.id}>
                            <div className="submission-meta">
                              <b>Received {new Date(item.submitted_at).toLocaleString()}</b>
                              <span>{item.records.length} shared record(s)</span>
                            </div>
                            <p className="helper">Observed brand mentions (from records explicitly shared by this shopper): {competitors.length
                              ? competitors.map(([brand, hits]) => brand + " (" + hits + ")").join(" · ")
                              : "No brand names in this slice."}</p>
                            <details>
                              <summary>View decrypted records</summary>
                              <pre>{JSON.stringify(item.records, null, 2)}</pre>
                            </details>
                            <div className="two offer-form">
                              <label>Coupon code<input maxLength={128} value={offerCodes[item.id] ?? ""} onChange={(e) => setOfferCodes((previous) => ({ ...previous, [item.id]: e.target.value }))} placeholder="WELCOME10" /></label>
                              <label>Reward value (₹)<input type="number" min="0" max="10000" step=".01" value={offerRewards[item.id] ?? "0"} onChange={(e) => setOfferRewards((previous) => ({ ...previous, [item.id]: e.target.value }))} /></label>
                            </div>
                            <button className="primary wide" type="button" disabled={offered[item.id] || busy === "offer:" + item.id} onClick={() => void createOffer(item)}>
                              {offered[item.id] ? "Offer created" : busy === "offer:" + item.id ? "Saving offer…" : "Send offer to this shopper"}
                            </button>
                          </article>
                        );
                      })}
                    </div>
                  )}
                  {inbox[campaign.id]?.length === 0 && <p className="empty">No decrypted submissions loaded for this campaign.</p>}
                </article>
              ))}
              {campaigns.length === 0 && <p className="empty">Create a campaign draft first.</p>}
            </section>
          </>
        )}
      </section>
      <footer><span>Dsec · Phase 3 preview</span><span>Private keys stay in the brand browser.</span><a href="https://github.com/SamathaAshokkumar/Dsec" target="_blank" rel="noreferrer">Source ↗</a></footer>
    </main>
  );
}
