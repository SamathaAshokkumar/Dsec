import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import type { Session } from "@supabase/supabase-js";
import { isSupabaseConfigured, supabase } from "./lib/supabase";

type Campaign = {
  id: string; owner_id: string; name: string; brand_name: string; target_category: string;
  base_reward_paise: number; max_slots: number;
  status: "draft" | "active" | "paused" | "completed"; created_at: string; updated_at: string;
};
const money = (paise: number) => new Intl.NumberFormat("en-IN", {
  style: "currency", currency: "INR", maximumFractionDigits: 2,
}).format(paise / 100);

const emptyForm = { brand_name: "", name: "", target_category: "", reward: "10", slots: "100" };

function canonicalCategory(value: string) {
  const normalized = value.trim().replace(/\\s+/g, " ").toLowerCase();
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
  for (const [pattern, canonical] of rules) {
    if (pattern.test(normalized)) return canonical;
  }
  return value.trim().replace(/\\s+/g, " ");
}

export default function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [email, setEmail] = useState("");
  const [authMessage, setAuthMessage] = useState("");
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState(emptyForm);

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
      .select("id,owner_id,name,brand_name,target_category,base_reward_paise,max_slots,status,created_at,updated_at")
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
    setAuthMessage(error ? error.message : "Sign-in link sent. Open it in this browser.");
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

    const { error } = await supabase.from("campaigns").insert({
      owner_id: session.user.id, ...values,
    });
    setLoading(false);
    if (error) setNotice(error.message);
    else {
      setNotice("Draft saved. It is not visible to users and no reward is promised.");
      resetForm();
      await loadCampaigns();
    }
  }

  async function signOut() {
    if (!supabase) return;
    await supabase.auth.signOut();
    setCampaigns([]);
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
        <p>Dsec keeps shopping intent encrypted on the user's device. Brands publish focused campaign requests; people stay in control of what they share.</p>
        <div className="pills"><span>⌁ Local encrypted vault</span><span>◈ Explicit consent</span><span>↗ Minimal backend data</span></div>
      </section>
      <section className="metrics">
        <article><small>LOCAL ENCRYPTION</small><b>AES-256-GCM</b><span>Authenticated encryption</span></article>
        <article><small>USER CONTROL</small><b>Opt-in only</b><span>Capture starts disabled</span></article>
        <article><small>LOCAL RETENTION</small><b>60 days</b><span>Automatic expiry cleanup</span></article>
        <article><small>ACTIVE CAMPAIGNS</small><b>{activeCount}</b><span>Visible in this session</span></article>
      </section>
      {!isSupabaseConfigured && <div className="notice warn">Set VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY in deployment settings.</div>}
      {notice && <div className="notice">{notice}</div>}
      <section className="workspace">
        <div className="section-head"><div><div className="eyebrow">BRAND WORKSPACE</div><h2>Campaign console</h2></div><span>Draft campaigns only · No payouts enabled</span></div>
        {!session ? (
          <div className="auth panel">
            <div><h3>Sign in to manage campaigns</h3><p>Use an email magic link. This application does not store passwords.</p></div>
            <form onSubmit={(event) => void sendMagicLink(event)}>
              <label htmlFor="email">Work email</label>
              <div className="inline"><input id="email" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@brand.com" />
                <button className="primary" disabled={!supabase}>Send sign-in link</button></div>
              {authMessage && <p className="message">{authMessage}</p>}
            </form>
          </div>
        ) : (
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
              <p className="helper">Drafts are not published. Campaign activation requires a separate trusted review/funding flow; this browser UI cannot activate a campaign or promise a payout.</p>
            </form>
            <div className="panel">
              <div className="panel-head"><span className="step">02</span><div><h3>Your campaigns</h3><p>Only campaign owners can view their campaigns.</p></div><button className="quiet" onClick={() => void loadCampaigns()}>Refresh</button></div>
              {loading && <p className="empty">Loading…</p>}
              {!loading && campaigns.length === 0 && <p className="empty">No campaigns yet. Create your first draft.</p>}
              {campaigns.map((campaign) => <article className="campaign" key={campaign.id}>
                <div><span className={"tag " + campaign.status}>{campaign.status}</span><h4>{campaign.name}</h4><p>{campaign.brand_name} · {campaign.target_category}</p>
                  {campaign.status === "draft" && <button className="quiet" type="button" onClick={() => startEditing(campaign)}>Edit draft</button>}
                </div>
                <div className="reward"><b>{money(campaign.base_reward_paise)}</b><small>{campaign.max_slots.toLocaleString("en-IN")} slots</small></div>
              </article>)}
            </div>
          </div>
        )}
      </section>
      <footer><span>Dsec · Prototype v0.2</span><span>Encrypted locally. Sharing is not connected yet.</span><a href="https://github.com/SamathaAshokkumar/Dsec" target="_blank" rel="noreferrer">Source ↗</a></footer>
    </main>
  );
}
