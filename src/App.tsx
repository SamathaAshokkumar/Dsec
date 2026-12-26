import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import type { Session } from "@supabase/supabase-js";
import { isSupabaseConfigured, supabase } from "./lib/supabase";

type Campaign = {
  id: string; owner_id: string; name: string; brand_name: string; target_category: string;
  base_reward_paise: number; max_slots: number;
  status: "draft" | "active" | "paused" | "completed"; created_at: string;
};
const money = (paise: number) => new Intl.NumberFormat("en-IN", {
  style: "currency", currency: "INR", maximumFractionDigits: 2,
}).format(paise / 100);

export default function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [email, setEmail] = useState("");
  const [authMessage, setAuthMessage] = useState("");
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState("");
  const [form, setForm] = useState({ brand_name: "", name: "", target_category: "", reward: "10", slots: "100" });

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
      .select("id,owner_id,name,brand_name,target_category,base_reward_paise,max_slots,status,created_at")
      .eq("owner_id", session.user.id)
      .order("created_at", { ascending: false }).limit(50);
    if (error) setNotice(error.message);
    else setCampaigns((data ?? []) as Campaign[]);
    setLoading(false);
  }, [session?.user.id]);

  useEffect(() => { void loadCampaigns(); }, [loadCampaigns]);
  const activeCount = useMemo(() => campaigns.filter((c) => c.status === "active").length, [campaigns]);

  async function sendMagicLink(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!supabase) return;
    setAuthMessage("");
    const { error } = await supabase.auth.signInWithOtp({
      email: email.trim(), options: { emailRedirectTo: window.location.origin },
    });
    setAuthMessage(error ? error.message : "Sign-in link sent. Open it in this browser.");
  }

  async function createDraft(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!supabase || !session?.user) return;
    const rupees = Number(form.reward);
    const slots = Number(form.slots);
    if (!Number.isFinite(rupees) || rupees < 0 || rupees > 10000 ||
        !Number.isInteger(slots) || slots < 1 || slots > 100000) {
      setNotice("Enter a reward up to ₹10,000 and 1–100,000 whole-number slots.");
      return;
    }
    setLoading(true); setNotice("");
    const { error } = await supabase.from("campaigns").insert({
      owner_id: session.user.id, brand_name: form.brand_name.trim(), name: form.name.trim(),
      target_category: form.target_category.trim(), base_reward_paise: Math.round(rupees * 100),
      max_slots: slots,
    });
    setLoading(false);
    if (error) setNotice(error.message);
    else {
      setNotice("Draft saved. It is not visible to users and no reward is promised.");
      setForm({ brand_name: "", name: "", target_category: "", reward: "10", slots: "100" });
      await loadCampaigns();
    }
  }

  async function signOut() {
    if (!supabase) return;
    await supabase.auth.signOut();
    setCampaigns([]);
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
            <form className="panel form" onSubmit={(event) => void createDraft(event)}>
              <div className="panel-head"><span className="step">01</span><div><h3>Create a campaign</h3><p>New campaigns are saved as drafts.</p></div></div>
              <label>Brand name<input required maxLength={80} value={form.brand_name} onChange={(e) => setForm({ ...form, brand_name: e.target.value })} placeholder="Northstar Audio" /></label>
              <label>Campaign name<input required maxLength={100} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Wireless audio interest" /></label>
              <label>Target category<input required maxLength={120} value={form.target_category} onChange={(e) => setForm({ ...form, target_category: e.target.value })} placeholder="Electronics / Audio" /></label>
              <div className="two">
                <label>Base reward (₹)<input type="number" min="0" max="10000" step=".01" value={form.reward} onChange={(e) => setForm({ ...form, reward: e.target.value })} /></label>
                <label>Target slots<input type="number" min="1" max="100000" step="1" value={form.slots} onChange={(e) => setForm({ ...form, slots: e.target.value })} /></label>
              </div>
              <button className="primary wide" disabled={loading}>{loading ? "Saving…" : "Save draft campaign"}</button>
              <p className="helper">No funds are collected and no reward is promised by creating a draft.</p>
            </form>
            <div className="panel">
              <div className="panel-head"><span className="step">02</span><div><h3>Your campaigns</h3><p>Only campaign owners can edit their campaigns.</p></div><button className="quiet" onClick={() => void loadCampaigns()}>Refresh</button></div>
              {loading && <p className="empty">Loading…</p>}
              {!loading && campaigns.length === 0 && <p className="empty">No campaigns yet. Create your first draft.</p>}
              {campaigns.map((c) => <article className="campaign" key={c.id}>
                <div><span className={"tag " + c.status}>{c.status}</span><h4>{c.name}</h4><p>{c.brand_name} · {c.target_category}</p></div>
                <div className="reward"><b>{money(c.base_reward_paise)}</b><small>{c.max_slots.toLocaleString("en-IN")} slots</small></div>
              </article>)}
            </div>
          </div>
        )}
      </section>
      <footer><span>Dsec · Prototype v0.1</span><span>Encrypted locally. Shared only with consent.</span><a href="https://github.com/SamathaAshokkumar/Dsec" target="_blank" rel="noreferrer">Source ↗</a></footer>
    </main>
  );
}
