import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { Link, Route, Router, Switch, useLocation } from "wouter";
import { api, ApiError } from "./api";
import { GlobalBar } from "./nexora-chrome";
import { Icon, ICONS } from "./ui";
import { Overview } from "./pages/Overview";
import { Findings, FindingDetail } from "./pages/Findings";
import { NewScan, ScanDetail, Scans } from "./pages/Scans";
import { Assets, Compliance } from "./pages/Inventory";
import { Audit, Settings, Team, Usage } from "./pages/Admin";
import { Planned } from "./pages/Planned";
import { Cloud } from "./pages/Cloud";
import { AttackPaths } from "./pages/Paths";
import { Report } from "./pages/Report";
import { OwnerOrg, OwnerOrgs } from "./pages/Owner";
import { AuthPage, ForgotPasswordPage, InvitePage, ResetPasswordPage, VerifyEmailPage } from "./pages/Auth";

export type Role = "owner" | "admin" | "analyst" | "viewer";
export interface Me { user: { id: string; email: string; name: string | null; hasPassword: boolean; emailVerified: boolean }; org: { id: string; name: string; plan: string }; role: Role; platformOwner?: boolean }
interface Ctx { me: Me; setMe: (m: Me | null) => void; can: (min: Role) => boolean; toast: (m: string) => void }
const RANK: Record<Role, number> = { viewer: 1, analyst: 2, admin: 3, owner: 4 };
const C = createContext<Ctx>(null as never);
export const useMe = () => useContext(C);

const NAV: { h?: string; to: string; label: string; icon: keyof typeof ICONS; min?: Role; soon?: boolean }[] = [
  { to: "/", label: "Overview", icon: "home" },
  { to: "/findings", label: "Findings", icon: "alert" },
  { to: "/assets", label: "Assets", icon: "box" },
  { to: "/compliance", label: "Compliance", icon: "check" },
  { to: "/attack-paths", label: "Attack paths", icon: "path" },
  { to: "/report", label: "Report", icon: "log" },
  { h: "Scans", to: "/scans/new", label: "New scan", icon: "scan", min: "analyst" },
  { to: "/integrations", label: "Cloud accounts", icon: "plug" },
  { to: "/scans", label: "Scan history", icon: "history" },
  { h: "Coming", to: "/planned/ai", label: "AI Security Center", icon: "spark", soon: true },
  { to: "/planned/remediation", label: "Remediation", icon: "wrench", soon: true },
  { h: "Organization", to: "/usage", label: "Usage & plan", icon: "card" },
  { to: "/team", label: "Team", icon: "users", min: "admin" },
  { to: "/audit", label: "Audit log", icon: "log", min: "admin" },
  { to: "/settings", label: "Settings", icon: "cog" },
];

// Only for the platform owner (/auth/me says so); the owner endpoints check the pin themselves.
const OWNER_NAV: (typeof NAV)[number] = { h: "Platform", to: "/owner", label: "All organizations", icon: "users" };

function Nav({ onNavigate }: { onNavigate?: () => void }) {
  const { me, can } = useMe();
  const [loc] = useLocation();
  const active = (to: string) => (to === "/" ? loc === "/" : to === "/scans" ? loc === "/scans" || /^\/scans\/(?!new)/.test(loc) : loc === to || loc.startsWith(to + "/"));
  return (
    <nav className="nav" aria-label="Main navigation">
      {[...NAV.filter((n) => !n.min || can(n.min)), ...(me.platformOwner ? [OWNER_NAV] : [])].map((n) => (
        <div key={n.to}>
          {n.h && <div className="nav-h">{n.h}</div>}
          <Link href={n.to} onClick={onNavigate} aria-current={active(n.to) ? "page" : undefined}>
            <Icon d={ICONS[n.icon]} />{n.label}{n.soon && <span className="soon">Soon</span>}
          </Link>
        </div>
      ))}
    </nav>
  );
}

/** The nav on narrow screens. A native modal dialog: the browser keeps focus inside, closes it on Escape and returns focus. */
function NavMenu() {
  const dialog = useRef<HTMLDialogElement>(null);
  const close = () => dialog.current?.close();
  // Widening the window shows the sidebar; a menu left open would sit on top of it.
  useEffect(() => {
    const wide = window.matchMedia("(min-width: 1024px)");
    const onChange = () => { if (wide.matches) dialog.current?.close(); };
    wide.addEventListener("change", onChange);
    return () => wide.removeEventListener("change", onChange);
  }, []);
  return (
    <>
      <button className="icon-btn menu-btn" aria-label="Open navigation" aria-haspopup="dialog" onClick={() => dialog.current?.showModal()}><Icon d={ICONS.menu} size={16} /></button>
      <dialog className="drawer" ref={dialog} aria-label="Menu">
        {/* Everything beside the panel closes the menu. Keyboards have Escape and the button below. */}
        <button className="drawer-back" tabIndex={-1} aria-hidden="true" onClick={close} />
        <div className="drawer-panel">
          <button className="icon-btn" aria-label="Close navigation" onClick={close}><Icon d={ICONS.close} size={16} /></button>
          <Nav onNavigate={close} />
        </div>
      </dialog>
    </>
  );
}

function Shell({ children }: { children: ReactNode }) {
  const { me, setMe } = useMe();
  return (
    <>
      <section className="top" aria-label="CSPM">
        <NavMenu />
        <Link href="/" className="brand">CSPM</Link>
        <span className="org">{me.org.name}</span>
        <span className="chip">{me.org.plan}</span>
        <span className="who">{me.user.email} · {me.role}</span>
        <button className="btn sm" onClick={async () => { await api("POST", "/auth/logout").catch(() => {}); setMe(null); }}>Sign out</button>
      </section>
      <div className="app">
        <aside className="side" aria-label="Sidebar"><Nav /></aside>
        <main className="main" id="main"><div className="content">{!me.user.emailVerified && <VerifyBanner email={me.user.email} />}{children}</div></main>
      </div>
    </>
  );
}

function VerifyBanner({ email }: { email: string }) {
  const { toast } = useMe();
  const [busy, setBusy] = useState(false);
  async function resend() {
    setBusy(true);
    try {
      const r = await api<{ sent?: boolean; alreadyVerified?: boolean }>("POST", "/auth/resend-verification");
      toast(r.alreadyVerified ? "Already confirmed. Reload the page." : r.sent ? "Confirmation email sent" : "We could not send the email right now");
    } catch (e) { toast((e as ApiError).message); } finally { setBusy(false); }
  }
  return (
    <div className="banner row" style={{ justifyContent: "space-between" }}>
      <span>Confirm your email address. We sent a link to <strong>{email}</strong>.</span>
      <button className="btn sm" onClick={resend} disabled={busy}>Resend email</button>
    </div>
  );
}

/** The NEXORA bar stays above every page, signed in or not. */
export function App() {
  return <><GlobalBar /><Pages /></>;
}

function Pages() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [toastMsg, setToast] = useState("");
  const [loadErr, setLoadErr] = useState<ApiError | null>(null);

  const boot = useCallback(() => {
    setLoadErr(null);
    api<Me>("GET", "/auth/me").then(setMe).catch((e: ApiError) => { if (e.status === 401) setMe(null); else setLoadErr(e); });
  }, []);
  useEffect(boot, [boot]);

  const toast = useCallback((m: string) => { setToast(m); setTimeout(() => setToast(""), 3000); }, []);

  if (loadErr) return <div className="auth"><div className="card" role="alert"><h1>Can’t reach the server</h1><p className="muted">{loadErr.message}</p><button className="btn primary" onClick={boot}>Try again</button></div></div>;
  if (me === undefined) return <div className="auth" aria-busy="true"><div className="skel" style={{ width: 240, height: 24 }} /></div>;

  return (
    <Router>
      <Switch>
        <Route path="/forgot-password" component={ForgotPasswordPage} />
        <Route path="/reset-password/:token">{(p) => <ResetPasswordPage token={p.token} />}</Route>
        <Route path="/verify-email/:token">{(p) => <VerifyEmailPage token={p.token} />}</Route>
        <Route path="/invite/:token">{(p) => <InvitePage token={p.token} onDone={setMe} signedInSso={!!me && !me.user.hasPassword ? me.user.email : null} />}</Route>
        {!me ? (
          <Route><AuthPage onAuth={setMe} /></Route>
        ) : (
          <Route>
            <C.Provider value={{ me, setMe, can: (min) => RANK[me.role] >= RANK[min], toast }}>
              <Shell>
                <Switch>
                  <Route path="/" component={Overview} />
                  <Route path="/findings" component={Findings} />
                  <Route path="/findings/:id">{(p) => <FindingDetail id={p.id} />}</Route>
                  <Route path="/scans/new" component={NewScan} />
                  <Route path="/scans" component={Scans} />
                  <Route path="/scans/:id">{(p) => <ScanDetail id={p.id} />}</Route>
                  <Route path="/assets" component={Assets} />
                  <Route path="/compliance" component={Compliance} />
                  <Route path="/integrations" component={Cloud} />
                  <Route path="/attack-paths" component={AttackPaths} />
                  <Route path="/report" component={Report} />
                  <Route path="/usage" component={Usage} />
                  <Route path="/team" component={Team} />
                  <Route path="/audit" component={Audit} />
                  <Route path="/settings" component={Settings} />
                  <Route path="/owner" component={OwnerOrgs} />
                  <Route path="/owner/:id">{(p) => <OwnerOrg id={p.id} />}</Route>
                  <Route path="/planned/:name">{(p) => <Planned name={p.name} />}</Route>
                  <Route><div className="card empty"><h2>Page not found</h2><Link href="/" className="btn primary">Back to overview</Link></div></Route>
                </Switch>
              </Shell>
              {toastMsg && <div className="toast" role="status" aria-live="polite">{toastMsg}</div>}
            </C.Provider>
          </Route>
        )}
      </Switch>
    </Router>
  );
}
