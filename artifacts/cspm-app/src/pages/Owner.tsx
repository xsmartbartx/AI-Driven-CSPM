import { useEffect, useState } from "react";
import { Link } from "wouter";
import { useApi } from "../api";
import { Empty, ErrorBox, fmtDate, fmtTime, Kpi, Sev, Skeleton } from "../ui";

// The platform owner's read-only view across every organization. The API answers 404 to anyone else.
const PAGE = 50;

export function OwnerOrgs() {
  const overview = useApi<any>("/owner/overview");
  const [typed, setTyped] = useState("");
  const [q, setQ] = useState("");
  const [offset, setOffset] = useState(0);
  useEffect(() => { const t = setTimeout(() => { setQ(typed.trim()); setOffset(0); }, 300); return () => clearTimeout(t); }, [typed]);
  const orgs = useApi<any>(`/owner/orgs?${new URLSearchParams({ q, offset: String(offset) })}`);
  if (overview.error?.status === 404) return <Empty title="Not available">This page is only for the NEXORA platform owner.</Empty>;
  const o = overview.data;
  return (
    <>
      <div className="page-h"><div><h1>All organizations</h1><p>Read-only. Every view here is recorded in the owner audit trail.</p></div></div>
      <div className="grid g4">
        <Kpi label="Organizations" value={o?.organizations ?? "…"} sub={o?.plans.map((p: any) => `${p.plan} ${p.count}`).join(" · ")} />
        <Kpi label="People" value={o?.people ?? "…"} />
        <Kpi label="Cloud accounts" value={o?.cloudAccounts ?? "…"} />
        <Kpi label="Scans this month" value={o?.scansThisMonth ?? "…"} sub={o ? `${o.openFindings} open findings` : undefined} />
      </div>
      <section className="card">
        <label className="field" style={{ maxWidth: 420 }}>Search
          <input className="input" type="search" value={typed} onChange={(e) => setTyped(e.target.value)} placeholder="Name, NEXORA organization id or member email" /></label>
        {orgs.error && <ErrorBox error={orgs.error} retry={orgs.reload} />}
        {!orgs.data && !orgs.error && <Skeleton lines={4} />}
        {orgs.data?.items.length === 0 && <Empty title={q ? "No matching organizations" : "No organizations yet"} />}
        {orgs.data?.items.length > 0 && (
          <div style={{ overflowX: "auto", marginTop: 12 }}>
            <table className="tbl"><thead><tr><th>Organization</th><th>Plan</th><th>Members</th><th>Scans this month</th><th>Open findings</th><th>Created</th></tr></thead>
              <tbody>{orgs.data.items.map((x: any) => (
                <tr key={x.id}>
                  <td><Link href={`/owner/${x.id}`}>{x.name}</Link>{x.nexoraOrgId && x.nexoraOrgId !== x.name && <div className="muted" style={{ fontSize: 12, fontFamily: "var(--font-mono)" }}>{x.nexoraOrgId}</div>}</td>
                  <td><span className="chip">{x.plan}</span></td><td>{x.members}</td><td>{x.scansThisMonth}</td><td>{x.openFindings}</td><td>{fmtDate(x.createdAt)}</td>
                </tr>))}</tbody></table>
          </div>
        )}
        {orgs.data && orgs.data.total > PAGE && (
          <div className="row" style={{ marginTop: 12 }}>
            <button className="btn sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
            <span className="muted">{offset + 1}–{Math.min(offset + PAGE, orgs.data.total)} of {orgs.data.total}</span>
            <button className="btn sm" disabled={offset + PAGE >= orgs.data.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
          </div>
        )}
      </section>
    </>
  );
}

export function OwnerOrg({ id }: { id: string }) {
  const { data, error, reload } = useApi<any>(`/owner/orgs/${encodeURIComponent(id)}`);
  const back = <Link href="/owner">← All organizations</Link>;
  if (error?.status === 404) return <>{back}<Empty title="Not found">This organization does not exist, or this page is not available to you.</Empty></>;
  if (error) return <ErrorBox error={error} retry={reload} />;
  if (!data) return <div className="card"><Skeleton lines={6} /></div>;
  const { org } = data;
  return (
    <>
      <div style={{ marginBottom: 12 }}>{back}</div>
      <div className="page-h"><div><h1>{org.name}</h1><p>Read-only · {org.nexoraOrgId ?? "signed up directly"} · created {fmtDate(org.createdAt)}</p></div></div>
      <div className="grid g4">
        <Kpi label="Plan" value={org.plan} sub={org.hasBilling ? "has a billing account" : "no billing account"} />
        <Kpi label="Members" value={data.members.length} />
        <Kpi label="Cloud accounts" value={data.cloudAccounts.length} />
        <Kpi label="Open findings" value={Object.values<number>(data.openFindings).reduce((a, b) => a + b, 0)} />
      </div>
      {Object.keys(data.openFindings).length > 0 && <p className="row" style={{ gap: 8 }}>{["critical", "high", "medium", "low"].filter((s) => data.openFindings[s]).map((s) => <span key={s}><Sev s={s} /> {data.openFindings[s]}</span>)}</p>}
      <section className="card"><h2 className="h2">Members</h2>
        <table className="tbl"><thead><tr><th>Email</th><th>Role</th><th>Sign-in</th><th>Joined</th></tr></thead>
          <tbody>{data.members.map((m: any) => <tr key={m.email}><td>{m.email}</td><td>{m.role}</td><td>{m.viaNexora ? "NEXORA" : "password"}</td><td>{fmtDate(m.createdAt)}</td></tr>)}</tbody></table>
      </section>
      <section className="card"><h2 className="h2">Cloud accounts</h2>
        {data.cloudAccounts.length === 0 ? <p className="muted">None connected.</p> : (
          <table className="tbl"><thead><tr><th>Provider</th><th>Account</th><th>Status</th><th>Last sync</th></tr></thead>
            <tbody>{data.cloudAccounts.map((a: any) => <tr key={a.provider + a.externalId}><td>{a.provider}</td><td style={{ fontFamily: "var(--font-mono)" }}>{a.externalId}</td><td>{a.status}</td><td>{a.lastSyncAt ? fmtTime(a.lastSyncAt) : "never"}</td></tr>)}</tbody></table>)}
      </section>
      <section className="card"><h2 className="h2">Recent scans</h2>
        {data.recentScans.length === 0 ? <p className="muted">No scans yet.</p> : (
          <table className="tbl"><thead><tr><th>When</th><th>Source</th><th>Status</th><th>Resources</th><th>Findings</th><th>Score</th></tr></thead>
            <tbody>{data.recentScans.map((s: any) => <tr key={s.createdAt}><td>{fmtTime(s.createdAt)}</td><td>{s.source}</td><td>{s.status}</td><td>{s.resources}</td><td>{s.findings}</td><td>{s.score ?? "–"}</td></tr>)}</tbody></table>)}
      </section>
    </>
  );
}
