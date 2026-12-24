import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import type { Server } from "node:http";
import { mergeCookies, viaSso } from "./sso.ts";

const SSO = "test-sso-secret-with-at-least-32-characters-ok"; // the API and the Nexora helper both require 32+
process.env["SSO_SECRET"] = SSO;
process.env["APP_ORIGINS"] = "http://localhost:5174";
const CORE = "core-sync-secret";
process.env["NEXORA_SYNC_SECRET"] = CORE;
process.env["NODE_ENV"] = "test";

const { openDb } = await import("@workspace/db");
const { createApp } = await import("../src/app.ts");
const { signJwt } = await import("../src/lib/crypto.ts");
const { resetRateLimits } = await import("../src/lib/ratelimit.ts");
const corePlans = await import("../src/services/core-plans.ts");
const { SAMPLE_CONFIG } = await import("@workspace/cspm-engine");
const { resendMailer } = await import("../src/services/mail.ts");

// Every email lands here instead of being sent.
const outbox: { to: string; subject: string; text: string; html: string }[] = [];
let mailWorks = true;
const testMailer = { enabled: true, send: async (m: any) => { if (!mailWorks) return false; outbox.push(m); return true; } };
const lastMailTo = (to: string) => [...outbox].reverse().find((m) => m.to === to);
const tokenIn = (m: { text: string }, kind: string) => m.text.match(new RegExp(`/${kind}/([A-Za-z0-9_-]+)`))![1]!;

let server: Server;
let base: string;
let db: Awaited<ReturnType<typeof openDb>>;
before(async () => {
  db = await openDb(process.env["TEST_DATABASE_URL"] ? { url: process.env["TEST_DATABASE_URL"] } : { dataDir: ":memory:" });
  server = createApp(db, { mailer: testMailer }).listen(0);
  base = `http://127.0.0.1:${(server.address() as any).port}/api`;
});
after(async () => {
  server.close();
  await db.close();
});

class Client {
  cookie = "";
  constructor(public key = "") {}
  async call(method: string, path: string, body?: unknown, extra: Record<string, string> = {}) {
    const headers: Record<string, string> = { "content-type": "application/json", origin: "http://localhost:5174", "x-csrf": "1", ...extra };
    if (this.cookie) headers["cookie"] = this.cookie;
    if (this.key) headers["authorization"] = `Bearer ${this.key}`;
    const res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: "manual" });
    this.cookie = mergeCookies(this.cookie, res);
    const text = await res.text();
    let json: any = null;
    try { json = JSON.parse(text); } catch { /* not json */ }
    return { status: res.status, json, text, headers: res.headers };
  }
  get = (p: string) => this.call("GET", p);
  post = (p: string, b?: unknown) => this.call("POST", p, b ?? {});
  patch = (p: string, b?: unknown) => this.call("PATCH", p, b ?? {});
  del = (p: string) => this.call("DELETE", p);
}
const RUN = `${Date.now()}${Math.random().toString(36).slice(2, 6)}`; // unique ids so the suite can be re-run against a database that is not fresh
let n = 0;
async function signup(name = "Org") {
  resetRateLimits();
  const c = new Client();
  const email = `u${++n}-${Date.now()}@example.com`;
  const r = await c.post("/auth/signup", { email, password: "correct horse battery", orgName: `${name} ${n}` });
  assert.equal(r.status, 201, r.text);
  return { c, email, me: r.json };
}
const clone = (o: unknown) => JSON.parse(JSON.stringify(o));

test("health + security headers", async () => {
  const r = await new Client().get("/healthz");
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("x-content-type-options"), "nosniff");
  assert.equal(r.headers.get("x-frame-options"), "DENY");
  assert.equal(r.headers.get("x-powered-by"), null);
});

test("CORS: only listed origins are echoed", async () => {
  const ok = await fetch(base + "/healthz", { headers: { origin: "http://localhost:5174" } });
  assert.equal(ok.headers.get("access-control-allow-origin"), "http://localhost:5174");
  assert.equal(ok.headers.get("access-control-allow-credentials"), "true");
  const evil = await fetch(base + "/healthz", { headers: { origin: "https://evil.example" } });
  assert.equal(evil.headers.get("access-control-allow-origin"), null);
});

test("signup, me, duplicate, weak password, login, logout", async () => {
  const { c, email, me } = await signup();
  assert.equal(me.role, "owner");
  assert.equal(me.org.plan, "free");
  assert.equal((await c.get("/auth/me")).json.user.email, email);
  assert.equal((await new Client().post("/auth/signup", { email, password: "another long password" })).status, 409);
  assert.equal((await new Client().post("/auth/signup", { email: "x@example.com", password: "short" })).status, 400);
  const l = new Client();
  assert.equal((await l.post("/auth/login", { email, password: "wrong password!!" })).status, 401);
  assert.equal((await l.post("/auth/login", { email, password: "correct horse battery" })).status, 200);
  assert.equal((await l.get("/auth/me")).status, 200);
  await l.post("/auth/logout");
});

test("unauthenticated requests are rejected", async () => {
  for (const p of ["/overview", "/findings", "/assets", "/scans", "/team", "/usage"]) assert.equal((await new Client().get(p)).status, 401, p);
});

test("CSRF: cookie session without x-csrf header or with foreign origin is blocked", async () => {
  const { c } = await signup();
  assert.equal((await c.call("POST", "/scans", { config: SAMPLE_CONFIG }, { "x-csrf": "" })).status, 403);
  assert.equal((await c.call("POST", "/scans", { config: SAMPLE_CONFIG }, { origin: "https://evil.example" })).status, 403);
  assert.equal((await c.post("/scans", { config: SAMPLE_CONFIG })).status, 201);
});

test("demo scan: works, validates, rate limits", async () => {
  resetRateLimits();
  const c = new Client();
  const ok = await c.post("/demo/scan", { config: SAMPLE_CONFIG });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.findings.length, 7);
  assert.ok(ok.json.score < 100);
  assert.equal((await c.post("/demo/scan", { config: "nope" })).status, 400);
  assert.equal((await c.post("/demo/scan", { config: [] })).json.error.code, "invalid_config");
  assert.equal((await c.post("/demo/scan", { config: SAMPLE_CONFIG })).status, 200);
  assert.equal((await c.post("/demo/scan", { config: SAMPLE_CONFIG })).status, 200);
  assert.equal((await c.post("/demo/scan", { config: SAMPLE_CONFIG })).status, 429);
  resetRateLimits();
});

test("scan lifecycle: create, persist, rescan fixes, snapshot, overview", async () => {
  const { c } = await signup();
  const empty = (await c.get("/overview")).json;
  assert.equal(empty.hasData, false);
  assert.equal(empty.score, 100);

  const s1 = await c.post("/scans", { config: SAMPLE_CONFIG });
  assert.equal(s1.status, 201);
  assert.equal(s1.json.findingCount, 7);
  assert.equal(s1.json.counts.new, 7);
  assert.equal(s1.json.counts.fixed, 0);

  const ov = (await c.get("/overview")).json;
  assert.equal(ov.hasData, true);
  assert.equal(ov.openTotal, 7);
  assert.equal(ov.assets.total, 7);
  assert.equal(ov.trend.length, 1);
  assert.equal(ov.score, s1.json.score);
  assert.ok(ov.topActions[0].riskScore >= ov.topActions[4].riskScore);
  assert.equal(ov.usage.scans.used, 1);

  const s2 = await c.post("/scans", { config: SAMPLE_CONFIG });
  assert.equal(s2.json.counts.new, 0);
  assert.equal(s2.json.counts.persisting, 7);
  assert.equal((await c.get("/findings?status=all")).json.total, 7);

  const fixed = clone(SAMPLE_CONFIG);
  fixed.resources[0] = { ...fixed.resources[0], public_read: false, encrypted: true };
  const s3 = await c.post("/scans", { config: fixed });
  assert.equal(s3.json.counts.fixed, 2);
  assert.ok(s3.json.score > s1.json.score);
  assert.equal((await c.get("/findings")).json.total, 5);
  assert.equal((await c.get("/findings?status=fixed")).json.total, 2);

  const s4 = await c.post("/scans", { config: SAMPLE_CONFIG });
  assert.equal(s4.json.counts.new, 2);
  assert.equal((await c.get("/overview")).json.trend.length, 1);
  assert.equal((await c.get("/scans")).json.items.length, 4);
  assert.equal((await c.get(`/scans/${s4.json.id}`)).json.findings.length, 7);
});

test("findings: filter, search (wildcards escaped), pagination, sort, detail", async () => {
  const { c } = await signup();
  await c.post("/scans", { config: SAMPLE_CONFIG });
  assert.equal((await c.get("/findings?severity=critical")).json.items.every((f: any) => f.severity === "critical"), true);
  assert.equal((await c.get("/findings?q=orders-db")).json.total, 2);
  assert.equal((await c.get("/findings?q=%25")).json.total, 0);
  const p = (await c.get("/findings?pageSize=3&page=2")).json;
  assert.equal(p.items.length, 3);
  assert.equal(p.total, 7);
  const items = (await c.get("/findings?sort=risk")).json.items;
  for (let i = 1; i < items.length; i++) assert.ok(items[i - 1].riskScore >= items[i].riskScore);
  assert.equal((await c.get("/findings?severity=bogus")).status, 400);
  const d = (await c.get(`/findings/${items[0].id}`)).json;
  assert.ok(d.remediation && d.evidence && d.frameworks.length && d.ruleExplanation.includes("How to fix"));
  assert.equal((await c.get("/findings/not-a-uuid")).status, 400);
});

test("tenant isolation: org B never sees or touches org A data", async () => {
  const a = await signup("A");
  const b = await signup("B");
  const sa = await a.c.post("/scans", { config: SAMPLE_CONFIG });
  const fa = (await a.c.get("/findings")).json.items[0];
  assert.equal((await b.c.get("/findings")).json.total, 0);
  assert.equal((await b.c.get("/assets")).json.items.length, 0);
  assert.equal((await b.c.get("/scans")).json.items.length, 0);
  assert.equal((await b.c.get(`/findings/${fa.id}`)).status, 404);
  assert.equal((await b.c.patch(`/findings/${fa.id}`, { status: "false_positive", reason: "not mine to touch" })).status, 404);
  assert.equal((await b.c.post(`/findings/${fa.id}/explain`)).status, 404);
  assert.equal((await b.c.get(`/scans/${sa.json.id}`)).status, 404);
  assert.equal((await b.c.get("/overview")).json.hasData, false);
  assert.equal((await b.c.get("/compliance")).json.frameworks.every((f: any) => f.failed === 0), true);
  assert.equal((await b.c.get("/reports/summary.csv")).text.split("\r\n").length, 1);
  // same resource names in both orgs do not collide
  assert.equal((await b.c.post("/scans", { config: SAMPLE_CONFIG })).status, 201);
  assert.equal((await a.c.get("/findings?status=all")).json.total, 7);
  // an org id supplied by the client is ignored
  assert.equal((await b.c.post("/scans", { config: SAMPLE_CONFIG, orgId: a.me.org.id })).status, 201);
  assert.equal((await a.c.get("/scans")).json.items.length, 1);
});

test("quota: free plan stops at 10 scans with 402, upgrade lifts it", async () => {
  const { c, me } = await signup();
  for (let i = 0; i < 10; i++) assert.equal((await c.post("/scans", { config: SAMPLE_CONFIG })).status, 201);
  const r = await c.post("/scans", { config: SAMPLE_CONFIG });
  assert.equal(r.status, 402);
  assert.equal(r.json.error.code, "quota_exceeded");
  assert.equal((await c.get("/usage")).json.scans.used, 10);
  await db.query("update organizations set plan = 'starter' where id = $1", [me.org.id]);
  assert.equal((await c.post("/scans", { config: SAMPLE_CONFIG })).status, 201);
});

test("concurrent scans cannot exceed the quota", async () => {
  const { c } = await signup();
  const rs = await Promise.all(Array.from({ length: 14 }, () => c.post("/scans", { config: SAMPLE_CONFIG })));
  assert.equal(rs.filter((r) => r.status === 201).length, 10);
  assert.equal(rs.filter((r) => r.status === 402).length, 4);
});

test("scan input limits", async () => {
  const { c } = await signup();
  assert.equal((await c.post("/scans", { config: { resources: [{ type: "s3_bucket" }] } })).status, 400);
  const big = Array.from({ length: 501 }, (_, i) => ({ type: "s3_bucket", name: `b${i}` }));
  assert.equal((await c.post("/scans", { config: big })).status, 400);
  assert.equal((await c.post("/scans", { config: "x".repeat(1_200_000) })).status, 413);
  const bad = await fetch(base + "/scans", { method: "POST", headers: { "content-type": "application/json" }, body: "{not json" });
  assert.equal(bad.status, 400);
});

test("finding status rules", async () => {
  const { c } = await signup();
  await c.post("/scans", { config: SAMPLE_CONFIG });
  const f = (await c.get("/findings")).json.items[0];
  assert.equal((await c.patch(`/findings/${f.id}`, { status: "accepted" })).status, 400);
  assert.equal((await c.patch(`/findings/${f.id}`, { status: "accepted", reason: "vendor fix due" })).json.error.code, "expiry_required");
  const past = new Date(Date.now() - 86400_000).toISOString();
  assert.equal((await c.patch(`/findings/${f.id}`, { status: "accepted", reason: "vendor fix due", acceptedUntil: past })).status, 400);
  const far = new Date(Date.now() + 800 * 86400_000).toISOString();
  assert.equal((await c.patch(`/findings/${f.id}`, { status: "accepted", reason: "vendor fix due", acceptedUntil: far })).json.error.code, "expiry_too_long");
  const soon = new Date(Date.now() + 30 * 86400_000).toISOString();
  assert.equal((await c.patch(`/findings/${f.id}`, { status: "accepted", reason: "vendor fix due", acceptedUntil: soon })).status, 200);
  assert.equal((await c.get("/overview")).json.openTotal, 6);
  assert.equal((await c.get(`/findings/${f.id}`)).json.statusReason, "vendor fix due");
  assert.equal((await c.patch(`/findings/${f.id}`, { status: "open" })).status, 200);
  assert.equal((await c.get("/overview")).json.openTotal, 7);
});

test("AI explain: evidence-only fallback, cached, counted", async () => {
  const { c } = await signup();
  await c.post("/scans", { config: SAMPLE_CONFIG });
  const f = (await c.get("/findings")).json.items[0];
  const a = await c.post(`/findings/${f.id}/explain`);
  assert.equal(a.status, 200);
  assert.equal(a.json.model, "rules");
  assert.ok(a.json.content.includes("Evidence in your config"));
  const b = await c.post(`/findings/${f.id}/explain`);
  assert.equal(b.json.content, a.json.content);
  assert.equal((await c.get("/usage")).json.ai.used, 1);
  assert.ok((await c.get(`/findings/${f.id}`)).json.brief);
});

test("RBAC: viewer is read-only, invites, role changes, last owner protected", async () => {
  const { c: owner, me } = await signup();
  await owner.post("/scans", { config: SAMPLE_CONFIG });
  const inv = await owner.post("/team/invite", { email: "viewer@example.com", role: "viewer" });
  assert.equal(inv.status, 201);
  const token = inv.json.link.split("/invite/")[1];
  const v = new Client();
  assert.equal((await v.post("/invites/accept", { token: "x".repeat(20), password: "viewer password 1" })).status, 400);
  const acc = await v.post("/invites/accept", { token, password: "viewer password 1", name: "Vi" });
  assert.equal(acc.status, 201);
  assert.equal(acc.json.role, "viewer");
  assert.equal(acc.json.org.id, me.org.id);
  assert.equal((await new Client().post("/invites/accept", { token, password: "viewer password 1" })).status, 400);
  assert.equal((await v.get("/findings")).status, 200);
  assert.equal((await v.post("/scans", { config: SAMPLE_CONFIG })).status, 403);
  assert.equal((await v.get("/team")).status, 403);
  assert.equal((await v.get("/audit")).status, 403);
  assert.equal((await v.post("/api-keys", { name: "k" })).status, 403);
  const f = (await v.get("/findings")).json.items[0];
  assert.equal((await v.patch(`/findings/${f.id}`, { status: "false_positive", reason: "nope nope" })).status, 403);

  const team = (await owner.get("/team")).json;
  const vm = team.members.find((m: any) => m.email === "viewer@example.com");
  const om = team.members.find((m: any) => m.role === "owner");
  assert.equal((await owner.patch(`/team/${vm.id}`, { role: "analyst" })).status, 200);
  assert.equal((await v.post("/scans", { config: SAMPLE_CONFIG })).status, 201);
  assert.equal((await owner.patch(`/team/${om.id}`, { role: "viewer" })).json.error.code, "last_owner");
  assert.equal((await owner.del(`/team/${om.id}`)).json.error.code, "last_owner");
  assert.equal((await owner.del(`/team/${vm.id}`)).status, 200);
  assert.equal((await v.get("/findings")).status, 401);
  const actions = (await owner.get("/audit")).json.items.map((e: any) => e.action);
  for (const a of ["auth.signup", "scan.run", "team.invite", "team.role_changed", "team.removed"]) assert.ok(actions.includes(a), a);
});

test("admin cannot grant or touch owner role", async () => {
  const { c: owner } = await signup();
  const inv = await owner.post("/team/invite", { email: "adm@example.com", role: "admin" });
  const adm = new Client();
  await adm.post("/invites/accept", { token: inv.json.link.split("/invite/")[1], password: "admin password 12" });
  const team = (await owner.get("/team")).json;
  const am = team.members.find((m: any) => m.email === "adm@example.com");
  const om = team.members.find((m: any) => m.role === "owner");
  assert.equal((await adm.patch(`/team/${am.id}`, { role: "owner" })).status, 403);
  assert.equal((await adm.patch(`/team/${om.id}`, { role: "viewer" })).status, 403);
  assert.equal((await adm.del(`/team/${om.id}`)).status, 403);
  assert.equal((await new Client().post("/team/invite", { email: "z@example.com", role: "owner" })).status, 401);
  assert.equal((await owner.post("/team/invite", { email: "z@example.com", role: "owner" })).status, 400);
});

test("API keys: shown once, authenticate as analyst, revocable", async () => {
  const { c } = await signup();
  const k = await c.post("/api-keys", { name: "ci" });
  assert.equal(k.status, 201);
  assert.ok(k.json.key.startsWith("cspm_"));
  const listed = (await c.get("/api-keys")).json.items;
  assert.equal(listed.length, 1);
  assert.equal(JSON.stringify(listed).includes(k.json.key), false);
  const api = new Client(k.json.key);
  assert.equal((await api.post("/scans", { config: SAMPLE_CONFIG })).status, 201);
  assert.equal((await api.get("/findings")).json.total, 7);
  assert.equal((await api.get("/team")).status, 403);
  assert.equal((await new Client("cspm_wrong").get("/findings")).status, 401);
  await c.del(`/api-keys/${k.json.id}`);
  assert.equal((await api.get("/findings")).status, 401);
});

test("API keys: read-only keys cannot scan, expiry is enforced, bad options are refused", async () => {
  const { c } = await signup();
  const ro = await c.post("/api-keys", { name: "dashboard", access: "read", expiresInDays: 30 });
  assert.equal(ro.status, 201); assert.equal(ro.json.access, "read");
  const days = (new Date(ro.json.expiresAt).getTime() - Date.now()) / 86400000;
  assert.ok(days > 29.9 && days < 30.1, String(days));
  const reader = new Client(ro.json.key);
  assert.equal((await c.post("/scans", { config: SAMPLE_CONFIG })).status, 201);
  assert.equal((await reader.get("/findings")).json.total, 7);               // can read
  assert.equal((await reader.post("/scans", { config: SAMPLE_CONFIG })).status, 403); // cannot scan
  const listed = (await c.get("/api-keys")).json.items.find((x: any) => x.id === ro.json.id);
  assert.equal(listed.role, "viewer"); assert.ok(listed.expiresAt);
  // the default stays what it was: scan access, no expiry
  const old = await c.post("/api-keys", { name: "legacy" });
  assert.equal(old.json.access, "scan"); assert.equal(old.json.expiresAt, null);
  assert.equal((await new Client(old.json.key).post("/scans", { config: SAMPLE_CONFIG })).status, 201);
  // an expired key stops working at once (no cache to wait out)
  await db.query("update api_keys set expires_at = now() - interval '1 minute' where id = $1", [ro.json.id]);
  assert.equal((await reader.get("/findings")).status, 401);
  for (const bad of [{ access: "admin" }, { expiresInDays: 0 }, { expiresInDays: 400 }, { expiresInDays: 1.5 }]) assert.equal((await c.post("/api-keys", { name: "x", ...bad })).status, 400, JSON.stringify(bad));
});

test("SSO handoff from Nexora", async () => {
  const base_ = { sub: "nx-user-1", email: "Person@Example.com", name: "Pat", org: "nx-org-1", orgName: "Acme" };
  const sso = (o: object = {}, secret = SSO, ttl = 120) => signJwt({ ...base_, jti: `jti-${Math.random()}-${Date.now()}`, ...o }, secret, ttl);
  let tok = "";
  const c = new Client();
  const r = await viaSso(c, (state) => (tok = sso({ state })));
  assert.equal(r.status, 302, r.text);
  const me = (await c.get("/auth/me")).json;
  assert.equal(me.user.email, "person@example.com");
  assert.equal(me.org.name, "Acme");
  assert.equal(me.role, "owner");
  const jti = `jti-once-${Date.now()}`;
  assert.equal((await viaSso(new Client(), (state) => sso({ jti, state }))).status, 302);
  assert.equal((await viaSso(new Client(), (state) => sso({ jti, state }))).status, 401); // a link works once
  const c2 = new Client();
  await viaSso(c2, (state) => sso({ sub: "nx-user-2", email: "two@example.com", state }));
  const me2 = (await c2.get("/auth/me")).json;
  assert.equal(me2.role, "viewer");
  assert.equal(me2.org.id, me.org.id);
  const c3 = new Client();
  await viaSso(c3, (state) => sso({ sub: "nx-user-3", email: "three@example.com", role: "owner", state }));
  assert.equal((await c3.get("/auth/me")).json.role, "viewer");
  // a token NEXORA minted for this app (aud "cspm") works; one for another app, or with a non-string aud, does not
  const c4 = new Client();
  assert.equal((await viaSso(c4, (state) => sso({ sub: "nx-user-4", email: "four@example.com", aud: "cspm", state }))).status, 302);
  assert.equal((await c4.get("/auth/me")).json.user.email, "four@example.com");
  assert.equal((await new Client().get("/auth/options")).json.nexora, true);
  for (const bad of [(state: string) => sso({ state }, "other-secret"), (state: string) => sso({ state }, SSO, -10), (state: string) => sso({ state }, SSO, 86400), (state: string) => signJwt({ ...base_, state }, SSO, 120), () => "garbage", (state: string) => sso({ aud: "aurex", state }), (state: string) => sso({ aud: ["cspm"], state })]) {
    assert.equal((await viaSso(new Client(), bad)).status, 401);
  }
  const [h, , s] = tok.split(".");
  const forged = (state: string) => `${h}.${Buffer.from(JSON.stringify({ ...base_, jti: "forged-jti-1", org: "other", exp: 9999999999, state })).toString("base64url")}.${s}`;
  assert.equal((await viaSso(new Client(), forged)).status, 401);
});

test("a NEXORA sign-in completes only in the browser that started it", async () => {
  resetRateLimits();
  const id = `nx-state-${Date.now()}`;
  const tok = (o: object = {}) => signJwt({ sub: id, email: `${id}@example.com`, org: `${id}-org`, jti: `jti-${Math.random()}-${Date.now()}`, ...o }, SSO, 120);
  const cookies = (r: { headers: Headers }) => r.headers.getSetCookie();
  const start = async () => {
    const c = new Client();
    const r = await c.get("/auth/sso");
    return { c, r, state: new URL(r.headers.get("location")!).searchParams.get("state")! };
  };
  // without a state the token is not used: a new sign-in starts, at the configured address
  const bare = new Client();
  const r = await bare.get(`/auth/sso?token=${tok()}&next=https://evil.example.com`);
  assert.equal(r.status, 302);
  assert.match(r.headers.get("location")!, /^https:\/\/account\.onenexora\.com\/sso\/cspm\?state=[A-Za-z0-9_-]{43}$/);
  assert.match(cookies(r).join(), /^cspm_sso_state=[A-Za-z0-9_-]{43}; Max-Age=600; Path=\/;.* HttpOnly; SameSite=Lax$/);
  assert.equal((await bare.get("/auth/me")).status, 401);

  const refused = async (c: Client, token: string, state: string) => {
    const x = await c.get(`/auth/sso?token=${token}&state=${state}`);
    assert.equal(x.status, 401);
    assert.equal(x.json.error.message, "Invalid or expired sign-in link");
    assert.equal(x.headers.get("location"), null); // no second redirect, so no loop
    assert.match(cookies(x).join(), /^cspm_sso_state=; .*Expires=Thu, 01 Jan 1970/);
    assert.equal((await c.get("/auth/me")).status, 401);
  };
  const other = "x".repeat(43);
  const a = await start(); await refused(a.c, tok({ state: other }), other); // another browser's state
  const b = await start(); await refused(b.c, tok(), b.state); // a token without the claim
  const d = await start(); await refused(d.c, tok({ state: other }), d.state); // a token for another state
  const e = await start(); await refused(e.c, tok({ state: "" }), "");
  const f = await start(); await refused(new Client(), tok({ state: f.state }), f.state); // no cookie
  // the cookie was cleared by the refusal, so the right answer no longer helps
  await refused(a.c, tok({ state: a.state }), a.state);

  const g = await start();
  const ok = await g.c.get(`/auth/sso?token=${tok({ state: g.state })}&state=${g.state}`);
  assert.equal(ok.status, 302);
  assert.ok(cookies(ok).some((x) => x.startsWith("cspm_sso_state=;")));
  assert.equal((await g.c.get("/auth/me")).json.user.email, `${id}@example.com`);
});

test("sign out everywhere ends every session", async () => {
  const { c, email } = await signup();
  const other = new Client();
  assert.equal((await other.post("/auth/login", { email, password: "correct horse battery" })).status, 200);
  assert.equal((await other.get("/auth/me")).status, 200);
  assert.equal((await c.post("/auth/logout-all")).status, 200);
  assert.equal((await other.get("/auth/me")).status, 401);
  assert.equal((await c.get("/auth/me")).status, 401);
  assert.equal((await new Client().post("/auth/login", { email, password: "correct horse battery" })).status, 200);
});

test("account deletion: needs password, deletes data, protects sole owner of a shared org", async () => {
  const { c, email } = await signup();
  await c.post("/scans", { config: SAMPLE_CONFIG });
  assert.equal((await c.call("DELETE", "/auth/me", { password: "wrong password!!" })).status, 401);
  assert.equal((await c.call("DELETE", "/auth/me", { password: "correct horse battery" })).status, 200);
  assert.equal((await db.query("select 1 from users where email = $1", [email])).rows.length, 0);
  assert.equal((await new Client().post("/auth/login", { email, password: "correct horse battery" })).status, 401);

  const { c: owner, me } = await signup();
  const inv = await owner.post("/team/invite", { email: "member@example.com", role: "viewer" });
  await new Client().post("/invites/accept", { token: inv.json.link.split("/invite/")[1], password: "member password 1" });
  const r = await owner.call("DELETE", "/auth/me", { password: "correct horse battery" });
  assert.equal(r.status, 409);
  assert.equal(r.json.error.code, "sole_owner");
  assert.equal((await db.query("select 1 from organizations where id = $1", [me.org.id])).rows.length, 1);
});


test("invite acceptance by an existing user who signed out everywhere still yields a working session", async () => {
  const a = await signup();
  const b = await signup();
  assert.equal((await b.c.post("/auth/logout-all")).status, 200); // bumps b's token_version
  const inv = await a.c.post("/team/invite", { email: b.email, role: "viewer" });
  const c = new Client();
  const acc = await c.post("/invites/accept", { token: inv.json.link.split("/invite/")[1], password: "correct horse battery" });
  assert.equal(acc.status, 201);
  assert.equal((await c.get("/auth/me")).status, 200); // used to be 401: cookie carried version 0
});

test("an invited SSO-only user accepts through their signed-in session; nobody else can skip the password", async () => {
  const owner = await signup();
  const email = `sso-inv-${Date.now()}@example.com`;
  const sso = new Client();
  await viaSso(sso, (state) => signJwt({ sub: `nx-inv-${Date.now()}`, email, org: `nx-org-inv-${Date.now()}`, orgName: "Own", jti: `jti-inv-${Date.now()}`, state }, SSO, 120));
  assert.equal((await sso.get("/auth/me")).json.user.hasPassword, false);
  const inv = await owner.c.post("/team/invite", { email, role: "analyst" });
  const token = inv.json.link.split("/invite/")[1];
  assert.equal((await new Client().post("/invites/accept", { token })).status, 401); // no session, no password
  assert.equal((await new Client().post("/invites/accept", { token, password: "some password 123" })).status, 401); // SSO user has no password to match
  const ok = await sso.post("/invites/accept", { token });
  assert.equal(ok.status, 201);
  assert.equal(ok.json.org.id, owner.me.org.id);
  assert.equal(ok.json.role, "analyst");
  assert.equal((await sso.get("/auth/me")).status, 200);
  // a brand-new invitee still has to choose a password
  const inv2 = await owner.c.post("/team/invite", { email: `fresh-${Date.now()}@example.com`, role: "viewer" });
  assert.equal((await new Client().post("/invites/accept", { token: inv2.json.link.split("/invite/")[1] })).json.error.code, "password_required");
});

test("SSO-only accounts can delete themselves by typing their email", async () => {
  const c = new Client();
  await viaSso(c, (state) => signJwt({ sub: "nx-del-1", email: "sso-del@example.com", org: "nx-org-del", orgName: "Del", jti: `jti-del-${Date.now()}`, state }, SSO, 120));
  assert.equal((await c.get("/auth/me")).json.user.hasPassword, false);
  assert.equal((await c.call("DELETE", "/auth/me", { password: "anything" })).status, 400);
  assert.equal((await c.call("DELETE", "/auth/me", { confirmEmail: "someone-else@example.com" })).status, 400);
  assert.equal((await c.call("DELETE", "/auth/me", { confirmEmail: "SSO-Del@example.com" })).status, 200);
  assert.equal((await db.query("select 1 from users where email = 'sso-del@example.com'")).rows.length, 0);
});

test("AI quota cannot be exceeded by concurrent explain calls; a failed run is not charged", async () => {
  const { c } = await signup();
  await c.post("/scans", { config: SAMPLE_CONFIG });
  const f = (await c.get("/findings")).json.items[0];
  const rs = await Promise.all(Array.from({ length: 14 }, () => c.call("POST", `/findings/${f.id}/explain`, { refresh: true })));
  assert.equal(rs.filter((r) => r.status === 200).length, 10);
  assert.equal(rs.filter((r) => r.status === 402).length, 4);
  assert.equal((await c.get("/usage")).json.ai.used, 10);
});

test("two owners cannot demote each other at the same time (last owner survives)", async () => {
  const { c: a } = await signup();
  const inv = await a.post("/team/invite", { email: "owner-b@example.com", role: "admin" });
  const b = new Client();
  await b.post("/invites/accept", { token: inv.json.link.split("/invite/")[1], password: "owner b password 1" });
  const team = (await a.get("/team")).json;
  const am = team.members.find((m: any) => m.role === "owner"), bm = team.members.find((m: any) => m.email === "owner-b@example.com");
  assert.equal((await a.patch(`/team/${bm.id}`, { role: "owner" })).status, 200);
  const [r1, r2] = await Promise.all([a.patch(`/team/${bm.id}`, { role: "viewer" }), b.patch(`/team/${am.id}`, { role: "viewer" })]);
  assert.equal([r1, r2].filter((r) => r.status === 200).length, 1);
  const owners = (await db.query("select count(*)::int as n from members where org_id = (select org_id from members where id = $1) and role = 'owner'", [am.id])).rows[0]!.n;
  assert.equal(owners, 1);
});

// ---- plans come from NEXORA Core ----
const NX_ORG = `org_cspm${RUN.replace(/[^A-Za-z0-9]/g, "")}`;
const corePost = (payload: object, secret = CORE, ts = Math.floor(Date.now() / 1000)) => {
  const b = JSON.stringify(payload);
  const sig = createHmac("sha256", secret).update(`${ts}.${b}`).digest("hex");
  return fetch(base + "/internal/org-plan", { method: "POST", headers: { "content-type": "application/json", "x-nexora-timestamp": String(ts), "x-nexora-signature": sig }, body: b });
};
const corePlan = (plan: string, asOf = Math.floor(Date.now() / 1000), org = NX_ORG) =>
  ({ clerk_org_id: org, product: "cspm", plan_id: plan, as_of: asOf, current_period_end: null, complimentary: false });
const ssoInto = async (org: string) => {
  const c = new Client();
  assert.equal((await viaSso(c, (state) => signJwt({ sub: `nx-${org}`, email: `${org}@example.com`, name: "Pat", org, orgName: "Acme", jti: `jti-${Math.random()}`, state }, SSO, 120))).status, 302);
  return c;
};

test("Core plan push: signature, validation, as_of ordering", async () => {
  assert.equal((await corePost(corePlan("pro"), "wrong")).status, 401);
  assert.equal((await corePost(corePlan("pro"), CORE, 1000)).status, 401);
  assert.equal((await corePost(corePlan("platinum"))).status, 400);
  assert.equal((await corePost(corePlan("team"))).status, 400); // the old local plan ids are gone
  const now = Math.floor(Date.now() / 1000);
  assert.deepEqual(await (await corePost(corePlan("business", now))).json(), { status: "pending" });
  const c = await ssoInto(NX_ORG); // a plan bought before the first sign-in applies on it
  assert.equal((await c.get("/usage")).json.plan, "business");
  assert.equal((await c.get("/usage")).json.scans.limit, 3500);
  assert.equal((await c.get("/usage")).json.manageUrl, "https://console.onenexora.com/billing");
  assert.equal((await c.get("/usage")).json.nexoraLinked, true);
  assert.deepEqual(await (await corePost(corePlan("free", now - 10))).json(), { status: "stale" });
  assert.equal((await c.get("/usage")).json.plan, "business");
  assert.deepEqual(await (await corePost(corePlan("starter", now + 1))).json(), { status: "applied" });
  assert.equal((await c.get("/usage")).json.plan, "starter");
  // a push without as_of applies, but does not forget the time already known: an older push is still ignored
  assert.deepEqual(await (await corePost({ ...corePlan("pro"), as_of: null })).json(), { status: "applied" });
  assert.deepEqual(await (await corePost(corePlan("free", now))).json(), { status: "stale" });
  assert.equal((await c.get("/usage")).json.plan, "pro");
});

test("an organization created with a CSPM password is not linked to NEXORA", async () => {
  const { c } = await signup();
  assert.equal((await c.get("/usage")).json.nexoraLinked, false);
});

test("a plan stored during an organization's first sign-in is not lost", { skip: !process.env["TEST_DATABASE_URL"] && "needs two connections" }, async () => {
  const org = `org_race${RUN.replace(/[^A-Za-z0-9]/g, "")}`;
  let signIn: Promise<Client>;
  await db.tx(async (q) => {
    await corePlans.applyCorePlan(q, org, "business", { asOf: 1 }); // stored, not committed yet
    signIn = ssoInto(org);
    const wait = "select count(*)::int as n from pg_locks where locktype = 'advisory' and not granted";
    for (let i = 0; i < 100 && (await db.query(wait)).rows[0]!.n === 0; i++) await new Promise((ok) => setTimeout(ok, 20));
    assert.equal((await db.query(wait)).rows[0]!.n, 1); // the sign-in waits for it
  });
  assert.equal((await (await signIn!).get("/usage")).json.plan, "business");
});

test("Core plan pull: applies the list, frees unlisted orgs, keeps plans during an outage", async () => {
  const org = `org_pull${RUN.replace(/[^A-Za-z0-9]/g, "")}`;
  const c = await ssoInto(org);
  let seen: Headers | null = null;
  const core = (body: unknown, status = 200) => (async (_url: any, init: any) => { seen = new Headers(init.headers); return new Response(JSON.stringify(body), { status }); }) as typeof fetch;
  const r = await corePlans.syncCorePlans(db, { fetch: core({ entitlements: [{ org_id: org, product: "cspm", plan_id: "scale", current_period_end: null, complimentary: true }, { org_id: "bad", plan_id: "pro" }] }) });
  assert.ok(r && r.applied >= 1 && r.skipped === 1);
  assert.equal(seen!.get("x-nexora-signature"), corePlans.signPull(CORE, Number(seen!.get("x-nexora-timestamp"))));
  assert.equal((await c.get("/usage")).json.plan, "scale");
  assert.equal(await corePlans.syncCorePlans(db, { fetch: core({}, 503) }), null);
  assert.equal((await c.get("/usage")).json.plan, "scale");
  await new Promise((ok) => setTimeout(ok, 1100)); // as_of is in whole seconds
  const freed = await corePlans.syncCorePlans(db, { fetch: core({ entitlements: [] }) });
  assert.ok(freed && freed.freed >= 1);
  assert.equal((await c.get("/usage")).json.plan, "free");
});

test("Core plan pull: a listed entry CSPM cannot read keeps its plan; a paid organization Core never knew goes to Free", async () => {
  const tag = RUN.replace(/[^A-Za-z0-9]/g, "");
  const [odd, old] = [`org_odd${tag}`, `org_old${tag}`];
  const [o, l] = [await ssoInto(odd), await ssoInto(old)];
  const { c: password, email } = await signup();
  const core = (entitlements: unknown[]) => (async () => new Response(JSON.stringify({ entitlements }))) as unknown as typeof fetch;
  await corePlans.syncCorePlans(db, { fetch: core([{ org_id: odd, plan_id: "pro" }]) });
  // paid before Core owned billing: a plan, but no core_plans row
  await db.query("update organizations set plan = 'scale' where nexora_org_id = $1", [old]);
  await db.query("update organizations set plan = 'scale' where id = (select m.org_id from members m join users u on u.id = m.user_id where u.email = $1)", [email]);
  await new Promise((ok) => setTimeout(ok, 1100)); // as_of is in whole seconds
  const r = await corePlans.syncCorePlans(db, { fetch: core([{ org_id: odd, plan_id: "a-plan-from-the-future" }]) });
  assert.equal(r?.skipped, 1);
  assert.equal((await o.get("/usage")).json.plan, "pro");
  assert.equal((await l.get("/usage")).json.plan, "free");
  assert.equal((await password.get("/usage")).json.plan, "scale"); // no NEXORA id, so Core does not manage it
});

test("the Stripe routes are gone", async () => {
  const { c } = await signup();
  for (const p of ["/billing/checkout", "/billing/portal", "/billing/webhook"]) assert.equal((await c.post(p)).status, 404, p);
});

test("signup sends a verification email; the link verifies once", async () => {
  const { c, email } = await signup();
  assert.equal((await c.get("/auth/me")).json.user.emailVerified, false);
  const mail = lastMailTo(email)!;
  assert.ok(mail.subject.includes("Confirm your email"));
  const token = tokenIn(mail, "verify-email");
  assert.equal((await new Client().post("/auth/verify-email", { token: "x".repeat(40) })).json.error.code, "verify_invalid");
  assert.equal((await new Client().post("/auth/verify-email", { token })).status, 200);
  assert.equal((await c.get("/auth/me")).json.user.emailVerified, true);
  assert.equal((await new Client().post("/auth/verify-email", { token })).status, 400); // single use
  assert.equal((await c.post("/auth/resend-verification")).json.alreadyVerified, true);
});

test("resending verification: newest link wins, expired links are refused", async () => {
  const { c, email } = await signup();
  const first = tokenIn(lastMailTo(email)!, "verify-email");
  assert.equal((await c.post("/auth/resend-verification")).status, 202);
  const second = tokenIn(lastMailTo(email)!, "verify-email");
  assert.notEqual(first, second);
  assert.equal((await new Client().post("/auth/verify-email", { token: first })).status, 400);
  await db.query("update email_tokens set expires_at = now() - interval '1 minute' where token_hash is not null and user_id = (select id from users where email = $1)", [email]);
  assert.equal((await new Client().post("/auth/verify-email", { token: second })).status, 400);
  assert.equal((await new Client().post("/auth/resend-verification")).status, 401);
});

test("password reset: no account enumeration, single use, signs out everywhere, newest link wins", async () => {
  const { c, email } = await signup();
  const before = outbox.length;
  const unknown = await new Client().post("/auth/forgot-password", { email: "nobody-here@example.com" });
  const known = await new Client().post("/auth/forgot-password", { email });
  assert.equal(unknown.status, 202); assert.equal(known.status, 202);
  assert.deepEqual(unknown.json, known.json); // identical answers
  assert.equal(outbox.length, before + 1); // and only the real account got mail
  const mail = lastMailTo(email)!;
  assert.ok(mail.subject.includes("Reset your"));
  const t1 = tokenIn(mail, "reset-password");
  await new Client().post("/auth/forgot-password", { email });
  const t2 = tokenIn(lastMailTo(email)!, "reset-password");
  assert.equal((await new Client().post("/auth/reset-password", { token: t1, password: "brand new password 1" })).json.error.code, "reset_invalid");
  assert.equal((await new Client().post("/auth/reset-password", { token: t2, password: "short" })).status, 400); // weak password does not burn the token
  assert.equal((await c.get("/auth/me")).status, 200);
  assert.equal((await new Client().post("/auth/reset-password", { token: t2, password: "brand new password 1" })).status, 200);
  assert.equal((await c.get("/auth/me")).status, 401); // old session is gone
  assert.equal((await new Client().post("/auth/login", { email, password: "correct horse battery" })).status, 401);
  assert.equal((await new Client().post("/auth/login", { email, password: "brand new password 1" })).status, 200);
  assert.equal((await new Client().post("/auth/reset-password", { token: t2, password: "another password 12" })).status, 400); // single use
  assert.equal((await c.get("/auth/me")).status, 401);
  // resetting also proves the mailbox
  const me = new Client(); await me.post("/auth/login", { email, password: "brand new password 1" });
  assert.equal((await me.get("/auth/me")).json.user.emailVerified, true);
});

test("a reset token cannot be spent twice, even simultaneously; expired tokens are refused", async () => {
  const { email } = await signup();
  await new Client().post("/auth/forgot-password", { email });
  const t = tokenIn(lastMailTo(email)!, "reset-password");
  const rs = await Promise.all([1, 2, 3, 4].map((i) => new Client().post("/auth/reset-password", { token: t, password: `simultaneous pass ${i}` })));
  assert.equal(rs.filter((r) => r.status === 200).length, 1);
  await new Client().post("/auth/forgot-password", { email });
  const t2 = tokenIn(lastMailTo(email)!, "reset-password");
  await db.query("update email_tokens set expires_at = now() - interval '1 second' where user_id = (select id from users where email = $1) and used_at is null", [email]);
  assert.equal((await new Client().post("/auth/reset-password", { token: t2, password: "late password 12345" })).status, 400);
});

test("forgot-password is rate limited per address", async () => {
  const email = `rl-${Date.now()}@example.com`;
  for (let i = 0; i < 3; i++) assert.equal((await new Client().post("/auth/forgot-password", { email })).status, 202);
  assert.equal((await new Client().post("/auth/forgot-password", { email })).status, 429);
  assert.equal((await new Client().post("/auth/forgot-password", { email: `other-${Date.now()}@example.com` })).status, 202); // other addresses unaffected
  resetRateLimits();
});

test("invites are emailed (HTML escaped); a mail failure does not fail the invite", async () => {
  const c = new Client();
  const email = `own-${Date.now()}@example.com`;
  resetRateLimits();
  await c.post("/auth/signup", { email, password: "correct horse battery", orgName: "<b>Evil</b> & Co" });
  const inv = await c.post("/team/invite", { email: "teammate@example.com", role: "analyst" });
  assert.equal(inv.status, 201); assert.equal(inv.json.emailed, true);
  const mail = lastMailTo("teammate@example.com")!;
  assert.ok(mail.text.includes(tokenIn({ text: inv.json.link }, "invite")));
  assert.ok(mail.html.includes("&lt;b&gt;Evil&lt;/b&gt; &amp; Co")); assert.equal(mail.html.includes("<b>Evil</b>"), false);
  mailWorks = false;
  const inv2 = await c.post("/team/invite", { email: "second@example.com", role: "viewer" });
  mailWorks = true;
  assert.equal(inv2.status, 201); assert.equal(inv2.json.emailed, false); assert.ok(inv2.json.link.includes("/invite/")); // link still usable
});

test("links built by the Nexora helper (lib/nexora-sso) are accepted by the API, once, and only with the shared secret", async () => {
  const { createCspmSignInUrl } = await import("@workspace/nexora-sso");
  const user: import("@workspace/nexora-sso").CspmUser = { id: `kit-${Date.now()}`, email: `Kit-${Date.now()}@example.com`, name: "Kit", orgId: `kit-org-${Date.now()}`, orgName: "Kit Org" };
  const open = async (c: Client, secret: string, u = user) => {
    const state = new URL((await c.get("/auth/sso")).headers.get("location")!).searchParams.get("state")!;
    const link = `/auth/sso${new URL(createCspmSignInUrl({ secret, apiUrl: "http://localhost:8080", user: u, state })).search}`;
    return { link, status: (await c.get(link)).status };
  };
  assert.equal((await open(new Client(), "a-different-secret-that-is-long-enough-1234")).status, 401);
  const c = new Client();
  const good = await open(c, SSO);
  assert.equal(good.status, 302);
  const me = (await c.get("/auth/me")).json;
  assert.equal(me.user.email, user.email.toLowerCase()); assert.equal(me.org.name, "Kit Org"); assert.equal(me.role, "owner"); assert.equal(me.user.emailVerified, true);
  assert.equal((await c.get(good.link)).status, 401); // one-time
  const c2 = new Client();
  await open(c2, SSO, { ...user, id: `${user.id}-b`, email: `b-${user.email}`, role: "admin" });
  assert.equal((await c2.get("/auth/me")).json.role, "admin"); // a later user of the same Nexora org joins with the role Nexora asked for (capped at admin)
});

test("Nexora SSO users are verified immediately", async () => {
  const c = new Client();
  await viaSso(c, (state) => signJwt({ sub: `nx-ver-${Date.now()}`, email: `ver-${Date.now()}@example.com`, org: `nx-o-ver-${Date.now()}`, jti: `jti-ver-${Date.now()}`, state }, SSO, 120));
  assert.equal((await c.get("/auth/me")).json.user.emailVerified, true);
});

test("Resend adapter: request shape, and failures never throw", async () => {
  const calls: any[] = [];
  const ok = resendMailer("re_test_key", "NEXORA CSPM <no-reply@cspm.example.test>", (async (url: string, init: any) => { calls.push({ url, init }); return { ok: true, status: 200 }; }) as any);
  assert.equal(await ok.send({ to: "a@example.com", subject: "S", text: "T", html: "<p>H</p>" }), true);
  assert.equal(calls[0].url, "https://api.resend.com/emails");
  assert.equal(calls[0].init.headers.authorization, "Bearer re_test_key");
  assert.deepEqual(JSON.parse(calls[0].init.body), { from: "NEXORA CSPM <no-reply@cspm.example.test>", to: ["a@example.com"], subject: "S", text: "T", html: "<p>H</p>" });
  const rejected = resendMailer("k", "f", (async () => ({ ok: false, status: 422 })) as any);
  assert.equal(await rejected.send({ to: "a@example.com", subject: "S", text: "T", html: "H" }), false);
  const down = resendMailer("k", "f", (async () => { throw new Error("ECONNREFUSED"); }) as any);
  assert.equal(await down.send({ to: "a@example.com", subject: "S", text: "T", html: "H" }), false);
});

test("requireRole hands handlers a tenant-scoped db: an unfiltered query cannot see other organizations", async () => {
  const express = (await import("express")).default;
  const { requireRole } = await import("../src/lib/http.ts");
  const a = await signup("Canary A"), b = await signup("Canary B");
  await a.c.post("/scans", { config: SAMPLE_CONFIG });
  await b.c.post("/scans", { config: [{ type: "s3_bucket", name: "only-b", public_read: true }] });
  const probe = express();
  probe.use((req, res, next) => { req.db = db; req.sysDb = db; res.on("close", () => { void req.db.release(true).catch(() => {}); }); next(); }); // same hook as createApp
  // a handler that "forgets" its WHERE org_id clause
  probe.get("/count", requireRole("viewer"), async (req, res) => res.json({ n: (await req.db.query("select count(*)::int as n from findings")).rows[0]!.n, orgs: (await req.db.query("select count(*)::int as n from organizations")).rows[0]!.n }));
  const srv = probe.listen(0);
  const url = `http://127.0.0.1:${(srv.address() as any).port}/count`;
  const hit = async (c: Client) => (await fetch(url, { headers: { cookie: c.cookie, origin: "http://localhost:5174" } })).json() as Promise<{ n: number; orgs: number }>;
  const total = (await db.query("select count(*)::int as n from findings")).rows[0]!.n;
  const [ra, rb] = [await hit(a.c), await hit(b.c)];
  srv.close();
  assert.equal(ra.n, 7); assert.equal(rb.n, 1); assert.ok(total > ra.n + rb.n); // each sees only its own, though more exist
  assert.equal(ra.orgs, 1); assert.equal(rb.orgs, 1);
});

test("CSV export neutralises spreadsheet formulas", async () => {
  const { c } = await signup();
  await c.post("/scans", { config: [{ type: "s3_bucket", name: '=HYPERLINK("http://evil")', public_read: true }] });
  const csv = (await c.get("/reports/summary.csv")).text;
  assert.ok(csv.includes(`"'=HYPERLINK`));
  assert.equal(csv.includes(`,"=HYPERLINK`), false);
});

test("compliance and assets endpoints reflect open findings", async () => {
  const { c } = await signup();
  assert.ok((await c.get("/compliance")).json.frameworks.every((f: any) => f.coverage === 100));
  await c.post("/scans", { config: SAMPLE_CONFIG });
  assert.ok((await c.get("/compliance")).json.frameworks.some((f: any) => f.coverage < 100));
  const assets = (await c.get("/assets")).json;
  assert.equal(assets.items.length, 7);
  assert.ok(assets.items[0].maxRisk >= assets.items[6].maxRisk);
  assert.equal((await c.get("/assets?type=database")).json.items.length, 1);
});

test("unknown API route returns JSON 404", async () => {
  const r = await new Client().get("/nope");
  assert.equal(r.status, 404);
  assert.equal(r.json.error.code, "not_found");
});
