import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import type { Server } from "node:http";
import { mergeCookies, viaSso } from "./sso.ts";

const SSO = "test-sso-secret-with-at-least-32-characters-ok";
process.env["SSO_SECRET"] = SSO;
process.env["APP_ORIGINS"] = "http://localhost:5174";
const RUN = `${process.pid}-${Date.now()}`;
const BOSS = `nx-boss-${RUN}`;
process.env["NEXORA_OWNER_USER_IDS"] = ` ${BOSS} , nx-other `;
process.env["NODE_ENV"] = "test";

const { openDb } = await import("@workspace/db");
const { createApp } = await import("../src/app.ts");
const { config } = await import("../src/config.ts");
const { signJwt } = await import("../src/lib/crypto.ts");
const { resetRateLimits } = await import("../src/lib/ratelimit.ts");

let server: Server;
let base: string;
let db: Awaited<ReturnType<typeof openDb>>;
before(async () => {
  db = await openDb(process.env["TEST_DATABASE_URL"] ? { url: process.env["TEST_DATABASE_URL"] } : { dataDir: ":memory:" });
  server = createApp(db, { mailer: { enabled: false, send: async () => true } as any }).listen(0);
  base = `http://127.0.0.1:${(server.address() as any).port}/api`;
});
after(async () => { server.close(); await db.close(); });

class Client {
  cookie = "";
  async get(path: string) {
    const headers: Record<string, string> = { origin: "http://localhost:5174", "x-csrf": "1" };
    if (this.cookie) headers["cookie"] = this.cookie;
    const res = await fetch(base + path, { headers, redirect: "manual" });
    this.cookie = mergeCookies(this.cookie, res);
    const text = await res.text(); let json: any = null; try { json = JSON.parse(text); } catch { /* not json */ }
    return { status: res.status, json, text, headers: res.headers };
  }
}
/** Signs in through the NEXORA handoff, as NEXORA user `sub` in NEXORA organization `org`. */
async function viaNexora(sub: string, email: string, org: string) {
  resetRateLimits();
  const c = new Client();
  const r = await viaSso(c, (state) => signJwt({ sub, email, org, orgName: org, jti: `jti-${Math.random()}`, state }, SSO, 120));
  assert.equal(r.status, 302, r.text);
  return c;
}
async function withPassword(email: string) {
  resetRateLimits();
  const c = new Client();
  const res = await fetch(base + "/auth/signup", { method: "POST", headers: { "content-type": "application/json", origin: "http://localhost:5174", "x-csrf": "1" },
    body: JSON.stringify({ email, password: "correct horse battery", orgName: "Local" }) });
  assert.equal(res.status, 201);
  c.cookie = res.headers.get("set-cookie")!.split(";")[0]!;
  return c;
}
const audit = async () => (await db.query("select nexora_user_id, subject, org_id from owner_audit_events where nexora_user_id = $1 or subject like $2 order by occurred_at, id", [BOSS, `%${RUN}%`])).rows;
const count = async (sql: string) => Number((await db.query(sql)).rows[0].n);
const PATHS = ["/owner/overview", "/owner/orgs", "/owner/orgs/00000000-0000-0000-0000-000000000000"];

test("everyone but the pinned NEXORA user gets a 404, and nothing is audited", async () => {
  const stranger = await viaNexora(`nx-stranger-${RUN}`, `stranger-${RUN}@acme.test`, `nx-org-acme-${RUN}`);
  const local = await withPassword(`local-${RUN}@example.com`);
  for (const c of [new Client(), stranger, local]) for (const p of PATHS) assert.equal((await c.get(p)).status, 404, p);
  assert.equal((await stranger.get("/auth/me")).json.platformOwner, false);
  assert.deepEqual(await audit(), []);
});

test("the owner sees every organization, read-only, and each read is audited", async () => {
  await viaNexora(`nx-bob-${RUN}`, `bob-${RUN}@globex.test`, `nx-org-globex-${RUN}`);
  const boss = await viaNexora(BOSS, `boss-${RUN}@nexora.test`, `nx-org-nexora-${RUN}`);
  assert.equal((await boss.get("/auth/me")).json.platformOwner, true);
  const ov = (await boss.get("/owner/overview")).json;
  assert.ok(ov.organizations >= 4 && ov.organizations <= await count("select count(*)::int n from organizations"));
  const all = (await boss.get("/owner/orgs")).json;
  assert.ok(all.total >= 4);
  const found = (await boss.get(`/owner/orgs?q=BOB-${RUN}@`)).json;
  assert.deepEqual(found.items.map((o: any) => o.nexoraOrgId), [`nx-org-globex-${RUN}`]);
  const detail = (await boss.get(`/owner/orgs/${found.items[0].id}`)).json;
  assert.deepEqual(detail.members.map((m: any) => m.email), [`bob-${RUN}@globex.test`]);
  assert.equal(detail.org.stripe_customer_id, undefined);
  assert.equal((await boss.get("/owner/orgs/00000000-0000-0000-0000-000000000000")).status, 404);
  assert.equal((await boss.get("/owner/orgs/not-a-uuid")).status, 400);
  const rows = await audit();
  assert.equal(rows.length, 4);
  assert.ok(rows.every((r: any) => r.nexora_user_id === BOSS));
  assert.equal(rows[3].org_id, found.items[0].id);
});

test("an empty pin turns the view off, even for the owner", async () => {
  const boss = await viaNexora(BOSS, `boss-${RUN}@nexora.test`, `nx-org-nexora-${RUN}`);
  const saved = config.ownerUserIds;
  config.ownerUserIds = [];
  try {
    for (const p of PATHS) assert.equal((await boss.get(p)).status, 404, p);
    assert.equal((await boss.get("/auth/me")).json.platformOwner, false);
  } finally { config.ownerUserIds = saved; }
});

test("a tenant-scoped connection cannot read the owner audit trail", async () => {
  const org = (await db.query("select id from organizations limit 1")).rows[0].id;
  const scoped = db.scoped(org);
  try { await assert.rejects(scoped.query("select * from owner_audit_events")); }
  finally { await scoped.release(true); } // hand the pooled connection back, or closing the pool waits forever
});
