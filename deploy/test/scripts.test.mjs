import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const here = (f) => fileURLToPath(new URL(`../${f}`, import.meta.url));
const run = (script, args, env) => new Promise((resolve) => {
  const p = spawn(process.execPath, [here(script), ...args], { env: { PATH: process.env.PATH, ...env } });
  let out = ""; p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (out += d));
  p.on("close", (code) => resolve({ code, out }));
});
const serve = (handler) => new Promise((resolve) => {
  const calls = [];
  const srv = createServer((req, res) => {
    let body = ""; req.on("data", (c) => (body += c));
    req.on("end", () => { const call = { method: req.method, url: req.url, auth: req.headers.authorization, body }; calls.push(call); const r = handler(call) ?? { status: 404, json: {} }; res.writeHead(r.status, { "content-type": "application/json" }); res.end(JSON.stringify(r.json)); });
  }).listen(0, () => resolve({ url: `http://127.0.0.1:${srv.address().port}`, calls, close: () => srv.close() }));
});

// ---------- check-email.mjs ----------
const KEY = "re_test_SECRET_do_not_print";
const FROM = "NEXORA CSPM <no-reply@mail.cspm.example.test>";

test("check-email: no key, no network, clear message", async () => {
  const r = await run("check-email.mjs", [], { RESEND_API_BASE: "http://127.0.0.1:9" });
  assert.equal(r.code, 1); assert.match(r.out, /RESEND_API_KEY is not set/); assert.match(r.out, /MAIL_FROM is not set/);
});

test("check-email: verified domain, sends a test email, never prints the key", async () => {
  const s = await serve((c) => c.url === "/domains" ? { status: 200, json: { data: [{ id: "d1", name: "mail.cspm.example.test", status: "verified" }] } } : c.url === "/emails" ? { status: 200, json: { id: "em_1" } } : undefined);
  const r = await run("check-email.mjs", ["me@example.com"], { RESEND_API_BASE: s.url, RESEND_API_KEY: KEY, MAIL_FROM: FROM });
  s.close();
  assert.equal(r.code, 0, r.out); assert.match(r.out, /domain mail\.cspm\.example\.test is verified/); assert.match(r.out, /test email accepted/);
  assert.equal(r.out.includes(KEY), false);
  const sent = s.calls.find((c) => c.url === "/emails");
  assert.equal(sent.auth, `Bearer ${KEY}`);
  assert.deepEqual([JSON.parse(sent.body).from, JSON.parse(sent.body).to], [FROM, ["me@example.com"]]);
});

test("check-email: unverified domain lists the pending DNS records and fails", async () => {
  const s = await serve((c) => c.url === "/domains" ? { status: 200, json: { data: [{ id: "d1", name: "mail.cspm.example.test", status: "pending" }] } } : c.url === "/domains/d1" ? { status: 200, json: { records: [{ record: "SPF", type: "TXT", name: "send", status: "verified" }, { record: "DKIM", type: "TXT", name: "resend._domainkey", status: "pending" }] } } : undefined);
  const r = await run("check-email.mjs", [], { RESEND_API_BASE: s.url, RESEND_API_KEY: KEY, MAIL_FROM: FROM }); s.close();
  assert.equal(r.code, 1); assert.match(r.out, /is "pending"/); assert.match(r.out, /PENDING DKIM TXT resend\._domainkey/);
});

test("check-email: domain missing from the account, and a send-only key", async () => {
  let s = await serve((c) => c.url === "/domains" ? { status: 200, json: { data: [] } } : undefined);
  let r = await run("check-email.mjs", [], { RESEND_API_BASE: s.url, RESEND_API_KEY: KEY, MAIL_FROM: FROM }); s.close();
  assert.equal(r.code, 1); assert.match(r.out, /not in your Resend account/);
  s = await serve((c) => c.url === "/domains" ? { status: 401, json: { name: "restricted_api_key", message: "This API key is restricted to only send emails" } } : c.url === "/emails" ? { status: 200, json: { id: "em_2" } } : undefined);
  r = await run("check-email.mjs", ["me@example.com"], { RESEND_API_BASE: s.url, RESEND_API_KEY: KEY, MAIL_FROM: FROM });
  assert.equal(r.code, 0, r.out); assert.match(r.out, /send-only/); assert.match(r.out, /test email accepted/);
  // a send-only key without a recipient cannot be checked: that must NOT end in "All good"
  r = await run("check-email.mjs", [], { RESEND_API_BASE: s.url, RESEND_API_KEY: KEY, MAIL_FROM: FROM }); s.close();
  assert.equal(r.code, 1); assert.match(r.out, /cannot be checked without sending/); assert.equal(/All good/.test(r.out), false);
});

test("check-email: an inactive or invalid key (403) is a failure, not a 'send-only' key", async () => {
  const s = await serve(() => ({ status: 403, json: { name: "invalid_api_key", message: "API key is invalid" } }));
  const r = await run("check-email.mjs", [], { RESEND_API_BASE: s.url, RESEND_API_KEY: KEY, MAIL_FROM: FROM }); s.close();
  assert.equal(r.code, 1); assert.match(r.out, /could not list domains \(HTTP 403: API key is invalid/); assert.equal(/send-only|All good/.test(r.out), false);
});

test("check-email: an unreachable Resend is reported as a failure promptly", async () => {
  const r = await run("check-email.mjs", ["me@example.com"], { RESEND_API_BASE: "http://127.0.0.1:9", RESEND_API_KEY: KEY, MAIL_FROM: FROM });
  assert.equal(r.code, 1); assert.match(r.out, /could not reach http:\/\/127\.0\.0\.1:9/); assert.equal(/All good/.test(r.out), false);
});

test("check-email: a partially verified domain that can send is fine; one without capability info defers to the test email", async () => {
  let s = await serve((c) => c.url === "/domains" ? { status: 200, json: { data: [{ id: "d1", name: "mail.cspm.example.test", status: "partially_verified", capabilities: { sending: "enabled", receiving: "disabled" } }] } } : c.url === "/emails" ? { status: 200, json: { id: "em_3" } } : undefined);
  let r = await run("check-email.mjs", ["me@example.com"], { RESEND_API_BASE: s.url, RESEND_API_KEY: KEY, MAIL_FROM: FROM }); s.close();
  assert.equal(r.code, 0, r.out); assert.match(r.out, /can send/);
  s = await serve((c) => c.url === "/domains" ? { status: 200, json: { data: [{ id: "d1", name: "mail.cspm.example.test", status: "partially_verified" }] } } : c.url === "/emails" ? { status: 200, json: { id: "em_4" } } : undefined);
  r = await run("check-email.mjs", ["me@example.com"], { RESEND_API_BASE: s.url, RESEND_API_KEY: KEY, MAIL_FROM: FROM }); s.close();
  assert.equal(r.code, 0, r.out); assert.match(r.out, /test email decides/);
});

test("check-email: a refused send fails with Resend's reason", async () => {
  const s = await serve((c) => c.url === "/domains" ? { status: 403, json: {} } : c.url === "/emails" ? { status: 403, json: { message: "The mail.cspm.example.test domain is not verified." } } : undefined);
  const r = await run("check-email.mjs", ["me@example.com"], { RESEND_API_BASE: s.url, RESEND_API_KEY: KEY, MAIL_FROM: FROM }); s.close();
  assert.equal(r.code, 1); assert.match(r.out, /test email refused \(HTTP 403: The mail\.cspm\.example\.test domain is not verified\./);
});
