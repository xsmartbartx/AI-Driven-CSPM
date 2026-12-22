import { Router } from "express";
import { z } from "zod";
import { config, PLANS } from "../config";
import { bad, conflict, forbidden, HttpError, notFound } from "../lib/errors";
import { randomToken, sha256, verifyHmacHex } from "../lib/crypto";
import { parse, requireRole, uuidParam } from "../lib/http";
import { ROLE_RANK, type Role } from "../lib/context";
import { audit } from "../lib/audit";
import { usageOf } from "../services/scans";
import { inviteEmail } from "../services/mail-templates";

const r = Router();
const role = z.enum(["admin", "analyst", "viewer"]);

r.get("/team", requireRole("admin"), async (req, res) => {
  const o = req.auth!.orgId;
  const m = await req.db.query(`select m.id, m.role, m.created_at as "createdAt", u.email, u.name from members m join users u on u.id = m.user_id where m.org_id = $1 order by m.created_at`, [o]);
  const i = await req.db.query(`select id, email, role, expires_at as "expiresAt" from invites where org_id = $1 and accepted_at is null and expires_at > now() order by created_at desc`, [o]);
  res.json({ members: m.rows, invites: i.rows });
});

r.post("/team/invite", requireRole("admin"), async (req, res) => {
  const b = parse(z.object({ email: z.string().trim().toLowerCase().email().max(254), role }), req.body);
  const o = req.auth!.orgId;
  const dup = await req.db.query("select 1 from members m join users u on u.id = m.user_id where m.org_id = $1 and u.email = $2", [o, b.email]);
  if (dup.rows.length) throw conflict("This person is already a member", "already_member");
  const token = randomToken(24);
  await req.db.query("insert into invites (org_id, email, role, token_hash, expires_at) values ($1,$2,$3,$4, now() + interval '7 days')", [o, b.email, b.role, sha256(token)]);
  await audit(req, "team.invite", b.email);
  const org = (await req.db.query("select name from organizations where id = $1", [o])).rows[0];
  const emailed = await req.mailer.send(inviteEmail(b.email, token, org.name, b.role, req.auth!.email));
  // the link is still returned once so the inviter can copy it if the email does not arrive
  res.status(201).json({ link: `${config.appUrl}/invite/${token}`, email: b.email, role: b.role, emailed });
});

r.patch("/team/:id", requireRole("admin"), async (req, res) => {
  const id = uuidParam(req.params["id"]);
  const b = parse(z.object({ role: z.enum(["owner", "admin", "analyst", "viewer"]) }), req.body);
  const orgId = req.auth!.orgId;
  // lock the org row so two concurrent requests cannot each see "two owners" and both remove one
  await req.db.tx(async (q) => {
    await q.query("select 1 from organizations where id = $1 for update", [orgId]);
    const target = (await q.query("select role from members where id = $1 and org_id = $2", [id, orgId])).rows[0];
    if (!target) throw notFound("Member not found");
    if ((b.role === "owner" || target.role === "owner") && req.auth!.role !== "owner") throw forbidden("Only an owner can change owners");
    if (target.role === "owner" && b.role !== "owner") {
      const n = (await q.query("select count(*)::int as n from members where org_id = $1 and role = 'owner'", [orgId])).rows[0].n;
      if (n <= 1) throw bad("An organization needs at least one owner", "last_owner");
    }
    await q.query("update members set role = $3, updated_at = now() where id = $1 and org_id = $2", [id, orgId, b.role]);
  });
  await audit(req, "team.role_changed", `${id}:${b.role}`);
  res.json({ ok: true });
});

r.delete("/team/:id", requireRole("admin"), async (req, res) => {
  const id = uuidParam(req.params["id"]);
  const orgId = req.auth!.orgId;
  await req.db.tx(async (q) => {
    await q.query("select 1 from organizations where id = $1 for update", [orgId]);
    const target = (await q.query("select role from members where id = $1 and org_id = $2", [id, orgId])).rows[0];
    if (!target) throw notFound("Member not found");
    if (target.role === "owner") {
      if (req.auth!.role !== "owner") throw forbidden("Only an owner can remove an owner");
      const n = (await q.query("select count(*)::int as n from members where org_id = $1 and role = 'owner'", [orgId])).rows[0].n;
      if (n <= 1) throw bad("An organization needs at least one owner", "last_owner");
    }
    await q.query("delete from members where id = $1 and org_id = $2", [id, orgId]);
  });
  await audit(req, "team.removed", id);
  res.json({ ok: true });
});

r.delete("/team/invites/:id", requireRole("admin"), async (req, res) => {
  await req.db.query("delete from invites where id = $1 and org_id = $2", [uuidParam(req.params["id"]), req.auth!.orgId]);
  res.json({ ok: true });
});

r.get("/audit", requireRole("admin"), async (req, res) => {
  const page = Math.max(1, Number(req.query["page"]) || 1);
  const { rows } = await req.db.query(
    `select e.id, e.action, e.target, e.ip, e.created_at as "createdAt", u.email as actor from audit_events e left join users u on u.id = e.actor_id
     where e.org_id = $1 order by e.created_at desc limit 50 offset $2`, [req.auth!.orgId, (page - 1) * 50]);
  res.json({ items: rows, page });
});

r.get("/api-keys", requireRole("admin"), async (req, res) => {
  const { rows } = await req.db.query(`select id, name, prefix, role, expires_at as "expiresAt", last_used_at as "lastUsedAt", created_at as "createdAt" from api_keys where org_id = $1 order by created_at desc`, [req.auth!.orgId]);
  res.json({ items: rows });
});
r.post("/api-keys", requireRole("admin"), async (req, res) => {
  const b = parse(z.object({
    name: z.string().trim().min(1).max(60),
    access: z.enum(["read", "scan"]).default("scan"),           // read = viewer (findings, assets, paths); scan = analyst (also runs scans)
    expiresInDays: z.number().int().min(1).max(365).nullable().default(null),
  }), req.body);
  const n = (await req.db.query("select count(*)::int as n from api_keys where org_id = $1", [req.auth!.orgId])).rows[0].n;
  if (n >= 10) throw bad("At most 10 API keys per organization", "too_many_keys");
  const key = `cspm_${randomToken(32)}`;
  const { rows } = await req.db.query("insert into api_keys (org_id, name, key_hash, prefix, role, expires_at) values ($1,$2,$3,$4,$5, case when $6::int is null then null else now() + make_interval(days => $6::int) end) returning id, expires_at as \"expiresAt\"", [req.auth!.orgId, b.name, sha256(key), key.slice(0, 10), b.access === "read" ? "viewer" : "analyst", b.expiresInDays]);
  await audit(req, "apikey.created", `${b.name} (${b.access}${b.expiresInDays ? `, ${b.expiresInDays} days` : ""})`);
  res.status(201).json({ id: rows[0].id, key, access: b.access, expiresAt: rows[0].expiresAt }); // shown once
});
r.delete("/api-keys/:id", requireRole("admin"), async (req, res) => {
  await req.db.query("delete from api_keys where id = $1 and org_id = $2", [uuidParam(req.params["id"]), req.auth!.orgId]);
  await audit(req, "apikey.revoked", String(req.params["id"]));
  res.json({ ok: true });
});

r.get("/usage", requireRole("viewer"), async (req, res) => {
  const org = await req.db.query("select nexora_org_id is not null as linked from organizations where id = $1", [req.auth!.orgId]);
  res.json({
    ...(await usageOf(req.db, req.auth!.orgId)),
    plans: Object.entries(PLANS).map(([id, p]) => ({ id, ...p })),
    manageUrl: `${config.nexoraConsoleUrl.replace(/\/$/, "")}/billing`, // plans are bought in the NEXORA Console
    nexoraLinked: org.rows[0]?.linked ?? false, // false: created with a CSPM password, so a plan bought there does not reach it
  });
});

export const _roles: Role[] = (Object.keys(ROLE_RANK) as Role[]);
export default r;
