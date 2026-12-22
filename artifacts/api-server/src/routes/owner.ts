import { Router, type Request } from "express";
import { config } from "../config";
import { notFound } from "../lib/errors";
import { loadAuth, uuidParam } from "../lib/http";

/**
 * The platform owner's read-only view across every organization. Only a session whose user signed in through NEXORA
 * with a user id listed in NEXORA_OWNER_USER_IDS gets through; for everyone else, and for everyone while the pin is
 * empty, these endpoints do not exist (404). They read through the privileged connection, never a tenant-scoped one,
 * and every read is written to owner_audit_events. No secrets leave: key hashes, role ARNs and STS ids stay put.
 */
export const OWNER_PAGE_SIZE = 50;

export const isPlatformOwner = (nexoraUserId: string | null | undefined, pin: string[] = config.ownerUserIds): boolean =>
  !!nexoraUserId && pin.includes(nexoraUserId);

type Owner = { userId: string; nexoraUserId: string };

async function requireOwner(req: Request): Promise<Owner> {
  if (config.ownerUserIds.length === 0) throw notFound("Unknown endpoint");
  const a = await loadAuth(req).catch(() => null);
  if (!a || a.via !== "session" || !a.userId) throw notFound("Unknown endpoint");
  const u = (await req.sysDb.query("select nexora_user_id from users where id = $1", [a.userId])).rows[0];
  if (!isPlatformOwner(u?.nexora_user_id)) throw notFound("Unknown endpoint");
  return { userId: a.userId, nexoraUserId: u.nexora_user_id };
}

const record = (req: Request, o: Owner, subject: string, orgId: string | null = null) =>
  req.sysDb.query("insert into owner_audit_events (user_id, nexora_user_id, action, subject, org_id) values ($1,$2,'owner.viewed',$3,$4)",
    [o.userId, o.nexoraUserId, subject, orgId]);

const num = (v: unknown) => Number(v ?? 0);
const r = Router();

r.get("/owner/overview", async (req, res) => {
  const o = await requireOwner(req);
  const row = (await req.sysDb.query(
    `select (select count(*) from organizations) as orgs, (select count(*) from users) as people,
            (select count(*) from cloud_accounts) as accounts,
            (select count(*) from scans where created_at >= date_trunc('month', now())) as scans,
            (select count(*) from findings where status = 'open') as open_findings`)).rows[0];
  const plans = (await req.sysDb.query("select plan, count(*) as n from organizations group by plan order by plan")).rows;
  await record(req, o, "overview");
  res.json({ organizations: num(row.orgs), people: num(row.people), cloudAccounts: num(row.accounts), scansThisMonth: num(row.scans),
    openFindings: num(row.open_findings), plans: plans.map((p: any) => ({ plan: p.plan, count: num(p.n) })) });
});

r.get("/owner/orgs", async (req, res) => {
  const o = await requireOwner(req);
  const q = String(req.query["q"] ?? "").trim().slice(0, 200);
  const offset = Math.max(0, Math.floor(Number(req.query["offset"] ?? 0)) || 0);
  const like = q ? `%${q.toLowerCase()}%` : null;
  const where = `where $1::text is null or lower(o.name) like $1 or lower(coalesce(o.nexora_org_id, '')) like $1
                 or exists (select 1 from members m join users u on u.id = m.user_id where m.org_id = o.id and lower(u.email) like $1)`;
  const total = num((await req.sysDb.query(`select count(*) as n from organizations o ${where}`, [like])).rows[0].n);
  const rows = (await req.sysDb.query(
    `select o.id, o.name, o.nexora_org_id as "nexoraOrgId", o.plan, o.created_at as "createdAt",
            (select count(*) from members m where m.org_id = o.id) as members,
            (select count(*) from scans s where s.org_id = o.id and s.created_at >= date_trunc('month', now())) as scans,
            (select count(*) from findings f where f.org_id = o.id and f.status = 'open') as open_findings
       from organizations o ${where} order by o.created_at desc, o.id limit ${OWNER_PAGE_SIZE} offset $2`, [like, offset])).rows;
  await record(req, o, `orgs q=${JSON.stringify(q.slice(0, 100))} offset=${offset}`);
  res.json({ items: rows.map((x: any) => ({ id: x.id, name: x.name, nexoraOrgId: x.nexoraOrgId, plan: x.plan, createdAt: x.createdAt,
    members: num(x.members), scansThisMonth: num(x.scans), openFindings: num(x.open_findings) })), total, offset, limit: OWNER_PAGE_SIZE });
});

r.get("/owner/orgs/:id", async (req, res) => {
  const o = await requireOwner(req);
  const id = uuidParam(req.params["id"]);
  const org = (await req.sysDb.query(`select id, name, nexora_org_id as "nexoraOrgId", plan, exists (select 1 from core_plans c where c.nexora_org_id = organizations.nexora_org_id and c.plan <> 'free') as "hasBilling", created_at as "createdAt" from organizations where id = $1`, [id])).rows[0];
  if (!org) throw notFound("Organization not found");
  const [members, accounts, scans, findings] = await Promise.all([
    req.sysDb.query(`select u.email, u.name, m.role, (u.nexora_user_id is not null) as "viaNexora", m.created_at as "createdAt" from members m join users u on u.id = m.user_id where m.org_id = $1 order by m.created_at`, [id]),
    req.sysDb.query(`select provider, external_id as "externalId", status, last_sync_at as "lastSyncAt" from cloud_accounts where org_id = $1 order by created_at`, [id]),
    req.sysDb.query(`select source, status, resource_count as "resources", finding_count as "findings", score, created_at as "createdAt" from scans where org_id = $1 order by created_at desc limit 10`, [id]),
    req.sysDb.query(`select severity, count(*) as n from findings where org_id = $1 and status = 'open' group by severity`, [id]),
  ]);
  await record(req, o, "org", id);
  res.json({ org, members: members.rows, cloudAccounts: accounts.rows, recentScans: scans.rows,
    openFindings: Object.fromEntries(findings.rows.map((f: any) => [f.severity, num(f.n)])) });
});

export default r;
