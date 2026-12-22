/**
 * NEXORA Core tells CSPM which plan each NEXORA organization has.
 *
 * Core owns billing for every NEXORA product (checkout, Customer Portal and the Stripe webhook live there; see NEXORA's
 * ADR-0021). Two paths keep CSPM in step, both signed with the shared NEXORA_SYNC_SECRET (Core's CSPM_SYNC_SECRET):
 *
 * - push: Core calls POST /api/internal/org-plan when a subscription changes, signed as
 *   hex(HMAC-SHA256(secret, "<unix-seconds>.<body>")) in X-Nexora-Signature, with X-Nexora-Timestamp.
 * - pull: every CORE_PLAN_SYNC_MINUTES CSPM reads GET /v1/internal/entitlements/cspm, signed over
 *   "<unix-seconds>.GET <path>". An organization Core does not list is on Free. This heals a missed push.
 *
 * Plans are stored per NEXORA organization id in core_plans, so a plan bought before the organization first signs in
 * applies when it does. An update older (as_of) than one already applied is ignored. An organization created with a CSPM
 * password has no NEXORA id: Core does not know it, so neither path changes its plan.
 */
import { createHmac } from "node:crypto";
import type { Db, Queryable } from "@workspace/db";
import { config, PLANS, type PlanId } from "../config";
import { verifyHmacHex } from "../lib/crypto";
import { logger } from "../lib/logger";

export const PULL_PATH = "/v1/internal/entitlements/cspm";
const MAX_SKEW_SECONDS = 300;
const ORG_ID = /^org_[A-Za-z0-9]{10,64}$/;

export function verifyCoreSignature(secret: string, timestamp: string | undefined, signature: string | undefined, raw: Buffer, now = Date.now()): boolean {
  if (!secret || !timestamp || !signature || !/^\d+$/.test(timestamp)) return false;
  if (Math.abs(now / 1000 - Number(timestamp)) > MAX_SKEW_SECONDS) return false;
  return verifyHmacHex(secret, `${timestamp}.${raw.toString("utf8")}`, signature);
}

export const signPull = (secret: string, timestamp: number, path = PULL_PATH) =>
  createHmac("sha256", secret).update(`${timestamp}.GET ${path}`).digest("hex");

const seconds = (v: unknown) => v === null || v === undefined || (Number.isInteger(v) && (v as number) >= 0 && (v as number) < 1e11);

export function validPlan(orgId: unknown, planId: unknown, asOf: unknown, periodEnd: unknown, complimentary: unknown): boolean {
  return typeof orgId === "string" && ORG_ID.test(orgId) && typeof planId === "string" && Object.hasOwn(PLANS, planId)
    && seconds(asOf) && seconds(periodEnd) && typeof complimentary === "boolean";
}

export type ApplyStatus = "applied" | "pending" | "stale";

/**
 * One writer at a time per NEXORA organization, until the transaction ends. Without it a plan stored while the
 * organization's first sign-in is creating it (routes/auth.ts) is missed by both: the sign-in does not see the plan yet
 * and the plan does not see the organization yet.
 */
export const lockNexoraOrg = (q: Queryable, orgId: string) => q.query("select pg_advisory_xact_lock(hashtextextended('nexora_org:' || $1, 0))", [orgId]);

/** Store the plan Core gave `orgId` and apply it to the organization if it exists. */
export async function applyCorePlan(q: Queryable, orgId: string, plan: PlanId, opts: { asOf: number | null; currentPeriodEnd?: number | null; complimentary?: boolean }): Promise<ApplyStatus> {
  await lockNexoraOrg(q, orgId);
  const stored = await q.query(
    `insert into core_plans (nexora_org_id, plan, as_of, current_period_end, complimentary, updated_at)
     values ($1, $2, $3, to_timestamp($4), $5, now())
     on conflict (nexora_org_id) do update set plan = excluded.plan, as_of = greatest(core_plans.as_of, excluded.as_of), -- no as_of keeps the known one
       current_period_end = excluded.current_period_end, complimentary = excluded.complimentary, updated_at = now()
     where core_plans.as_of is null or excluded.as_of is null or core_plans.as_of <= excluded.as_of
     returning nexora_org_id`,
    [orgId, plan, opts.asOf, opts.currentPeriodEnd ?? null, opts.complimentary ?? false]);
  if (!stored.rows[0]) return "stale";
  const org = await q.query("update organizations set plan = $2, updated_at = now() where nexora_org_id = $1 returning id", [orgId, plan]);
  if (!org.rows[0]) return "pending";
  await q.query("insert into audit_events (org_id, action, target) values ($1, 'billing.plan_synced', $2)", [org.rows[0].id, plan]);
  return "applied";
}

/**
 * Apply Core's full list. Every NEXORA organization on a paid plan that Core does not list goes to Free, also one that was
 * paid before Core owned billing and so has no core_plans row. A listed entry CSPM cannot read keeps the plan it has.
 */
export async function applyCorePlanList(q: Queryable, entitlements: Record<string, unknown>[], asOf: number) {
  const counts = { applied: 0, pending: 0, stale: 0, freed: 0, skipped: 0 };
  const listed = new Set<string>();
  await q.query("select pg_advisory_xact_lock(hashtextextended('nexora_org_list', 0))"); // two instances take turns
  for (const e of entitlements) {
    const comp = e["complimentary"] ?? false;
    if (typeof e["org_id"] === "string") listed.add(e["org_id"]);
    if (!validPlan(e["org_id"], e["plan_id"], asOf, e["current_period_end"], comp)) { counts.skipped++; continue; }
    counts[await applyCorePlan(q, e["org_id"] as string, e["plan_id"] as PlanId, { asOf, currentPeriodEnd: (e["current_period_end"] as number | null) ?? null, complimentary: comp as boolean })]++;
  }
  const paid = await q.query<{ nexora_org_id: string }>(
    `select nexora_org_id from core_plans where plan <> 'free'
     union select nexora_org_id from organizations where plan <> 'free' and nexora_org_id is not null
     order by nexora_org_id`);
  for (const { nexora_org_id } of paid.rows)
    if (!listed.has(nexora_org_id) && (await applyCorePlan(q, nexora_org_id, "free", { asOf })) !== "stale") counts.freed++;
  return counts;
}

export class CorePullError extends Error {}

export async function fetchCorePlans(secret: string, apiUrl: string, opts: { now?: number; fetch?: typeof fetch } = {}): Promise<Record<string, unknown>[]> {
  const ts = opts.now ?? Math.floor(Date.now() / 1000);
  let res: Response;
  try {
    res = await (opts.fetch ?? fetch)(`${apiUrl.replace(/\/$/, "")}${PULL_PATH}`, {
      headers: { "x-nexora-timestamp": String(ts), "x-nexora-signature": signPull(secret, ts) },
      redirect: "manual", signal: AbortSignal.timeout(10000),
    });
  } catch { throw new CorePullError("NEXORA Core could not be reached"); }
  if (res.status !== 200) throw new CorePullError(`NEXORA Core answered HTTP ${res.status}`);
  let list: unknown;
  try { list = ((await res.json()) as any)?.entitlements; } catch { throw new CorePullError("NEXORA Core sent an unexpected body"); }
  if (!Array.isArray(list)) throw new CorePullError("NEXORA Core sent an unexpected body");
  return list.filter((e): e is Record<string, unknown> => typeof e === "object" && e !== null);
}

/** One pull. Applies nothing when Core cannot be read: an outage must not drop paid plans to Free. */
export async function syncCorePlans(db: Db, opts: { fetch?: typeof fetch } = {}) {
  if (!config.nexoraSyncSecret) return null;
  const started = Math.floor(Date.now() / 1000);
  let list: Record<string, unknown>[];
  try { list = await fetchCorePlans(config.nexoraSyncSecret, config.nexoraApiUrl, { now: started, fetch: opts.fetch }); }
  catch (e) { logger.warn({ err: (e as Error).message }, "plan pull from NEXORA Core failed"); return null; }
  const counts = await db.tx((q) => applyCorePlanList(q, list, started));
  logger.info(counts, "plan pull from NEXORA Core");
  return counts;
}

export function startCorePlanSync(db: Db, everyMs = config.corePlanSyncMinutes * 60_000): { stop(): void } | null {
  if (!config.nexoraSyncSecret) return null;
  const run = () => void syncCorePlans(db).catch((err) => logger.error({ err }, "plan pull from NEXORA Core crashed"));
  const first = setTimeout(run, 5_000);
  const timer = setInterval(run, everyMs);
  first.unref?.(); timer.unref?.();
  return { stop() { clearTimeout(first); clearInterval(timer); } };
}
