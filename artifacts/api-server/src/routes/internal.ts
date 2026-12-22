import { Router, type IRouter } from "express";
import { config, type PlanId } from "../config";
import { bad, HttpError, notFound } from "../lib/errors";
import { applyCorePlan, validPlan, verifyCoreSignature } from "../services/core-plans";

/**
 * POST /internal/org-plan: NEXORA Core tells CSPM the plan a NEXORA organization has (services/core-plans.ts).
 * Signed by Core, not a user session. 404 until NEXORA_SYNC_SECRET is set. Idempotent, so Core can resend.
 */
const router: IRouter = Router();
router.post("/internal/org-plan", async (req, res) => {
  const secret = config.nexoraSyncSecret;
  if (!secret) throw notFound("Unknown endpoint");
  const raw = req.rawBody;
  if (!raw || raw.length > 1024 || !verifyCoreSignature(secret, req.header("x-nexora-timestamp"), req.header("x-nexora-signature"), raw))
    throw new HttpError(401, "bad_signature", "Invalid signature");
  const b = req.body ?? {};
  const comp = b.complimentary ?? false;
  if (!validPlan(b.clerk_org_id, b.plan_id, b.as_of, b.current_period_end, comp)) throw bad("Invalid payload", "invalid_payload");
  const status = await req.db.tx((q) => applyCorePlan(q, b.clerk_org_id, b.plan_id as PlanId, { asOf: b.as_of ?? null, currentPeriodEnd: b.current_period_end ?? null, complimentary: comp }));
  res.json({ status });
});
export default router;
