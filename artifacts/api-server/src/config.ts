import { randomBytes } from "node:crypto";

const prod = process.env["NODE_ENV"] === "production";
const secret = (k: string) => {
  const v = process.env[k];
  if (v) return v;
  if (prod) throw new Error(`${k} is required in production`);
  return randomBytes(32).toString("hex"); // dev: sessions reset on restart
};

/**
 * Plans are sold in the NEXORA Console only (NEXORA ADR-0021): NEXORA Core owns the subscription and tells CSPM the
 * plan (services/core-plans.ts). Ids, prices and scan limits match the `cspm` catalog in NEXORA's packages/billing.
 */
export const PLANS = {
  free: { label: "Free", scans: 10, ai: 10, priceCents: 0 },
  starter: { label: "Starter", scans: 75, ai: 100, priceCents: 1900 },
  pro: { label: "Pro", scans: 750, ai: 1000, priceCents: 4900 },
  business: { label: "Business", scans: 3500, ai: 5000, priceCents: 14900 },
  scale: { label: "Scale", scans: 20000, ai: 25000, priceCents: 39900 },
} as const;
export type PlanId = keyof typeof PLANS;

/**
 * The background tick runs scheduled AWS scans (only when the AWS connector is configured: runDueScans does nothing
 * otherwise), expires rule suppressions and sends the daily summary and weekly report. The last three do not depend on
 * AWS, so the tick runs whenever it is not switched off with SCHEDULER=0.
 */
export const schedulerEnabled = (env: Record<string, string | undefined>): boolean => env["SCHEDULER"] !== "0";

export const config = {
  prod,
  port: Number(process.env["PORT"] ?? 8080),
  databaseUrl: process.env["DATABASE_URL"],
  dataDir: process.env["DATA_DIR"] ?? ".data/pglite",
  jwtSecret: secret("JWT_SECRET"),
  ssoSecret: process.env["SSO_SECRET"] ?? "", // empty disables SSO
  /** The platform owner's NEXORA account user id(s), comma-separated (the same value as the NEXORA console). Only a user
   * signed in through NEXORA with one of these ids reaches the cross-organization owner view; empty = nobody. */
  ownerUserIds: (process.env["NEXORA_OWNER_USER_IDS"] ?? "").split(",").map((s) => s.trim()).filter(Boolean),
  /** exact browser origins allowed to call the API with credentials */
  origins: (process.env["APP_ORIGINS"] ?? (prod ? "" : "http://localhost:5173,http://localhost:5174")).split(",").map((s) => s.trim()).filter(Boolean),
  appUrl: process.env["APP_URL"] ?? "http://localhost:5174",
  trustProxy: process.env["TRUST_PROXY"] === "1",
  /** Shared with NEXORA Core's CSPM_SYNC_SECRET: signs Core's plan pushes and CSPM's hourly pull. Empty = plans are not synced:
   * every organization keeps the plan it has, and a new one starts on Free. */
  nexoraSyncSecret: process.env["NEXORA_SYNC_SECRET"] ?? "",
  nexoraApiUrl: process.env["NEXORA_API_URL"] ?? "https://api.onenexora.com",
  /** Where a NEXORA sign-in starts: the account app's page for CSPM. */
  nexoraSignInUrl: process.env["NEXORA_SIGN_IN_URL"] || "https://account.onenexora.com/sso/cspm",
  /** Where plans are bought and managed. */
  nexoraConsoleUrl: process.env["NEXORA_CONSOLE_URL"] ?? "https://console.onenexora.com",
  corePlanSyncMinutes: Math.min(1440, Math.max(5, Number(process.env["CORE_PLAN_SYNC_MINUTES"] ?? 60) || 60)), // at least once a day
  /** Resend (https://resend.com). Without a key: dev logs emails to the console, production sends nothing. */
  /** Database-level tenant isolation (row level security). On unless RLS_ENFORCE=0. */
  rls: process.env["RLS_ENFORCE"] !== "0",
  /** Each in-flight authenticated request holds one connection (released when the response closes). */
  poolMax: Math.max(2, Number(process.env["DB_POOL_MAX"] ?? 10) || 10),
  /** NEXORA's own AWS account id (12 digits). Set it to enable AWS connections; the process also needs AWS credentials that may call sts:AssumeRole. */
  awsAccountId: process.env["CSPM_AWS_ACCOUNT_ID"] ?? "",
  /** Automatic scans of connected AWS accounts. On whenever the AWS connector is enabled, unless SCHEDULER=0 (e.g. on extra instances). */
  scheduler: schedulerEnabled(process.env),
  schedulerTickSeconds: Math.max(10, Number(process.env["SCHEDULER_TICK_SECONDS"] ?? 60) || 60),
  resendKey: process.env["RESEND_API_KEY"] ?? "",
  mailFrom: process.env["MAIL_FROM"] ?? "NEXORA CSPM <no-reply@cspm.onenexora.com>",
  anthropicKey: process.env["ANTHROPIC_API_KEY"] ?? "",
  anthropicModel: process.env["ANTHROPIC_MODEL"] ?? "claude-haiku-5-5",
};
if (prod && config.resendKey && !process.env["MAIL_FROM"]) throw new Error("MAIL_FROM is required in production when RESEND_API_KEY is set");
if (config.awsAccountId && !/^\d{12}$/.test(config.awsAccountId)) throw new Error("CSPM_AWS_ACCOUNT_ID must be a 12-digit AWS account id");
if (prod && config.ssoSecret && config.ssoSecret.length < 32) throw new Error("SSO_SECRET must be at least 32 characters");
if (prod && config.origins.length === 0) throw new Error("APP_ORIGINS is required in production");
