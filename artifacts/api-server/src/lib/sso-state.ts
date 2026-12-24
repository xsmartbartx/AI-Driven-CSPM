import { timingSafeEqual } from "node:crypto";
import type { Request, Response } from "express";
import { config } from "../config";
import { randomToken, sha256 } from "./crypto";

/**
 * NEXORA sign-in completes only in the browser that started it. Starting puts a random `state` in a short-lived
 * cookie and sends it to NEXORA, which signs it into the token and returns it in the address; both must match the cookie.
 */
// __Host- (HTTPS only): the browser accepts the cookie from this exact host alone
const NAME = config.prod ? "__Host-cspm_sso_state" : "cspm_sso_state";
const OPTIONS = { httpOnly: true, sameSite: "lax", secure: config.prod, path: "/" } as const;

export function startNexoraSignIn(res: Response) {
  const state = randomToken(32);
  res.cookie(NAME, state, { ...OPTIONS, maxAge: 10 * 60_000 });
  const to = new URL(config.nexoraSignInUrl); // from our own configuration, never from the request
  to.searchParams.set("state", state);
  res.setHeader("Cache-Control", "no-store");
  res.redirect(302, to.toString());
}

/** The state this browser started with, or "". It counts once: the cookie is cleared whatever happens next. */
export function takeState(req: Request, res: Response): string {
  res.clearCookie(NAME, OPTIONS);
  return (req.headers.cookie ?? "").split(/;\s*/).map((c) => c.split("=")).find(([k]) => k === NAME)?.[1] ?? "";
}

export const sameState = (a: unknown, b: string): boolean =>
  typeof a === "string" && b !== "" && timingSafeEqual(Buffer.from(sha256(a)), Buffer.from(sha256(b)));
