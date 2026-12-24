import assert from "node:assert/strict";

/** A browser's cookies after this response: a cleared cookie is dropped, the others stay. */
export function mergeCookies(jar: string, res: Response): string {
  const m = new Map(jar.split("; ").filter(Boolean).map((c) => [c.split("=")[0]!, c]));
  for (const c of res.headers.getSetCookie()) {
    const pair = c.split(";")[0]!;
    const [name, value] = pair.split("=");
    if (value) m.set(name!, pair); else m.delete(name!);
  }
  return [...m.values()].join("; ");
}

/** Signs in through NEXORA the way a browser does: start here, come back with a token that carries the same state. */
export async function viaSso<R extends { status: number; text: string; headers: Headers }>(c: { get(p: string): Promise<R> }, token: (state: string) => string): Promise<R> {
  const start = await c.get("/auth/sso");
  assert.equal(start.status, 302, start.text);
  const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
  return c.get(`/auth/sso?token=${token(state)}&state=${state}`);
}
