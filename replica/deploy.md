# Deploy checklist: NEXORA CSPM

Status 2026-10-14: **ready to deploy to staging, not ready for public launch.** Nothing was deployed, bought, registered or paid for. No accounts were created and no live keys were used. Everything below marked "you" needs your accounts.

## Preflight (run today)
| check | result |
| --- | --- |
| engine unit tests | 9 / 9 pass |
| API tests, embedded Postgres | 27 / 27 pass |
| API tests, **real Postgres 16** (Docker) | 27 / 27 pass, incl. concurrent-quota race |
| Playwright e2e (real Chrome, axe WCAG AA, no console errors, no 5xx) | 33 / 33 pass |
| typecheck (api, app, site, engine) | clean |
| `pnpm audit --prod` | no known vulnerabilities |
| production builds (site 69 KB gzip JS, app 78 KB, API bundle) | pass |
| API production mode (NODE_ENV=production) | refuses to start without JWT_SECRET; HSTS on; cookie HttpOnly+Secure+SameSite=Lax |
| Docker image (`deploy/api.Dockerfile`, 244 MB) run against Postgres | healthz 200, demo scan 200, healthcheck wired |
| brand sweep | clean, after narrowing the avoid list to competitor names (see `replica/brand.json` note) |
| must-haves | 11 of 13 done, 2 partial: plan sync, SSO |
| open S1 bugs | none. Open S2: no email (verification, reset, invites) |
| privacy + terms pages | **drafts live on the site, brackets filled, lawyer review still open** |
| account deletion | works (tested) |
| favicon / titles | own, inline SVG; no OG image yet |

## Blocks launch (public), in order
1. **Email**: code is done (Resend; confirmation, reset, invites). You still need to create the Resend account, verify the sending domain and set `RESEND_API_KEY` + `MAIL_FROM`; steps in `replica/email-setup.md`. Without it, production sends nothing and invites are copy-paste links.
2. **Plans from NEXORA**: the shared sync secret on both sides (steps below).
3. **Nexora SSO handoff**: onenexora.com must mint the token and redirect (below).
4. ~~Postgres RLS~~ **done** (migration 0003). Two things to confirm on your database: the `cspm_app` role can be created, and the API's database user owns the tables. See "Database roles and row level security" below.
5. **Lawyer review** of Privacy and Terms (still open; the bracketed details are filled); add a cookie notice only if you add non-essential cookies or analytics (today there are none, only the session cookie).
6. Rate limiter is per process: fine for one instance, move to Redis before running several.

## Database roles and row level security
Migration `0003_rls` makes Postgres itself refuse cross-tenant access, on top of the `org_id` filters in every query.
- Authenticated requests run as the restricted role **`cspm_app`** (`NOLOGIN`, no superuser, no `BYPASSRLS`) with `app.org_id` set to the caller's organization. It can only read and write its own rows on the 11 tenant tables, read its own `organizations` row (the only writable column is `updated_at`, so a tenant request cannot change a plan or a Stripe id), and read the non-secret columns of `users` for people in its organization. It has **no access** to `email_tokens`, `sso_tokens`, `stripe_events`, `billing_state` or `schema_migrations`.
- Sign-up, login, SSO, invite acceptance and plan updates from NEXORA use the connection's own role, the **table owner**, which is not subject to the policies on purpose.
- **Your `DATABASE_URL` user must own the tables** (it runs the migrations, so it does) and must be allowed to `SET ROLE cspm_app`. Migration 0003 creates the role and grants it to that user. If your provider forbids creating roles, ask an administrator to run `create role cspm_app nologin; grant cspm_app to <app user>;` before the first start. If the role is unusable the API **refuses to start** and says why. `RLS_ENFORCE=0` runs without it and logs a warning; use it only knowingly.
- **Connections:** each in-flight authenticated request holds one pooled connection until its response closes (released early around slow external calls). Size `DB_POOL_MAX` for your concurrency and check Postgres `max_connections`. **A transaction-mode pooler (pgbouncer in transaction mode, the Supabase pooler on port 6543) is not compatible**, because role and org are session settings; use a direct or session-mode connection.

## AWS connector
Off by default. To enable it set `CSPM_AWS_ACCOUNT_ID` and give the API process AWS credentials that may `sts:AssumeRole`; full steps, the security model and a first-run test plan with a sandbox account are in `replica/aws-setup.md`. It has never run against real AWS, so test it with a sandbox account before offering it to customers. The production bundle includes the AWS SDK (about 6 MB).

## Deploying on one Oracle Cloud (OCI) VM
A ready kit (`deploy/oci/`: Dockerfile for x86 and ARM, Caddy with automatic HTTPS, Postgres, backup and restore scripts, a bootstrap script) and a step-by-step guide are in `replica/oci-deploy.md`. It was tested on a laptop only, never on OCI.

## Target layout
| what | host name | served by |
| --- | --- | --- |
| marketing site | `cspm.onenexora.com` | static host: build `artifacts/cspm-site` (`pnpm --filter @workspace/cspm-site build`, publish `dist`) |
| dashboard | `app.cspm.onenexora.com` | static host: `artifacts/cspm-app` `dist` |
| API | `api.cspm.onenexora.com` | container from `deploy/api.Dockerfile` (Fly.io, Render, Cloud Run, ECS, any Docker host), port 8080, health `/api/healthz` |
| database | private | managed Postgres 15+, backups on, a **separate production database** |

Both static sites need SPA fallback and the headers already in `public/_headers` and `public/_redirects` (Cloudflare Pages and Netlify read them as is; on other hosts copy the same rules). The CSP there allows API calls to `https://api.cspm.onenexora.com`; change it if the API host differs.

Cookies: the session cookie is set by the API host and sent from the app host. They share the registrable domain `onenexora.com`, so `SameSite=Lax` works. If you ever put the API on a different domain, sessions break; keep them under onenexora.com.

## DNS (you set these at your DNS provider; exact targets come from the hosts you pick)
| type | name | value |
| --- | --- | --- |
| CNAME | `cspm` | the site host's target (e.g. `<project>.pages.dev`) |
| CNAME | `app.cspm` | the app host's target |
| CNAME or A | `api.cspm` | the API host's target or IP |
| TXT / CNAME / MX | exactly as the Resend dashboard shows for your domain | SPF, DKIM and return-path for the sending domain (see `replica/email-setup.md`) |
| TXT | `_dmarc` | `v=DMARC1; p=none; rua=mailto:<you>@onenexora.com`, tighten to `quarantine` after clean reports |

## Environment (API container; names in `.env.example`, no values were written anywhere)
`NODE_ENV=production`, `RESEND_API_KEY`, `MAIL_FROM`, `DATABASE_URL`, `JWT_SECRET` (32+ random bytes), `APP_ORIGINS=https://cspm.onenexora.com,https://app.cspm.onenexora.com`, `APP_URL=https://app.cspm.onenexora.com`, `TRUST_PROXY=1`, `SSO_SECRET`, `NEXORA_SYNC_SECRET`, optional `ANTHROPIC_API_KEY`. No `STRIPE_*`: CSPM does not talk to Stripe.
Front-end build vars: `VITE_API_URL=https://api.cspm.onenexora.com` (both), `VITE_APP_URL=https://app.cspm.onenexora.com` (site).
**Migrations** (`lib/db/migrations/NNNN_name.sql`) run automatically when the API starts: pending ones are applied in order, each in its own transaction, recorded in `schema_migrations`, with a Postgres advisory lock so several instances starting together take turns. A failed migration rolls back and the API refuses to start (the old version keeps serving if you deploy rolling). A database created before migrations existed is recognised and brought forward. **Take a backup before deploying a release that adds a migration.** To change the schema: add the next numbered file (write it idempotently), run `node lib/db/gen-schema.mjs`, commit the generated files; CI fails if they are stale. Migrations only go forward; to undo one, write a new migration.

## Plans (bought in the NEXORA Console)
1. One secret, `openssl rand -hex 32`: `NEXORA_SYNC_SECRET` here and `CSPM_SYNC_SECRET` in NEXORA's `.env.prod`. There also set `CSPM_SYNC_URL=https://api.cspm.onenexora.com/api/internal/org-plan`; without it a change arrives with the hourly pull.
2. Start the API and look for `plan pull from NEXORA Core` in its log, a few seconds after the start. `plan pull from NEXORA Core failed` gives the reason; plans stay as they are until a pull works.
3. The first pull that works puts every NEXORA organization that Core does not list on Free. An organization created with a CSPM password has no NEXORA id and is not touched.
4. If CSPM had its own Stripe webhook (`/api/billing/webhook`), delete that endpoint in Stripe and the `STRIPE_*` values here: the route is gone.

## Helper scripts and guides (written and tested here; they need your accounts to run)
| item | what | guide |
| --- | --- | --- |
| `deploy/check-email.mjs` | checks your Resend key, domain verification and sends a test email | `replica/email-setup.md` |
| `lib/nexora-sso` | one-file helper for the Nexora console to mint sign-in links | `replica/nexora-sso.md` |

## Nexora SSO handoff (needs a change on onenexora.com)
The console server signs a 2-minute, one-use token and redirects the browser to the URL it prints. Reference implementation: `deploy/make-sso-token.mjs` (HMAC-SHA256, claims sub, email, name, org, orgName, role, jti, state, exp). Rules: sign server-side only, share `SSO_SECRET` with the API only through your secret store, role claim is capped at `admin`, the first user of a new Nexora org becomes the CSPM owner. Add an "Open CSPM" button in the Nexora console that hits that route.

## Watch it (first week)
Not set up (needs your accounts): error tracking (Sentry or host), uptime checks on `https://api.cspm.onenexora.com/api/healthz` and the site, log retention, an alert to your email. Watch: signups, first scan within a day of signup, 402 quota errors, `billing.plan_synced` entries in the audit log, 5xx rate, DB size and connections. Do the core flow on the live site yourself (signup, sample scan, findings, accept a risk, sign out), then on your phone.

## CI
`.github/workflows/ci.yml`: install, schema-generated check, audit, typecheck, unit + API tests (embedded and real Postgres service), builds, Playwright. Never run against production.

## Known gaps to tell users honestly
Paste-config is the supported path; the AWS connector is built but never run on real AWS and off by default; rule set is 9 rules over 4 resource types, compliance mapping is indicative, attack paths and generated fixes are roadmap, no Safari/Firefox testing, no screen-reader pass, no load testing.

## Go / no-go
**Staging: go**, once you pick hosts. **Public launch: no-go** until email, the plan sync, SSO handoff, legal review. Say "go" for each account step you want me to prepare further, and tell me the host you choose so I can write exact deploy commands for it.
