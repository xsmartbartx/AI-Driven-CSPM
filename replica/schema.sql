-- GENERATED from lib/db/migrations by gen-schema.mjs. The current schema, for reading. Change schema by adding a migration.

-- ===== 0001_init =====
-- NEXORA CSPM schema. Postgres 15+. Times are timestamptz (UTC). Every tenant table has org_id.

create table organizations (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  nexora_org_id text unique,
  plan text not null default 'free' check (plan in ('free','starter','team','enterprise')),
  stripe_customer_id text unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table users (
  id uuid primary key default gen_random_uuid(),
  email text not null unique,
  name text,
  nexora_user_id text unique,
  password_hash text,                       -- null when SSO only
  token_version int not null default 0,     -- bump to sign out everywhere
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table members (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations(id) on delete cascade,
  user_id uuid not null references users(id) on delete cascade,
  role text not null default 'viewer' check (role in ('owner','admin','analyst','viewer')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (org_id, user_id)
);
create index on members (user_id);

create table cloud_accounts (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations(id) on delete cascade,
  provider text not null check (provider in ('aws','azure','gcp','k8s')),
  external_id text not null,                -- AWS account id etc
  role_arn text,
  sts_external_id text,                     -- random per account, for confused-deputy protection
  status text not null default 'pending' check (status in ('pending','connected','error')),
  last_sync_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (org_id, provider, external_id)
);

create table scans (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations(id) on delete cascade,
  created_by uuid references users(id) on delete set null,
  source text not null check (source in ('paste','account')),
  account_id uuid references cloud_accounts(id) on delete set null,
  status text not null default 'completed' check (status in ('running','completed','failed')),
  resource_count int not null default 0,
  finding_count int not null default 0,
  score int check (score between 0 and 100),
  counts jsonb not null default '{}',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index on scans (org_id, created_at desc);

create table assets (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations(id) on delete cascade,
  account_id uuid references cloud_accounts(id) on delete set null,
  provider text not null default 'aws',
  type text not null,
  name text not null,
  environment text not null default 'production' check (environment in ('production','staging','development')),
  criticality int not null default 5 check (criticality between 1 and 10),
  owner text,
  raw jsonb not null default '{}',
  last_seen_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (org_id, provider, type, name)
);
create index on assets (org_id, type);
create index on assets (account_id);

create table findings (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations(id) on delete cascade,
  scan_id uuid not null references scans(id) on delete cascade,
  asset_id uuid not null references assets(id) on delete cascade,
  rule_id text not null,
  title text not null,
  severity text not null check (severity in ('critical','high','medium','low')),
  risk_score int not null check (risk_score between 0 and 100),
  status text not null default 'open' check (status in ('open','fixed','accepted','false_positive')),
  status_reason text,
  accepted_until timestamptz,
  evidence jsonb not null default '{}',
  remediation text not null,
  frameworks text[] not null default '{}',
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  -- one live finding per rule per asset: rescans update, never duplicate
  unique (org_id, asset_id, rule_id),
  check (status <> 'accepted' or (status_reason is not null and accepted_until is not null))
);
create index on findings (org_id, status, risk_score desc);
create index on findings (scan_id);
create index on findings (asset_id);

create table risk_snapshots (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations(id) on delete cascade,
  day date not null,
  score int not null check (score between 0 and 100),
  critical int not null default 0, high int not null default 0,
  medium int not null default 0, low int not null default 0,
  created_at timestamptz not null default now(),
  unique (org_id, day)
);

create table ai_briefs (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations(id) on delete cascade,
  finding_id uuid references findings(id) on delete cascade,
  kind text not null check (kind in ('finding','daily')),
  content text not null,
  model text not null,
  created_at timestamptz not null default now()
);
create index on ai_briefs (org_id, finding_id);

create table usage_events (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations(id) on delete cascade,
  kind text not null check (kind in ('scan','ai')),
  period text not null,                     -- 'YYYY-MM'
  created_at timestamptz not null default now()
);
create index on usage_events (org_id, kind, period);

create table audit_events (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations(id) on delete cascade,
  actor_id uuid references users(id) on delete set null,
  action text not null,
  target text,
  ip text,
  created_at timestamptz not null default now()
);
create index on audit_events (org_id, created_at desc);

create table api_keys (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations(id) on delete cascade,
  name text not null,
  key_hash text not null unique,            -- sha256; plaintext shown once
  prefix text not null,
  last_used_at timestamptz,
  created_at timestamptz not null default now()
);

create table invites (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations(id) on delete cascade,
  email text not null,
  role text not null check (role in ('admin','analyst','viewer')),
  token_hash text not null unique,
  expires_at timestamptz not null,
  accepted_at timestamptz,
  created_at timestamptz not null default now()
);

create table sso_tokens (
  jti text primary key,                     -- one-time use of Nexora handoff tokens
  expires_at timestamptz not null
);

create table billing_state (
  customer text primary key,                -- Stripe customer id
  plan text not null check (plan in ('free','starter','team','enterprise')),
  event_at timestamptz not null             -- time of the newest Stripe event applied; older events are ignored
);

create table stripe_events (
  id text primary key,                      -- idempotency: webhooks arrive twice
  received_at timestamptz not null default now()
);

-- Defense in depth: RLS keyed on a per-transaction setting. The API ALSO scopes every query by org_id.
-- Pattern for each tenant table:  alter table X enable row level security;
--   create policy tenant on X using (org_id = current_setting('app.org_id', true)::uuid);

-- ===== 0002_email =====
-- Email confirmation and password reset. Idempotent: databases created before migrations existed may already have parts of it.
alter table users add column if not exists email_verified_at timestamptz;

create table if not exists email_tokens (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(id) on delete cascade,
  kind text not null check (kind in ('reset','verify')),
  token_hash text not null unique,          -- sha256; the token itself exists only in the email
  expires_at timestamptz not null,
  used_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists email_tokens_user_id_kind_idx on email_tokens (user_id, kind);

-- ===== 0003_rls =====
-- Row level security as defense in depth. The API already scopes every query by org_id; this makes Postgres refuse
-- cross-tenant access even when a query forgets to.
--
-- Model: authenticated requests run as the restricted role cspm_app (SET ROLE) with app.org_id set to the caller's
-- organization. Policies compare org_id to that setting; with no setting they match nothing (fail closed).
-- Sign-up, login, SSO, invite acceptance and Stripe webhooks keep using the connection's own role, the table owner,
-- which is not subject to these policies (no FORCE ROW LEVEL SECURITY, on purpose).

-- Creating and granting the role can be refused on managed databases or shared clusters (no CREATEROLE, or the role
-- already exists and belongs to someone else). Do not fail the migration for that: the API checks at startup that it
-- can really SET ROLE cspm_app and refuses to run, with instructions, if it cannot.
do $$ begin
  begin
    if not exists (select 1 from pg_roles where rolname = 'cspm_app') then
      create role cspm_app nologin;
    end if;
  exception when insufficient_privilege then
    raise notice 'could not create role cspm_app: %. Ask an administrator to create it (NOLOGIN) and grant it to this database user.', sqlerrm;
  end;
  begin
    execute 'grant cspm_app to ' || quote_ident(current_user);   -- lets the app's own role SET ROLE cspm_app
  exception when insufficient_privilege then
    raise notice 'could not grant cspm_app to %: %', current_user, sqlerrm;
  end;
end $$;

create or replace function app_org() returns uuid language sql stable as
$$ select nullif(current_setting('app.org_id', true), '')::uuid $$;

grant usage on schema public to cspm_app;
grant execute on function app_org() to cspm_app;

-- tenant tables: full access to the caller's own rows only
grant select, insert, update, delete on
  members, cloud_accounts, scans, assets, findings, risk_snapshots, ai_briefs, usage_events, audit_events, api_keys, invites
  to cspm_app;

do $$ declare t text; begin
  foreach t in array array['members','cloud_accounts','scans','assets','findings','risk_snapshots','ai_briefs','usage_events','audit_events','api_keys','invites'] loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists tenant_isolation on %I', t);
    execute format('create policy tenant_isolation on %I to cspm_app using (org_id = app_org()) with check (org_id = app_org())', t);
  end loop;
end $$;

-- organizations: read the own row; the only writable column is updated_at, which is what SELECT ... FOR UPDATE needs.
-- Plan, Stripe ids and name cannot be changed from a tenant request, even by a buggy or injected query.
alter table organizations enable row level security;
drop policy if exists tenant_isolation on organizations;
create policy tenant_isolation on organizations to cspm_app using (id = app_org()) with check (id = app_org());
grant select on organizations to cspm_app;
grant update (updated_at) on organizations to cspm_app;

-- users: read-only, and only people who belong to the caller's organization or appear in its history (scan authors, audit actors)
alter table users enable row level security;
drop policy if exists tenant_read on users;
create policy tenant_read on users for select to cspm_app using (
  exists (select 1 from members m where m.user_id = users.id and m.org_id = app_org())
  or exists (select 1 from scans s where s.created_by = users.id and s.org_id = app_org())
  or exists (select 1 from audit_events a where a.actor_id = users.id and a.org_id = app_org())
);
grant select (id, email, name, created_at) on users to cspm_app;   -- never password_hash, token_version or SSO ids

-- email_tokens, sso_tokens, stripe_events, billing_state, schema_migrations: no grants. Tenant requests cannot touch them.

-- ===== 0004_cloud_accounts =====
-- AWS account connections: one row per (account, region). The customer creates a read-only IAM role in their account
-- that trusts our AWS account with a per-connection ExternalId; we only ever hold short-lived assumed credentials.
alter table cloud_accounts add column if not exists region text not null default 'us-east-1';
alter table cloud_accounts add column if not exists last_error text;       -- short, safe code + sentence, never a raw AWS message
alter table cloud_accounts add column if not exists verified_at timestamptz;
alter table cloud_accounts add column if not exists last_scan_id uuid references scans(id) on delete set null;

-- the same account can be connected once per region
alter table cloud_accounts drop constraint if exists cloud_accounts_org_id_provider_external_id_key;
create unique index if not exists cloud_accounts_org_provider_account_region_idx on cloud_accounts (org_id, provider, external_id, region);

-- ===== 0005_scheduled_scans =====
-- Automatic rescans of connected AWS accounts.
-- schedule: off | daily | weekly. next_run_at is when the scheduler should pick the account up next.
-- scan_started_at is a lease: it is set while a scan of the account runs (manual or scheduled), on any instance, and
-- a lease older than 20 minutes is treated as abandoned (the process died), so two scans of one account never overlap.
alter table cloud_accounts add column if not exists schedule text not null default 'off' check (schedule in ('off','daily','weekly'));
alter table cloud_accounts add column if not exists next_run_at timestamptz;
alter table cloud_accounts add column if not exists failure_count int not null default 0;     -- consecutive scheduled failures
alter table cloud_accounts add column if not exists last_scheduled_at timestamptz;             -- last successful scheduled scan
alter table cloud_accounts add column if not exists scan_started_at timestamptz;
create index if not exists cloud_accounts_due_idx on cloud_accounts (next_run_at) where schedule <> 'off';

-- ===== 0006_asset_last_scan =====
-- Which scan last saw an asset. Attack paths are built only from what the latest scan of an account actually found, so a
-- resource that disappeared (or could not be read this time) stops appearing in paths at once, without any time window.
alter table assets add column if not exists last_scan_id uuid references scans(id) on delete set null;
create index if not exists assets_last_scan_idx on assets (last_scan_id);

-- ===== 0007_api_key_scope =====
-- API keys get an access level and an optional expiry. Existing keys keep what they always had (analyst: run scans and
-- read findings) and never expire; new keys can be read-only and time-limited.
alter table api_keys add column if not exists role text not null default 'analyst';
alter table api_keys add column if not exists expires_at timestamptz;
do $$ begin
  alter table api_keys add constraint api_keys_role_check check (role in ('viewer', 'analyst'));
exception when duplicate_object then null;
end $$;

-- ===== 0008_notifications =====
-- Per-organization alert settings: email to owners and admins, and/or a Slack incoming webhook, when a scan finds new
-- findings at or above a severity. The webhook URL is a secret: it is stored here (row level security applies) and is
-- never returned by the API.
create table if not exists notification_settings (
  org_id uuid primary key references organizations(id) on delete cascade,
  email_enabled boolean not null default false,
  min_severity text not null default 'high' check (min_severity in ('critical', 'high')),
  slack_webhook text,
  last_sent_at timestamptz,
  last_error text,
  updated_at timestamptz not null default now()
);
grant select, insert, update, delete on notification_settings to cspm_app;
alter table notification_settings enable row level security;
drop policy if exists tenant_isolation on notification_settings;
create policy tenant_isolation on notification_settings to cspm_app using (org_id = app_org()) with check (org_id = app_org());

-- ===== 0009_suppressions =====
-- Rule suppressions: an admin turns a rule off for one asset, for one environment, or everywhere (optionally until a date).
-- Matching findings are stored as false_positive with suppression_id set, so they stop counting toward the score, the
-- compliance view and alerts, and come back by themselves when the suppression is removed or expires.
create table if not exists suppressions (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references organizations(id) on delete cascade,
  rule_id text not null,
  asset_id uuid references assets(id) on delete cascade,
  environment text check (environment in ('production', 'staging', 'development')),
  reason text not null,
  expires_at timestamptz,
  created_by uuid references users(id) on delete set null,
  created_at timestamptz not null default now(),
  check (asset_id is null or environment is null)
);
create index if not exists suppressions_org_idx on suppressions (org_id);
alter table findings add column if not exists suppression_id uuid references suppressions(id) on delete set null;
-- set when someone reopens a suppressed finding by hand: that finding is left alone by suppressions until it is fixed
alter table findings add column if not exists suppress_exempt boolean not null default false;
grant select, insert, update, delete on suppressions to cspm_app;
alter table suppressions enable row level security;
drop policy if exists tenant_isolation on suppressions;
create policy tenant_isolation on suppressions to cspm_app using (org_id = app_org()) with check (org_id = app_org());

-- ===== 0010_daily_digest =====
-- Optional daily summary email to owners and admins, alongside the per-scan alerts.
alter table notification_settings add column if not exists daily_digest boolean not null default false;
alter table notification_settings add column if not exists last_digest_at timestamptz;

-- ===== 0011_weekly_report =====
-- Optional weekly report email (Mondays), next to the per-scan alerts and the daily summary.
alter table notification_settings add column if not exists weekly_report boolean not null default false;
alter table notification_settings add column if not exists last_weekly_at timestamptz;

-- ===== 0012_owner_audit =====
-- Every read the platform owner makes in the cross-organization owner view (/api/owner). Written and read only through
-- the connection's own role: cspm_app gets no grant, so a tenant-scoped request cannot see or write it.
-- org_id has no foreign key so the trail outlives a deleted organization.
create table if not exists owner_audit_events (
  id uuid primary key default gen_random_uuid(),
  user_id uuid,
  nexora_user_id text not null,
  action text not null,
  subject text,
  org_id uuid,
  occurred_at timestamptz not null default now()
);
create index if not exists owner_audit_events_time_idx on owner_audit_events (occurred_at desc);
create index if not exists owner_audit_events_org_idx on owner_audit_events (org_id);
alter table owner_audit_events enable row level security;

-- ===== 0013_core_plans =====
-- Billing moved to NEXORA Core (NEXORA ADR-0021): plans are bought in the NEXORA Console and Core tells CSPM the plan
-- of each NEXORA organization. Plan ids follow Core's cspm catalog: free, starter, pro, business, scale.
-- The legacy billing_state and stripe_events tables and organizations.stripe_customer_id are left in place, unwritten.
alter table organizations drop constraint if exists organizations_plan_check;
update organizations set plan = 'pro' where plan = 'team';
update organizations set plan = 'scale' where plan = 'enterprise';
alter table organizations add constraint organizations_plan_check check (plan in ('free','starter','pro','business','scale'));

-- The plan Core gave a NEXORA organization, keyed by its id, so a plan bought before the organization first signs in
-- to CSPM applies when it does. No grants: tenant requests cannot read or change it.
create table if not exists core_plans (
  nexora_org_id text primary key,
  plan text not null check (plan in ('free','starter','pro','business','scale')),
  as_of bigint,                             -- Core's clock (unix seconds); an older update is ignored
  current_period_end timestamptz,
  complimentary boolean not null default false,
  updated_at timestamptz not null default now()
);
