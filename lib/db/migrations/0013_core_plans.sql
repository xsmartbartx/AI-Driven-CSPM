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
