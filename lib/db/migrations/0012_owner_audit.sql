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
