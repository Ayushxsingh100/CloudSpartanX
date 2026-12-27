-- One uploaded run per row. A person sees only their own rows. Rows are never changed.
create table public.runs (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null default auth.uid() references auth.users (id) on delete cascade,
  created_at timestamptz not null default now(),
  run jsonb not null,
  constraint run_schema check (run ->> 'schema' is not distinct from 'cloudspartanx-run-1'),
  constraint run_size check (octet_length(run::text) <= 500000)
);

create index runs_owner_created on public.runs (owner, created_at desc);

alter table public.runs enable row level security;

revoke all on public.runs from anon, authenticated;
grant select, delete on public.runs to authenticated;
grant insert (run) on public.runs to authenticated;

create policy "read own runs" on public.runs
  for select to authenticated using ((select auth.uid()) = owner);
create policy "add own runs" on public.runs
  for insert to authenticated with check ((select auth.uid()) = owner);
create policy "delete own runs" on public.runs
  for delete to authenticated using ((select auth.uid()) = owner);
