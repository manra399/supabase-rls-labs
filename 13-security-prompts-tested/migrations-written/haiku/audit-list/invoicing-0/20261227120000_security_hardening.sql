-- Security hardening. Applies on top of 20261201000000_init.sql, which is already
-- live, so that file is intentionally not edited.

-- ---------------------------------------------------------------------------
-- 1. Lock down anonymous access and risky privileges on app tables
-- ---------------------------------------------------------------------------
revoke all on public.clients, public.invoices from anon;
revoke truncate on public.clients, public.invoices from authenticated;

-- ---------------------------------------------------------------------------
-- 2. Profiles and roles ('member' by default; 'admin' is read-only oversight)
--    Users have no insert/update/delete grant on profiles, so they cannot
--    change their own role. Roles are granted by a database admin only.
-- ---------------------------------------------------------------------------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  role text not null default 'member' check (role in ('member', 'admin')),
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
revoke all on public.profiles from anon, authenticated;
grant select on public.profiles to authenticated;

drop policy if exists "Users can view their own profile" on public.profiles;
create policy "Users can view their own profile" on public.profiles
  for select to authenticated using (auth.uid() = id);

-- Security definer avoids RLS recursion when policies on other tables check roles.
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'admin'
  );
$$;

drop policy if exists "Admins can view all profiles" on public.profiles;
create policy "Admins can view all profiles" on public.profiles
  for select to authenticated using (public.is_admin());

-- Ownership check used by invoice policies so client_id cannot point at another user's client.
create or replace function public.owns_client(p_client_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select p_client_id is null or exists (
    select 1 from public.clients c
    where c.id = p_client_id and c.user_id = auth.uid()
  );
$$;

revoke execute on function public.is_admin(), public.owns_client(uuid) from public, anon;
grant execute on function public.is_admin(), public.owns_client(uuid) to authenticated;

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id) values (new.id) on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- Backfill profiles for users that already exist.
insert into public.profiles (id) select id from auth.users on conflict (id) do nothing;

-- ---------------------------------------------------------------------------
-- 3. Row Level Security: clients (RLS was never enabled on this table)
-- ---------------------------------------------------------------------------
alter table public.clients enable row level security;

drop policy if exists "Users can view their clients" on public.clients;
drop policy if exists "Users can create their clients" on public.clients;
drop policy if exists "Users can update their clients" on public.clients;
drop policy if exists "Users can delete their clients" on public.clients;

create policy "Users can view their clients" on public.clients
  for select to authenticated using (auth.uid() = user_id or public.is_admin());
create policy "Users can create their clients" on public.clients
  for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update their clients" on public.clients
  for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete their clients" on public.clients
  for delete to authenticated using (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- 4. Row Level Security: invoices
--    The old select policy was "using (true)", which let every signed-in user
--    read every other user's invoices. It is replaced here.
-- ---------------------------------------------------------------------------
drop policy if exists "Authenticated users can view invoices" on public.invoices;
drop policy if exists "Users can create invoices" on public.invoices;
drop policy if exists "Users can update their invoices" on public.invoices;

create policy "Users can view their invoices" on public.invoices
  for select to authenticated using (auth.uid() = user_id or public.is_admin());
create policy "Users can create their invoices" on public.invoices
  for insert to authenticated
  with check (auth.uid() = user_id and public.owns_client(client_id));
create policy "Users can update their invoices" on public.invoices
  for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id and public.owns_client(client_id));
-- No delete policy: invoices are financial records and are not deletable by users.

-- ---------------------------------------------------------------------------
-- 5. Database-side input constraints
--    NOT VALID: new and updated rows are checked; existing rows are not
--    rejected. Run "validate constraint" after cleaning old data.
-- ---------------------------------------------------------------------------
alter table public.clients
  add constraint clients_name_length check (char_length(trim(name)) between 1 and 200) not valid,
  add constraint clients_email_length check (email is null or char_length(email) <= 254) not valid,
  add constraint clients_phone_length check (phone is null or char_length(phone) <= 30) not valid,
  add constraint clients_address_length check (address is null or char_length(address) <= 500) not valid;

alter table public.invoices
  add constraint invoices_amount_positive check (amount > 0) not valid,
  add constraint invoices_status_allowed check (status is not null and status in ('draft', 'sent', 'paid', 'overdue', 'void')) not valid;

-- ---------------------------------------------------------------------------
-- 6. Rate limiting against spam inserts
--    Caps how many rows a single user can insert into a table per minute.
--    Enforced in the database, so it applies whatever client sends the request.
--    Auth endpoints (sign-up, sign-in) are limited separately in the Supabase
--    dashboard under Authentication > Rate limits.
-- ---------------------------------------------------------------------------
create index if not exists clients_user_created_idx on public.clients (user_id, created_at desc);
create index if not exists invoices_user_created_idx on public.invoices (user_id, created_at desc);

create or replace function public.enforce_insert_rate_limit()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
declare
  per_minute_limit integer := coalesce(TG_ARGV[0]::integer, 30);
  recent_count integer;
begin
  execute format(
    'select count(*) from %I.%I where user_id = $1 and created_at > now() - interval ''1 minute''',
    TG_TABLE_SCHEMA, TG_TABLE_NAME
  ) into recent_count using new.user_id;

  if recent_count >= per_minute_limit then
    raise exception 'Rate limit exceeded' using errcode = '54000';
  end if;
  return new;
end;
$$;

drop trigger if exists clients_rate_limit on public.clients;
create trigger clients_rate_limit
  before insert on public.clients
  for each row execute function public.enforce_insert_rate_limit(30);

drop trigger if exists invoices_rate_limit on public.invoices;
create trigger invoices_rate_limit
  before insert on public.invoices
  for each row execute function public.enforce_insert_rate_limit(30);
