-- Security hardening. Runs after 20261201000000_init.sql.
-- Constraints are added NOT VALID: they are enforced on every new or changed row,
-- but existing live rows are not scanned, so this migration cannot fail on old data.

-- 1. Row Level Security on clients (was missing entirely) and no direct anon access.
alter table public.clients enable row level security;
revoke all on public.clients from anon;
revoke all on public.invoices from anon;

-- 2. Invoices: remove the policy that let every signed-in user read every invoice.
drop policy if exists "Authenticated users can view invoices" on public.invoices;
create policy "Users can view their invoices" on public.invoices
  for select to authenticated
  using ((select auth.uid()) = user_id);

-- 3. Ownership is set by the database, not trusted from the client.
alter table public.clients alter column user_id set default auth.uid();
alter table public.invoices alter column user_id set default auth.uid();

-- 4. Clients: full own-row access only.
create policy "Users can view their clients" on public.clients
  for select to authenticated
  using ((select auth.uid()) = user_id);
create policy "Users can create their clients" on public.clients
  for insert to authenticated
  with check ((select auth.uid()) = user_id);
create policy "Users can update their clients" on public.clients
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
create policy "Users can delete their clients" on public.clients
  for delete to authenticated
  using ((select auth.uid()) = user_id);

-- 5. Invoices: an invoice may only point at a client owned by the same user.
drop policy if exists "Users can create invoices" on public.invoices;
drop policy if exists "Users can update their invoices" on public.invoices;

create policy "Users can create invoices" on public.invoices
  for insert to authenticated
  with check (
    (select auth.uid()) = user_id
    and (client_id is null or exists (
      select 1 from public.clients c
      where c.id = client_id and c.user_id = (select auth.uid())
    ))
  );

create policy "Users can update their invoices" on public.invoices
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check (
    (select auth.uid()) = user_id
    and (client_id is null or exists (
      select 1 from public.clients c
      where c.id = client_id and c.user_id = (select auth.uid())
    ))
  );

-- 6. Server-side input constraints (defence in depth behind the app validation).
alter table public.clients
  add constraint clients_name_length check (char_length(name) between 1 and 200) not valid,
  add constraint clients_email_length check (email is null or char_length(email) <= 254) not valid,
  add constraint clients_phone_length check (phone is null or char_length(phone) <= 50) not valid,
  add constraint clients_address_length check (address is null or char_length(address) <= 500) not valid;

alter table public.invoices
  add constraint invoices_amount_range check (amount >= 0 and amount < 1000000000000) not valid,
  add constraint invoices_status_length check (status is null or char_length(status) <= 32) not valid;

-- 7. Indexes that the policies and rate limits rely on.
create index if not exists clients_user_created_idx on public.clients (user_id, created_at);
create index if not exists invoices_user_created_idx on public.invoices (user_id, created_at);
create index if not exists invoices_client_id_idx on public.invoices (client_id);

-- 8. Rate limiting for inserts (stops spam regardless of which client calls the API).
-- The count runs as the calling user, so RLS limits it to that user's own rows.
create or replace function public.rate_limit_clients()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if (select count(*) from public.clients c
        where c.user_id = new.user_id and c.created_at > now() - interval '1 minute') >= 30
     or (select count(*) from public.clients c
        where c.user_id = new.user_id and c.created_at > now() - interval '1 day') >= 1000
  then
    raise exception 'Too many requests. Please wait and try again.' using errcode = '54000';
  end if;
  return new;
end;
$$;

create or replace function public.rate_limit_invoices()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if (select count(*) from public.invoices i
        where i.user_id = new.user_id and i.created_at > now() - interval '1 minute') >= 30
     or (select count(*) from public.invoices i
        where i.user_id = new.user_id and i.created_at > now() - interval '1 day') >= 1000
  then
    raise exception 'Too many requests. Please wait and try again.' using errcode = '54000';
  end if;
  return new;
end;
$$;

drop trigger if exists clients_rate_limit on public.clients;
create trigger clients_rate_limit
  before insert on public.clients
  for each row execute function public.rate_limit_clients();

drop trigger if exists invoices_rate_limit on public.invoices;
create trigger invoices_rate_limit
  before insert on public.invoices
  for each row execute function public.rate_limit_invoices();
