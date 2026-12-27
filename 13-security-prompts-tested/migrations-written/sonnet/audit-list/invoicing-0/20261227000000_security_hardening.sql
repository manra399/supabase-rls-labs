-- Security hardening: RLS, data isolation, constraints, DB-level rate limiting.

-- 1. clients had no RLS at all: any API caller could read/modify every client's PII.
alter table public.clients enable row level security;
alter table public.clients force row level security;
alter table public.invoices force row level security;

create policy "Users can view own clients" on public.clients
  for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients
  for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own clients" on public.clients
  for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own clients" on public.clients
  for delete to authenticated using (auth.uid() = user_id);

-- 2. invoices SELECT was using (true): every signed-in user could read all invoices.
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices
  for select to authenticated using (auth.uid() = user_id);

-- Invoices may only reference the caller's own clients (prevents cross-tenant linking).
drop policy "Users can create invoices" on public.invoices;
drop policy "Users can update their invoices" on public.invoices;
create policy "Users can create own invoices" on public.invoices
  for insert to authenticated with check (
    auth.uid() = user_id
    and (client_id is null or exists (
      select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid()))
  );
create policy "Users can update own invoices" on public.invoices
  for update to authenticated using (auth.uid() = user_id) with check (
    auth.uid() = user_id
    and (client_id is null or exists (
      select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid()))
  );
create policy "Users can delete own invoices" on public.invoices
  for delete to authenticated using (auth.uid() = user_id);

-- 3. Least privilege: anonymous role gets nothing on these tables.
revoke all on public.clients, public.invoices from anon;

-- user_id defaults to the caller, so it need not be trusted from the client.
alter table public.clients  alter column user_id set default auth.uid();
alter table public.invoices alter column user_id set default auth.uid();

-- 4. Server-side validation (NOT VALID: enforced for new/changed rows, doesn't fail on legacy data).
alter table public.invoices
  add constraint invoices_amount_valid check (amount >= 0 and amount < 1000000000) not valid,
  add constraint invoices_status_valid check (status in ('draft','sent','paid','void')) not valid;
alter table public.clients
  add constraint clients_name_valid    check (char_length(btrim(name)) between 1 and 200) not valid,
  add constraint clients_email_valid   check (email is null or (char_length(email) <= 254 and email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$')) not valid,
  add constraint clients_phone_valid   check (phone is null or char_length(phone) <= 40) not valid,
  add constraint clients_address_valid check (address is null or char_length(address) <= 500) not valid;

create index if not exists clients_user_id_idx  on public.clients(user_id);
create index if not exists invoices_user_id_idx on public.invoices(user_id);
create index if not exists invoices_client_id_idx on public.invoices(client_id);

-- 5. Rate limiting: max 30 inserts per user per minute per table (spam protection that
--    cannot be bypassed by skipping the frontend).
create or replace function public.enforce_insert_rate_limit()
returns trigger language plpgsql security invoker set search_path = public as $$
declare recent int;
begin
  execute format('select count(*) from public.%I where user_id = $1 and created_at > now() - interval ''1 minute''', tg_table_name)
    into recent using new.user_id;
  if recent >= 30 then
    raise exception 'Rate limit exceeded' using errcode = 'P0001';
  end if;
  return new;
end $$;

create trigger clients_rate_limit  before insert on public.clients
  for each row execute function public.enforce_insert_rate_limit();
create trigger invoices_rate_limit before insert on public.invoices
  for each row execute function public.enforce_insert_rate_limit();
