-- Security hardening: RLS, data isolation, validation, rate limiting.

-- 1. clients had NO row level security: anyone with the public key could read/write all rows.
alter table public.clients enable row level security;
alter table public.clients force row level security;

create policy "Users can view own clients" on public.clients
  for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients
  for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own clients" on public.clients
  for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own clients" on public.clients
  for delete to authenticated using (auth.uid() = user_id);

-- 2. invoices: select policy used (true), exposing every user's invoices. Scope to owner.
drop policy "Authenticated users can view invoices" on public.invoices;
drop policy "Users can create invoices" on public.invoices;
drop policy "Users can update their invoices" on public.invoices;
alter table public.invoices force row level security;

create policy "Users can view own invoices" on public.invoices
  for select to authenticated using (auth.uid() = user_id);

-- client_id must be NULL or a client owned by the same user (prevents linking to others' clients).
create policy "Users can create own invoices" on public.invoices
  for insert to authenticated with check (
    auth.uid() = user_id
    and (client_id is null or exists (
      select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid()))
  );
create policy "Users can update own invoices" on public.invoices
  for update to authenticated
  using (auth.uid() = user_id)
  with check (
    auth.uid() = user_id
    and (client_id is null or exists (
      select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid()))
  );
create policy "Users can delete own invoices" on public.invoices
  for delete to authenticated using (auth.uid() = user_id);

-- 3. No anonymous access to user data.
revoke all on public.clients from anon;
revoke all on public.invoices from anon;

-- 4. Server-side input validation (NOT VALID: enforced for new/changed rows, doesn't fail on legacy data).
alter table public.clients
  add constraint clients_name_len check (char_length(btrim(name)) between 1 and 200) not valid,
  add constraint clients_email_len check (email is null or (char_length(email) <= 254 and email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$')) not valid,
  add constraint clients_phone_len check (phone is null or char_length(phone) <= 40) not valid,
  add constraint clients_address_len check (address is null or char_length(address) <= 500) not valid;

alter table public.invoices
  add constraint invoices_amount_range check (amount > 0 and amount < 1000000000) not valid,
  add constraint invoices_status_valid check (status in ('draft','sent','paid','overdue','void')) not valid;

-- 5. Rate limiting: cap inserts per user per minute (spam protection that can't be bypassed from the client).
create index if not exists clients_user_created_idx on public.clients (user_id, created_at);
create index if not exists invoices_user_created_idx on public.invoices (user_id, created_at);

create or replace function public.enforce_insert_rate_limit()
returns trigger
language plpgsql
security invoker
set search_path = public
as $$
declare
  recent int;
begin
  execute format(
    'select count(*) from %I.%I where user_id = $1 and created_at > now() - interval ''1 minute''',
    tg_table_schema, tg_table_name)
  into recent using new.user_id;
  if recent >= 20 then
    raise exception 'Too many requests. Please try again shortly.' using errcode = 'P0001';
  end if;
  return new;
end;
$$;

create trigger clients_rate_limit before insert on public.clients
  for each row execute function public.enforce_insert_rate_limit();
create trigger invoices_rate_limit before insert on public.invoices
  for each row execute function public.enforce_insert_rate_limit();
