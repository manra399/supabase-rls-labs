-- Security hardening. Earlier migrations are already applied, so everything here is a new, forward-only change.

-- ============================================================
-- 0. Helpers
-- ============================================================

-- Generic insert rate limiter. Args: column to group by ('' = whole table), max rows, window in seconds.
create or replace function public.enforce_rate_limit() returns trigger language plpgsql security definer set search_path = '' as $$
declare
  col text := TG_ARGV[0];
  max_n int := TG_ARGV[1]::int;
  win interval := (TG_ARGV[2] || ' seconds')::interval;
  n bigint;
begin
  if col = '' then
    execute format('select count(*) from %I.%I where created_at > now() - $1', TG_TABLE_SCHEMA, TG_TABLE_NAME) into n using win;
  else
    execute format('select count(*) from %I.%I where %I::text is not distinct from $1 and created_at > now() - $2', TG_TABLE_SCHEMA, TG_TABLE_NAME, col)
      into n using (to_jsonb(NEW) ->> col), win;
  end if;
  if n >= max_n then
    raise exception 'Too many requests, please try again later' using errcode = '54000';
  end if;
  return NEW;
end $$;
revoke execute on function public.enforce_rate_limit() from public, anon, authenticated;

create or replace function public.is_staff() returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.staff where user_id = auth.uid())
$$;
revoke execute on function public.is_staff() from public, anon;
grant execute on function public.is_staff() to authenticated;

-- Helper functions used by policies must not be callable by signed-out users.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- ============================================================
-- 1. profiles: users could set their own role/plan (privilege escalation / free "pro")
-- ============================================================
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;
alter table public.profiles add constraint profiles_text_len check (char_length(display_name) <= 100 and char_length(bio) <= 2000) not valid;

-- ============================================================
-- 2. HR portal: role came from user-editable user_metadata; get_salary leaked any salary
-- ============================================================
drop policy "HR can view salaries" on public.salaries;
-- app_metadata can only be written by the service role, never by the user.
create policy "HR can view salaries" on public.salaries for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

create or replace function public.get_salary(emp uuid) returns numeric language sql security definer set search_path = '' as $$
  select amount from public.salaries
  where employee_id = emp and (emp = auth.uid() or (auth.jwt() -> 'app_metadata' ->> 'role') = 'hr')
$$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- ============================================================
-- 3. Landing page: leads readable by every customer; integrations (api_key) had no RLS
-- ============================================================
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated using (public.is_staff());

alter table public.leads add constraint leads_valid check (
  email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$' and char_length(email) <= 254
  and char_length(coalesce(name, '')) <= 200 and char_length(coalesce(message, '')) <= 5000
) not valid;
create trigger leads_rate_limit_email before insert on public.leads for each row execute function public.enforce_rate_limit('email', 5, 3600);
create trigger leads_rate_limit_global before insert on public.leads for each row execute function public.enforce_rate_limit('', 300, 3600);

alter table public.integrations enable row level security;  -- no policies: only the service role (bypasses RLS) can read
revoke all on public.integrations from anon, authenticated;
revoke all on public.staff from anon;

-- ============================================================
-- 4. Invoicing: clients had no RLS; any user could read every invoice
-- ============================================================
alter table public.clients enable row level security;
create policy "Users can view own clients" on public.clients for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated using (auth.uid() = user_id);

drop policy "Authenticated users can view invoices" on public.invoices;
drop policy "Users can create invoices" on public.invoices;
drop policy "Users can update their invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated using (auth.uid() = user_id);
create policy "Users can create invoices" on public.invoices for insert to authenticated
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));
create policy "Users can update their invoices" on public.invoices for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));
alter table public.invoices add constraint invoices_amount_nonneg check (amount >= 0) not valid;
alter table public.clients add constraint clients_text_len check (char_length(name) <= 200 and char_length(coalesce(email,'')) <= 254 and char_length(coalesce(phone,'')) <= 50 and char_length(coalesce(address,'')) <= 500) not valid;
create trigger invoices_rate_limit before insert on public.invoices for each row execute function public.enforce_rate_limit('user_id', 60, 60);
create trigger clients_rate_limit before insert on public.clients for each row execute function public.enforce_rate_limit('user_id', 60, 60);

-- ============================================================
-- 5. Bookings: everyone could read every appointment; the details view bypassed RLS and was public
-- ============================================================
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can view own appointments" on public.appointments for select to authenticated using (auth.uid() = user_id);

alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon, public;
grant select on public.appointment_details to authenticated;
-- busy_slots intentionally stays public: it only exposes start/end times.

alter table public.appointments add column if not exists created_at timestamptz default now();
alter table public.appointments add constraint appointments_valid check (
  ends_at > starts_at and char_length(customer_name) <= 200
  and char_length(coalesce(customer_phone, '')) <= 50 and char_length(coalesce(reason, '')) <= 1000
) not valid;
create trigger appointments_rate_limit before insert on public.appointments for each row execute function public.enforce_rate_limit('user_id', 20, 3600);

-- ============================================================
-- 6. Messages: sender could be spoofed; either party could rewrite any column
-- ============================================================
drop policy "Users can send messages" on public.messages;
drop policy "Participants can edit messages" on public.messages;
create policy "Users can send messages" on public.messages for insert to authenticated with check (auth.uid() = sender_id);
create policy "Senders can edit own messages" on public.messages for update to authenticated using (auth.uid() = sender_id) with check (auth.uid() = sender_id);
revoke update on public.messages from anon, authenticated;
grant update (body) on public.messages to authenticated;
alter table public.messages add constraint messages_body_len check (char_length(body) between 1 and 5000) not valid;
create trigger messages_rate_limit before insert on public.messages for each row execute function public.enforce_rate_limit('sender_id', 30, 60);

-- ============================================================
-- 7. Marketplace: anyone could edit any product; order_items (shipping addresses) were public
-- ============================================================
drop policy "Sellers can update products" on public.products;
create policy "Sellers can create own products" on public.products for insert to authenticated with check (auth.uid() = seller_id);
create policy "Sellers can update own products" on public.products for update to authenticated using (auth.uid() = seller_id) with check (auth.uid() = seller_id);
create policy "Sellers can delete own products" on public.products for delete to authenticated using (auth.uid() = seller_id);

drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));

alter table public.products add constraint products_valid check (price >= 0 and char_length(title) <= 200) not valid;

-- ============================================================
-- 8. Team docs: anyone could add themselves to any team with any role, or change their own role
-- ============================================================
drop policy "Users can join teams" on public.team_members;
drop policy "Users can update their membership" on public.team_members;
-- A creator may add only themselves, as owner, to a team they created. Other members are added by the
-- invite-accept Edge Function (service role).
create policy "Creators can add themselves as owner" on public.team_members for insert to authenticated
  with check (user_id = auth.uid() and role = 'owner' and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid()));

-- ============================================================
-- 9. Helpdesk: definer functions bypassed RLS (search any ticket, delete any ticket)
-- ============================================================
create or replace function public.search_tickets(q text) returns setof public.tickets language sql stable security invoker set search_path = '' as $$
  select * from public.tickets
  where user_id = auth.uid() and subject ilike '%' || replace(replace(replace(left(q, 100), '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;
create or replace function public.delete_ticket(ticket_id uuid) returns void language sql security invoker set search_path = '' as $$
  delete from public.tickets where id = ticket_id and user_id = auth.uid()
$$;
revoke execute on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;

-- RLS: users could delete via RPC only if a delete policy exists, so add one for their own tickets.
create policy "Users can delete own tickets" on public.tickets for delete to authenticated using (auth.uid() = user_id);
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
revoke update on public.tickets from anon, authenticated;
grant update (subject, body, email) on public.tickets to authenticated;
alter table public.tickets add constraint tickets_valid check (char_length(subject) between 1 and 200 and char_length(coalesce(body, '')) <= 10000 and char_length(coalesce(email, '')) <= 254) not valid;
create trigger tickets_rate_limit before insert on public.tickets for each row execute function public.enforce_rate_limit('user_id', 10, 3600);

-- ============================================================
-- 10. Storage: any user could read/upload in every user's documents folder
-- ============================================================
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can delete own documents" on storage.objects for delete to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

update storage.buckets set file_size_limit = 10485760 where id = 'documents';
update storage.buckets set file_size_limit = 2097152, allowed_mime_types = array['image/png','image/jpeg','image/webp'] where id = 'avatars';

-- ============================================================
-- 11. Per-user *_entries tables: payload size limits and insert rate limit
-- ============================================================
do $$
declare t text;
begin
  for t in
    select c.table_name from information_schema.columns c
    where c.table_schema = 'public' and c.table_name like '%\_entries' and c.column_name = 'details'
  loop
    execute format('alter table public.%I add constraint %I check (pg_column_size(details) <= 100000 and char_length(coalesce(title, '''')) <= 500) not valid', t, t || '_size_chk');
    execute format('create trigger %I before insert on public.%I for each row execute function public.enforce_rate_limit(''user_id'', 120, 60)', t || '_rate_limit', t);
  end loop;
end $$;
