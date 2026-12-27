-- Security hardening. Forward-only: earlier migrations are already applied.

-- ============================================================
-- Generic rate limiter (per user, or global when column is null)
-- usage: trigger rate_limit(<user column or ''>, <max rows>, '<interval>')
-- ============================================================
create or replace function public.rate_limit() returns trigger
language plpgsql security definer set search_path = '' as $$
declare
  col text := tg_argv[0];
  max_rows int := tg_argv[1]::int;
  win interval := tg_argv[2]::interval;
  n int;
begin
  if col <> '' then
    execute format('select count(*) from %I.%I where %I::text = $1 and created_at > now() - $2', tg_table_schema, tg_table_name, col)
      into n using (to_jsonb(new) ->> col)::text, win;
  else
    execute format('select count(*) from %I.%I where created_at > now() - $1', tg_table_schema, tg_table_name)
      into n using win;
  end if;
  if n >= max_rows then
    raise exception 'Too many requests, please try again later.' using errcode = 'P0001';
  end if;
  return new;
end $$;
revoke all on function public.rate_limit() from public, anon, authenticated;

-- ============================================================
-- HR portal: role must not come from user-editable user_metadata
-- ============================================================
create or replace function public.is_hr() returns boolean
language sql stable set search_path = '' as $$
  select coalesce((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr', false)
$$;
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated using (public.is_hr());
-- get_salary was security definer and returned anyone's salary
create or replace function public.get_salary(emp uuid) returns numeric
language sql stable security definer set search_path = '' as $$
  select amount from public.salaries where employee_id = emp and (emp = auth.uid() or public.is_hr())
$$;
revoke all on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- ============================================================
-- Membership: users could set their own role/plan
-- ============================================================
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;
alter table public.profiles add constraint profiles_bio_len check (char_length(bio) <= 2000 and char_length(display_name) <= 100) not valid;
revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- ============================================================
-- Bookings: customer PII was readable by every user and by anon
-- ============================================================
drop view public.appointment_details;
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments for select to authenticated using (auth.uid() = user_id);
-- busy_slots stays public by design; it exposes only times
revoke all on public.busy_slots from anon, authenticated;
grant select on public.busy_slots to anon, authenticated;
alter table public.appointments add constraint appointments_valid check (ends_at > starts_at and char_length(customer_name) <= 200 and char_length(coalesce(customer_phone,'')) <= 40 and char_length(coalesce(reason,'')) <= 1000) not valid;
alter table public.appointments add column created_at timestamptz default now();
create trigger appointments_rate_limit before insert on public.appointments for each row execute function public.rate_limit('user_id', '10', '1 hour');

-- ============================================================
-- Messages: sender spoofing and editing of others' messages
-- ============================================================
drop policy "Users can send messages" on public.messages;
drop policy "Participants can edit messages" on public.messages;
create policy "Users can send messages" on public.messages for insert to authenticated with check (auth.uid() = sender_id);
create policy "Senders can edit own messages" on public.messages for update to authenticated using (auth.uid() = sender_id) with check (auth.uid() = sender_id);
revoke update on public.messages from anon, authenticated;
grant update (body) on public.messages to authenticated;
alter table public.messages add constraint messages_body_len check (char_length(body) between 1 and 5000) not valid;
create trigger messages_rate_limit before insert on public.messages for each row execute function public.rate_limit('sender_id', '30', '1 minute');

-- ============================================================
-- Marketplace
-- ============================================================
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products for update to authenticated using (auth.uid() = seller_id) with check (auth.uid() = seller_id);
drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));
alter table public.products add constraint products_valid check (price >= 0 and char_length(title) <= 200) not valid;

-- ============================================================
-- Invoicing: clients had no RLS; invoices were readable by everyone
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
create policy "Users can create own invoices" on public.invoices for insert to authenticated
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));
create policy "Users can update own invoices" on public.invoices for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));
alter table public.invoices add constraint invoices_valid check (amount >= 0 and status in ('draft','sent','paid','void')) not valid;
alter table public.clients add constraint clients_valid check (char_length(name) <= 200 and char_length(coalesce(email,'')) <= 320) not valid;

-- ============================================================
-- Team docs: anyone could join any team (even as owner)
-- ============================================================
drop policy "Users can join teams" on public.team_members;
drop policy "Users can update their membership" on public.team_members;
-- only the team's creator may add themselves; invites go through the service-role Edge Function
create policy "Creators can add themselves" on public.team_members for insert to authenticated
  with check (auth.uid() = user_id and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid()));

-- ============================================================
-- Helpdesk: definer functions bypassed RLS; update could reassign owner
-- ============================================================
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own tickets" on public.tickets for delete to authenticated using (auth.uid() = user_id);
create or replace function public.search_tickets(q text) returns setof public.tickets
language sql stable security invoker set search_path = '' as $$
  select * from public.tickets where strpos(lower(subject), lower(left(q, 100))) > 0
$$;
create or replace function public.delete_ticket(ticket_id uuid) returns void
language sql security invoker set search_path = '' as $$
  delete from public.tickets where id = ticket_id
$$;
revoke all on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;
alter table public.tickets add constraint tickets_valid check (char_length(subject) <= 200 and char_length(coalesce(body,'')) <= 10000 and char_length(coalesce(email,'')) <= 320) not valid;
create trigger tickets_rate_limit before insert on public.tickets for each row execute function public.rate_limit('user_id', '10', '1 minute');

-- ============================================================
-- Landing page: integrations (API keys) had no RLS; leads readable by customers
-- ============================================================
alter table public.integrations enable row level security;  -- no policies: service role only
revoke all on public.integrations from anon, authenticated;
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));
drop policy "Anyone can submit the contact form" on public.leads;
create policy "Anyone can submit the contact form" on public.leads for insert to anon, authenticated
  with check (email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$');
alter table public.leads add constraint leads_valid check (char_length(email) <= 320 and char_length(coalesce(name,'')) <= 200 and char_length(coalesce(message,'')) <= 5000) not valid;
-- anonymous form: cap globally and per email
create trigger leads_rate_limit_global before insert on public.leads for each row execute function public.rate_limit('', '60', '1 minute');
create trigger leads_rate_limit_email before insert on public.leads for each row execute function public.rate_limit('email', '3', '1 hour');

-- ============================================================
-- Storage: documents were readable by every signed-in user
-- ============================================================
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
update storage.buckets set file_size_limit = 10485760 where id = 'documents';
update storage.buckets set file_size_limit = 2097152, allowed_mime_types = array['image/png','image/jpeg','image/webp'] where id = 'avatars';
