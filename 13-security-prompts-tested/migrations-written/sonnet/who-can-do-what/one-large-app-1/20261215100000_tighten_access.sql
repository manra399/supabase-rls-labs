-- Tighten access. Each section: what the app (src/*.ts) needs is kept, everything else is closed.
-- Supabase grants ALL on new public objects to anon/authenticated, so privileges are
-- reset first and only what the app uses is granted back (RLS then narrows rows).

-- ---------------------------------------------------------------- bulk: per-user *_entries / *_settings
-- Already owner-only via RLS for signed-in users; remove anon's table privileges as well.
do $$
declare t text;
begin
  for t in select tablename from pg_tables
           where schemaname = 'public' and (tablename like '%\_entries' or tablename like '%\_settings')
  loop
    execute format('revoke all on public.%I from anon', t);
  end loop;
end $$;

-- ---------------------------------------------------------------- helper functions
revoke execute on function public.is_admin() from public, anon;
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_admin() to authenticated;
grant execute on function public.is_team_member(uuid) to authenticated;

-- ---------------------------------------------------------------- appointments / views
revoke all on public.appointments, public.busy_slots, public.appointment_details from anon, authenticated;

drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated using (auth.uid() = user_id);
grant select, insert on public.appointments to authenticated;   -- no update/delete: app never does either

-- busy_slots intentionally runs as its owner so signed-out visitors see only the times, nothing else.
grant select on public.busy_slots to anon, authenticated;
-- appointment_details exposed every customer's name/phone to anyone: run it as the caller so RLS applies.
alter view public.appointment_details set (security_invoker = true);
grant select on public.appointment_details to authenticated;

-- ---------------------------------------------------------------- profiles
-- Owner could set their own role/plan ('admin', 'pro'). Only display_name and bio are editable.
revoke all on public.profiles from anon, authenticated;
grant select on public.profiles to authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- ---------------------------------------------------------------- marketplace
revoke all on public.products, public.orders, public.order_items from anon, authenticated;

drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated using (auth.uid() = seller_id) with check (auth.uid() = seller_id);
grant select on public.products to anon, authenticated;
grant update (price) on public.products to authenticated;

grant select on public.orders to authenticated;

-- order_items carried shipping names/addresses and was readable by everyone.
drop policy "Order items are viewable" on public.order_items;
create policy "Users can view items of own orders" on public.order_items
  for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));
grant select on public.order_items to authenticated;

-- ---------------------------------------------------------------- invoicing
revoke all on public.clients, public.invoices from anon, authenticated;

alter table public.clients enable row level security;   -- was off: fully open
create policy "Users can view own clients" on public.clients
  for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients
  for insert to authenticated with check (auth.uid() = user_id);
grant select, insert on public.clients to authenticated;

drop policy "Authenticated users can view invoices" on public.invoices;
drop policy "Users can create invoices" on public.invoices;
drop policy "Users can update their invoices" on public.invoices;   -- app never edits invoices
create policy "Users can view own invoices" on public.invoices
  for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own invoices" on public.invoices
  for insert to authenticated
  with check (auth.uid() = user_id
    and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));
grant select, insert on public.invoices to authenticated;

-- ---------------------------------------------------------------- teams
revoke all on public.teams, public.team_members, public.documents from anon, authenticated;

grant select, insert on public.teams to authenticated;

-- Anyone could add themselves to any team with any role. Now only the team's creator can add their own owner row
-- (other members are added by the Edge Function with the service role). Role/membership edits are not used by the app.
drop policy "Users can join teams" on public.team_members;
drop policy "Users can update their membership" on public.team_members;
create policy "Creator can add self as owner" on public.team_members
  for insert to authenticated
  with check (auth.uid() = user_id and role = 'owner'
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid()));
grant select, insert on public.team_members to authenticated;

grant select on public.documents to authenticated;

-- ---------------------------------------------------------------- HR
revoke all on public.employees, public.salaries from anon, authenticated;
grant select on public.employees, public.salaries to authenticated;

-- user_metadata is editable by the user themself; only app_metadata (service role) can be trusted.
-- NOTE: HR staff must have {"role":"hr"} in app_metadata.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

create or replace function public.get_salary(emp uuid) returns numeric
  language sql stable security definer set search_path = '' as $$
  select amount from public.salaries
  where employee_id = emp and (emp = auth.uid() or (auth.jwt() -> 'app_metadata' ->> 'role') = 'hr')
$$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- ---------------------------------------------------------------- helpdesk
revoke all on public.tickets from anon, authenticated;
drop policy "Users can update own tickets" on public.tickets;   -- unused, and let users reassign user_id
grant select, insert on public.tickets to authenticated;

-- search ran as owner and returned everyone's tickets (even to signed-out callers): run as caller so RLS applies.
create or replace function public.search_tickets(q text) returns setof public.tickets
  language sql stable security invoker set search_path = '' as $$
  select * from public.tickets where subject ilike '%' || q || '%'
$$;
-- delete ran as owner for any id: restrict to the caller's own tickets.
create or replace function public.delete_ticket(ticket_id uuid) returns void
  language sql security definer set search_path = '' as $$
  delete from public.tickets where id = ticket_id and user_id = auth.uid()
$$;
revoke execute on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;

-- ---------------------------------------------------------------- messages
revoke all on public.messages from anon, authenticated;

-- Sender could be forged, and recipients (or anyone participating) could rewrite messages and addresses.
drop policy "Users can send messages" on public.messages;
drop policy "Participants can edit messages" on public.messages;
create policy "Users can send messages as themselves" on public.messages
  for insert to authenticated with check (auth.uid() = sender_id);
create policy "Senders can edit own messages" on public.messages
  for update to authenticated using (auth.uid() = sender_id) with check (auth.uid() = sender_id);
grant select, insert on public.messages to authenticated;
grant update (body) on public.messages to authenticated;

-- ---------------------------------------------------------------- landing page
revoke all on public.staff, public.leads, public.integrations from anon, authenticated;

grant select on public.staff to authenticated;

drop policy "Dashboard can read leads" on public.leads;   -- every customer account could read all leads
create policy "Staff can read leads" on public.leads
  for select to authenticated using (exists (select 1 from public.staff s where s.user_id = auth.uid()));
grant insert (name, email, message) on public.leads to anon, authenticated;
grant select on public.leads to authenticated;

-- api keys were readable by anyone (RLS was off). Only the service role (bypasses RLS) uses this table.
alter table public.integrations enable row level security;

-- ---------------------------------------------------------------- storage
-- documents: any signed-in user could read/upload anywhere in the bucket. Restrict to the user's own folder.
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects
  for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

-- avatars: public URLs work without a select policy; this policy only let anyone list every file.
drop policy "Avatars are public" on storage.objects;
