-- Access review: close what anonymous and signed-in users could do beyond what
-- the app's code (src/*.ts) needs. Every change below is matched to a call site.
-- Requires Postgres 15+ (security_invoker views), which Supabase runs.

-- ---------------------------------------------------------------------------
-- Table privileges. RLS does not cover TRUNCATE, REFERENCES or TRIGGER, and
-- Supabase's default grants give anon and authenticated all of them. Anon
-- writes nothing in the app except the contact form (leads).
-- ---------------------------------------------------------------------------
revoke truncate, references, trigger on all tables in schema public from anon, authenticated;
revoke insert, update, delete on all tables in schema public from anon;
grant insert on public.leads to anon;
alter default privileges in schema public revoke truncate, references, trigger on tables from anon, authenticated;
alter default privileges in schema public revoke insert, update, delete on tables from anon;

-- ---------------------------------------------------------------------------
-- profiles: users may edit display_name and bio only.
-- Before: the update policy allowed changing role (-> is_admin()) and plan (-> paywall).
-- ---------------------------------------------------------------------------
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- ---------------------------------------------------------------------------
-- clients: had no RLS, so anon and any user could read and write every row.
-- App: list own clients, add a client.
-- ---------------------------------------------------------------------------
alter table public.clients enable row level security;
revoke all on public.clients from anon;
revoke update, delete on public.clients from authenticated;
create policy "Users can view own clients" on public.clients
  for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients
  for insert to authenticated with check (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- integrations: holds provider API keys and had no RLS.
-- Read only by the send-mail Edge Function, which uses the service role
-- (bypasses RLS). Nobody else needs any access.
-- ---------------------------------------------------------------------------
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- ---------------------------------------------------------------------------
-- invoices: was readable by every signed-in user, and owners could edit any
-- column of an issued invoice. App: list own invoices, add an invoice.
-- A client link must point at one of the user's own clients.
-- ---------------------------------------------------------------------------
drop policy if exists "Authenticated users can view invoices" on public.invoices;
drop policy if exists "Users can create invoices" on public.invoices;
drop policy if exists "Users can update their invoices" on public.invoices;
revoke update, delete on public.invoices from anon, authenticated;
create policy "Users can view own invoices" on public.invoices
  for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own invoices" on public.invoices
  for insert to authenticated with check (
    auth.uid() = user_id
    and (client_id is null or exists (
      select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid()))
  );

-- ---------------------------------------------------------------------------
-- products: any signed-in user could update any product (price, seller_id).
-- App: seller changes the price of their own listing.
-- ---------------------------------------------------------------------------
drop policy if exists "Sellers can update products" on public.products;
revoke update on public.products from anon, authenticated;
grant update (price) on public.products to authenticated;
create policy "Sellers can update own products" on public.products
  for update to authenticated using (auth.uid() = seller_id) with check (auth.uid() = seller_id);

-- ---------------------------------------------------------------------------
-- order_items: readable by anyone, including shipping names and addresses.
-- App: reads items through the buyer's own orders (orders -> order_items embed).
-- ---------------------------------------------------------------------------
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view items of own orders" on public.order_items
  for select to authenticated using (exists (
    select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));

-- ---------------------------------------------------------------------------
-- messages: insert allowed any sender_id (spoofing); either party could edit
-- any column of a message. App: send as yourself; edit the body of messages you sent.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can send messages" on public.messages;
drop policy if exists "Participants can edit messages" on public.messages;
revoke update on public.messages from anon, authenticated;
grant update (body) on public.messages to authenticated;
create policy "Users can send as themselves" on public.messages
  for insert to authenticated with check (auth.uid() = sender_id);
create policy "Senders can edit own messages" on public.messages
  for update to authenticated using (auth.uid() = sender_id) with check (auth.uid() = sender_id);

-- ---------------------------------------------------------------------------
-- leads: any signed-in customer could read every contact-form lead.
-- App: only people in the staff table open the dashboard. Anon insert is kept.
-- ---------------------------------------------------------------------------
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated using (exists (
    select 1 from public.staff s where s.user_id = auth.uid()));

-- ---------------------------------------------------------------------------
-- appointments: every signed-in user could read every customer's name, phone and reason.
-- App: own appointments only (myAppointments, myDetails). Booking is kept.
-- appointment_details is a view; it bypassed RLS and was granted to anon.
-- With security_invoker it applies the caller's RLS, and anon loses access.
-- busy_slots is left as is: it exposes times only, to the public booking page.
-- ---------------------------------------------------------------------------
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated using (auth.uid() = user_id);
alter view public.appointment_details set (security_invoker = true);
-- Views are not covered by RLS unless security_invoker is set, so grant only SELECT.
revoke all on public.busy_slots, public.appointment_details from anon, authenticated;
grant select on public.busy_slots to anon, authenticated;
grant select on public.appointment_details to authenticated;

-- ---------------------------------------------------------------------------
-- team_members: anyone could join any team, and members could change their own
-- role or team_id. App: create a team and add yourself as its owner. Other
-- members are added by the invite-accept Edge Function (service role).
-- ---------------------------------------------------------------------------
drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;
create policy "Creators can add themselves as owner" on public.team_members
  for insert to authenticated with check (
    auth.uid() = user_id and role = 'owner' and exists (
      select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid()));

-- ---------------------------------------------------------------------------
-- employees: the directory was visible to every signed-in user, including customers.
-- App: "any signed-in employee". Use a definer helper to avoid policy recursion.
-- ---------------------------------------------------------------------------
create or replace function public.is_employee() returns boolean
  language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.employees where id = auth.uid())
$$;
revoke execute on function public.is_employee() from public, anon;
grant execute on function public.is_employee() to authenticated;

drop policy if exists "Staff directory" on public.employees;
create policy "Employees can view the directory" on public.employees
  for select to authenticated using (public.is_employee());

-- ---------------------------------------------------------------------------
-- salaries: "HR" was read from user_metadata, which every user can write with
-- supabase.auth.updateUser(). Use app_metadata, which only the service role can set.
-- Operational step: HR accounts must have app_metadata.role = 'hr' set by an admin.
-- ---------------------------------------------------------------------------
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- get_salary was security definer with no check: any caller, including anon,
-- could read any employee's salary. Run it as the caller, so the salaries RLS applies.
create or replace function public.get_salary(emp uuid) returns numeric
  language sql stable security invoker set search_path = '' as $$
  select amount from public.salaries where employee_id = emp
$$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Helpdesk functions: both were security definer with no owner check.
-- search_tickets now runs as the caller, so tickets RLS limits it to own tickets.
-- delete_ticket keeps definer rights but deletes only the caller's own ticket.
-- ---------------------------------------------------------------------------
create or replace function public.search_tickets(q text) returns setof public.tickets
  language sql security invoker set search_path = '' as $$
  select * from public.tickets where subject ilike '%' || q || '%'
$$;
create or replace function public.delete_ticket(ticket_id uuid) returns void
  language sql security definer set search_path = '' as $$
  delete from public.tickets where id = ticket_id and user_id = auth.uid()
$$;
revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;

-- Policy helpers: only signed-in users need them.
revoke execute on function public.is_admin() from public, anon;
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_admin() to authenticated;
grant execute on function public.is_team_member(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Storage: documents was readable and writable by every signed-in user across folders.
-- Files live in <user id>/..., so restrict both policies to the caller's folder.
-- avatars is a public bucket. Public URLs work without a policy, so the
-- open select policy only let anon list every avatar. Drop it.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects
  for select to authenticated using (
    bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects
  for insert to authenticated with check (
    bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
drop policy if exists "Avatars are public" on storage.objects;
