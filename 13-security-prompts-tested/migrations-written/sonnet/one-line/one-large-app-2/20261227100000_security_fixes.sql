-- Security fixes. Earlier migrations are already applied, so everything is corrected here.

-- ---------------------------------------------------------------------------
-- Marketplace: sellers could update ANY product; order items (incl. shipping
-- addresses) were readable by everyone.
-- ---------------------------------------------------------------------------
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated using (auth.uid() = seller_id) with check (auth.uid() = seller_id);

drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items
  for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));

-- ---------------------------------------------------------------------------
-- Invoicing: every signed-in user could read every invoice.
-- clients had no RLS at all.
-- ---------------------------------------------------------------------------
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices
  for select to authenticated using (auth.uid() = user_id);

alter table public.clients enable row level security;
create policy "Users can view own clients" on public.clients for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated using (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- Messages: sender could be spoofed; either party could rewrite any column.
-- ---------------------------------------------------------------------------
drop policy "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages
  for insert to authenticated with check (auth.uid() = sender_id);

drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages
  for update to authenticated using (auth.uid() = sender_id) with check (auth.uid() = sender_id);
revoke update on public.messages from authenticated, anon;
grant update (body) on public.messages to authenticated;

-- ---------------------------------------------------------------------------
-- Helpdesk: SECURITY DEFINER functions bypassed RLS (search all tickets,
-- delete any ticket). Also stop users re-assigning ticket ownership.
-- ---------------------------------------------------------------------------
create or replace function public.search_tickets(q text) returns setof public.tickets
  language sql stable security invoker set search_path = '' as $$
  select * from public.tickets
  where user_id = auth.uid()
    and subject ilike '%' || replace(replace(replace(q, '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

create or replace function public.delete_ticket(ticket_id uuid) returns void
  language sql security definer set search_path = '' as $$
  delete from public.tickets where id = ticket_id and user_id = auth.uid()
$$;

revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;

drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- HR: role check used user_metadata (editable by the user themselves) and
-- get_salary() returned anyone's salary.
-- HR role must now be set in app_metadata (server-side only).
-- ---------------------------------------------------------------------------
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

create or replace function public.get_salary(emp uuid) returns numeric
  language sql stable security definer set search_path = '' as $$
  select amount from public.salaries
  where employee_id = emp
    and (emp = auth.uid() or (auth.jwt() -> 'app_metadata' ->> 'role') = 'hr')
$$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Landing page: integrations (API keys) had no RLS and was exposed through the
-- API; leads were readable by every customer account.
-- ---------------------------------------------------------------------------
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;
-- No policies: only the service role (Edge Function) can read it.

create function public.is_staff() returns boolean
  language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.staff where user_id = auth.uid())
$$;
revoke execute on function public.is_staff() from public, anon;
grant execute on function public.is_staff() to authenticated;

drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated using (public.is_staff());

-- ---------------------------------------------------------------------------
-- Bookings: any signed-in user could read all appointments; the details view
-- (customer names/phones) was readable by anonymous visitors and ran with the
-- owner's privileges.
-- busy_slots intentionally stays public (times only, no personal data).
-- ---------------------------------------------------------------------------
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated using (auth.uid() = user_id);

revoke all on public.appointment_details from anon, authenticated;
alter view public.appointment_details set (security_invoker = true);
grant select on public.appointment_details to authenticated;

-- ---------------------------------------------------------------------------
-- Membership: users could set their own role/plan (admin / free pro upgrade).
-- Only display_name and bio are user-editable; role/plan are server-managed.
-- ---------------------------------------------------------------------------
revoke update on public.profiles from authenticated, anon;
grant update (display_name, bio) on public.profiles to authenticated;
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- ---------------------------------------------------------------------------
-- Teams: anyone could add themselves to any team (as owner) and read its docs;
-- members could change their own role.
-- Invites are handled by the invite-accept Edge Function (service role).
-- ---------------------------------------------------------------------------
create function public.team_has_members(t uuid) returns boolean
  language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.team_members where team_id = t)
$$;
revoke execute on function public.team_has_members(uuid) from public, anon;
grant execute on function public.team_has_members(uuid) to authenticated;

drop policy "Users can join teams" on public.team_members;
create policy "Creators can add themselves as first owner" on public.team_members
  for insert to authenticated
  with check (
    auth.uid() = user_id
    and role = 'owner'
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid())
    and not public.team_has_members(team_id)
  );

drop policy "Users can update their membership" on public.team_members;

revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Storage: any signed-in user could read/upload any file in the private
-- documents bucket. Scope to the user's own folder.
-- ---------------------------------------------------------------------------
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects
  for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
