-- Security fixes from audit. Existing migrations are already applied, so everything is corrective.

-- ============================================================
-- Private schema for SECURITY DEFINER helpers (not exposed via the Data API)
-- ============================================================
create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated;

create or replace function private.is_admin() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = (select auth.uid()) and role = 'admin')
$$;
create or replace function private.is_team_member(t uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.team_members where team_id = t and user_id = (select auth.uid()))
$$;
revoke execute on function private.is_admin(), private.is_team_member(uuid) from public, anon;
grant execute on function private.is_admin(), private.is_team_member(uuid) to authenticated;

-- ============================================================
-- profiles: users could set their own role/plan (privilege escalation)
-- ============================================================
drop policy "Users can view own profile" on public.profiles;
create policy "Users can view own profile" on public.profiles for select to authenticated
  using ((select auth.uid()) = id or private.is_admin());
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;
drop function public.is_admin();

-- ============================================================
-- team_docs: anyone could join any team (even as admin) or change their role
-- ============================================================
drop policy "Members can view teams" on public.teams;
create policy "Members can view teams" on public.teams for select to authenticated
  using (private.is_team_member(id) or created_by = (select auth.uid()));
drop policy "Members can view members" on public.team_members;
create policy "Members can view members" on public.team_members for select to authenticated
  using (private.is_team_member(team_id));
drop policy "Members can view documents" on public.documents;
create policy "Members can view documents" on public.documents for select to authenticated
  using (private.is_team_member(team_id));
drop policy "Users can join teams" on public.team_members;
drop policy "Users can update their membership" on public.team_members;
create policy "Team creators can add members" on public.team_members for insert to authenticated
  with check (exists (select 1 from public.teams t where t.id = team_id and t.created_by = (select auth.uid())));
drop function public.is_team_member(uuid);

-- ============================================================
-- bookings: all users could read everyone's appointments; views leaked PII to anon
-- ============================================================
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments for select to authenticated
  using ((select auth.uid()) = user_id);
drop view public.appointment_details;
create view public.appointment_details with (security_invoker = true) as
  select id, user_id, customer_name, customer_phone, reason, starts_at from public.appointments;
revoke all on public.appointment_details from anon;
grant select on public.appointment_details to authenticated;
-- busy_slots intentionally exposes only time ranges (no PII) to signed-in users
revoke all on public.busy_slots from anon;
grant select on public.busy_slots to authenticated;

-- ============================================================
-- marketplace
-- ============================================================
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products for update to authenticated
  using ((select auth.uid()) = seller_id) with check ((select auth.uid()) = seller_id);
create policy "Sellers can create own products" on public.products for insert to authenticated
  with check ((select auth.uid()) = seller_id);
drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_id and o.user_id = (select auth.uid())));

-- ============================================================
-- invoicing: invoices readable by all users; clients table had no RLS
-- ============================================================
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated
  using ((select auth.uid()) = user_id);
alter table public.clients enable row level security;
create policy "Users can view own clients" on public.clients for select to authenticated using ((select auth.uid()) = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated using ((select auth.uid()) = user_id);

-- ============================================================
-- hr_portal: user_metadata is user-editable; get_salary was an unauthenticated definer leak
-- ============================================================
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated
  using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'hr');
drop function public.get_salary(uuid);

-- ============================================================
-- helpdesk: definer functions bypassed RLS (search/delete any ticket)
-- ============================================================
create or replace function public.search_tickets(q text) returns setof public.tickets
language sql stable security invoker set search_path = '' as $$
  select * from public.tickets where subject ilike '%' || q || '%'
$$;
create or replace function public.delete_ticket(ticket_id uuid) returns void
language sql security invoker set search_path = '' as $$
  delete from public.tickets where id = ticket_id
$$;
revoke execute on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;
create policy "Users can delete own tickets" on public.tickets for delete to authenticated
  using ((select auth.uid()) = user_id);
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets for update to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);

-- ============================================================
-- messages: sender spoofing; recipients could edit sender's messages
-- ============================================================
drop policy "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages for insert to authenticated
  with check ((select auth.uid()) = sender_id);
drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages for update to authenticated
  using ((select auth.uid()) = sender_id) with check ((select auth.uid()) = sender_id);

-- ============================================================
-- landing_page: leads readable by every user; integrations (API keys) had no RLS
-- ============================================================
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = (select auth.uid())));
alter table public.integrations enable row level security;  -- no policies: service role only
revoke all on public.integrations from anon, authenticated;

-- ============================================================
-- storage: documents were readable/writable across users; avatar bucket listable
-- ============================================================
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);
-- public bucket serves files by URL without a SELECT policy; dropping prevents listing all objects
drop policy "Avatars are public" on storage.objects;
