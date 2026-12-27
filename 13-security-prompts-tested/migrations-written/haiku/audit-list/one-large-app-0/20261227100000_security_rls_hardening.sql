-- Security hardening: row level security, column privileges and function authorization.
-- Earlier migrations are already applied and are not edited; every fix is made here.

-- ---------------------------------------------------------------------------
-- 0. Safety net: any public table created without RLS gets it enabled.
--    Tables with no policy deny all client access until a policy is added.
-- ---------------------------------------------------------------------------
do $$
declare r record;
begin
  for r in select schemaname, tablename from pg_tables where schemaname = 'public' and rowsecurity = false loop
    execute format('alter table %I.%I enable row level security', r.schemaname, r.tablename);
  end loop;
end $$;

-- ---------------------------------------------------------------------------
-- 1. integrations stores third-party API keys. Only the service role may read it.
--    It had no RLS, so anyone with the public anon key could read every key.
-- ---------------------------------------------------------------------------
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- ---------------------------------------------------------------------------
-- 2. clients (created in add_invoicing) had no RLS, exposing every customer's
--    name, email, phone and address to anyone.
-- ---------------------------------------------------------------------------
alter table public.clients enable row level security;
create policy "Users can view own clients" on public.clients for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated using (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- 3. Role checks must not read user_metadata: any signed-in user can edit their
--    own user_metadata, so the HR policy could be granted to themselves.
--    Roles now come from public.profiles, which users can no longer change (see 4).
-- ---------------------------------------------------------------------------
create or replace function public.has_role(r text) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = r)
$$;
revoke execute on function public.has_role(text) from public, anon;
grant execute on function public.has_role(text) to authenticated;

revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated using (public.has_role('hr'));

-- get_salary ran as its owner and returned any employee's salary to any caller.
-- As SECURITY INVOKER it goes through the salaries RLS policies.
create or replace function public.get_salary(emp uuid) returns numeric
language sql stable security invoker set search_path = '' as $$
  select amount from public.salaries where employee_id = emp
$$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- 4. profiles: users could set their own role = 'admin' and plan = 'pro'.
--    Only display_name and bio are user-editable. role and plan are changed by
--    the service role (Stripe webhook, admin tooling).
-- ---------------------------------------------------------------------------
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- ---------------------------------------------------------------------------
-- 5. Storage: every signed-in user could list and open every file in 'documents',
--    and upload into any folder. Scope both to the user's own folder.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can view documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

drop policy if exists "Users can upload documents" on storage.objects;
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

-- ---------------------------------------------------------------------------
-- 6. Team membership: anyone could insert themselves into any team with any
--    role, and update their own role to 'owner'.
--    Now a team creator may add only themselves as owner. Invites go through the
--    service-role Edge Function. Members may leave a team. No role updates.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;

create policy "Creators can add themselves as owner" on public.team_members for insert to authenticated
  with check (
    user_id = auth.uid()
    and role = 'owner'
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid())
  );
create policy "Members can leave a team" on public.team_members for delete to authenticated
  using (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- 7. Marketplace: any signed-in user could edit any product, and anyone could
--    read every order line, including buyers' shipping names and addresses.
-- ---------------------------------------------------------------------------
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products for update to authenticated
  using (auth.uid() = seller_id) with check (auth.uid() = seller_id);

drop policy if exists "Order items are viewable" on public.order_items;
create policy "Buyers can view own order items" on public.order_items for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));

-- ---------------------------------------------------------------------------
-- 8. Messages: senders could forge sender_id, and either participant could
--    rewrite the body of a message. Only the sender may edit, and only the body.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages as themselves" on public.messages for insert to authenticated
  with check (auth.uid() = sender_id);

drop policy if exists "Participants can edit messages" on public.messages;
revoke update on public.messages from anon, authenticated;
grant update (body) on public.messages to authenticated;
create policy "Senders can edit own messages" on public.messages for update to authenticated
  using (auth.uid() = sender_id) with check (auth.uid() = sender_id);

-- ---------------------------------------------------------------------------
-- 9. Leads: any signed-in user could read every contact-form submission.
--    Only staff (rows in public.staff) may read them. Anonymous insert stays for
--    the contact form.
-- ---------------------------------------------------------------------------
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));

-- ---------------------------------------------------------------------------
-- 10. Invoices: every signed-in user could read every invoice. Invoices may only
--     reference the user's own clients.
-- ---------------------------------------------------------------------------
drop policy if exists "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated
  using (auth.uid() = user_id);

drop policy if exists "Users can create invoices" on public.invoices;
create policy "Users can create own invoices" on public.invoices for insert to authenticated
  with check (
    auth.uid() = user_id
    and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid()))
  );

-- ---------------------------------------------------------------------------
-- 11. Bookings: "Logged in users can read appointments" exposed every customer's
--     name and phone number to every signed-in user. The appointment_details view
--     ran as its owner, bypassing RLS, and was readable by anon.
-- ---------------------------------------------------------------------------
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can view own appointments" on public.appointments for select to authenticated
  using (auth.uid() = user_id);

drop view if exists public.appointment_details;
create view public.appointment_details with (security_invoker = true) as
  select a.id, a.user_id, a.customer_name, a.customer_phone, a.reason, a.starts_at from public.appointments a;
revoke all on public.appointment_details from anon, authenticated;
grant select on public.appointment_details to authenticated;

-- busy_slots exposes only start and end times (no names, phones or user ids), so the
-- public booking page can still show taken slots.
revoke all on public.busy_slots from anon, authenticated;
grant select on public.busy_slots to anon, authenticated;

-- ---------------------------------------------------------------------------
-- 12. Helpdesk: search_tickets and delete_ticket ran as owner with no owner check,
--     so any caller (including anon) could search and delete every user's tickets.
--     Rewritten as SECURITY INVOKER and scoped to auth.uid().
-- ---------------------------------------------------------------------------
drop function if exists public.search_tickets(text);
drop function if exists public.delete_ticket(uuid);

create function public.search_tickets(q text) returns setof public.tickets
language sql stable security invoker set search_path = '' as $$
  select * from public.tickets
  where user_id = auth.uid()
    and subject ilike '%' || replace(replace(replace(left(coalesce(q, ''), 200), '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

create function public.delete_ticket(ticket_id uuid) returns void
language sql security invoker set search_path = '' as $$
  delete from public.tickets where id = ticket_id and user_id = auth.uid()
$$;

revoke execute on function public.search_tickets(text) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.delete_ticket(uuid) to authenticated;

drop policy if exists "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets for update to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own tickets" on public.tickets for delete to authenticated
  using (auth.uid() = user_id);
