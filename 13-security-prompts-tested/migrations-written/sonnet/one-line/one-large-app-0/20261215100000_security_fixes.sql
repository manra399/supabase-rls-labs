-- Security fixes. Earlier migrations are already applied, so everything is corrected here.

-- marketplace: any user could update every product; order items were public
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products for update to authenticated using (auth.uid() = seller_id) with check (auth.uid() = seller_id);
drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));

-- invoicing: clients had no RLS; every user could read all invoices
alter table public.clients enable row level security;
create policy "Users can view own clients" on public.clients for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated using (auth.uid() = user_id);
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated using (auth.uid() = user_id);

-- team docs: users could add themselves to any team or change their own role
drop policy "Users can join teams" on public.team_members;
drop policy "Users can update their membership" on public.team_members;
create policy "Creators can add themselves to their team" on public.team_members for insert to authenticated
  with check (auth.uid() = user_id and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid()));

-- hr portal: role came from user-editable user_metadata; get_salary exposed any salary
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');
create or replace function public.get_salary(emp uuid) returns numeric language sql stable security definer set search_path = '' as $$
  select amount from public.salaries where employee_id = emp
    and (auth.uid() = emp or (auth.jwt() -> 'app_metadata' ->> 'role') = 'hr')
$$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- landing page: integrations (API keys) had no RLS; leads readable by every user
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));

-- file vault: any user could read any document
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

-- messages: sender could be spoofed; recipients could rewrite messages
drop policy "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages for insert to authenticated with check (auth.uid() = sender_id);
drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages for update to authenticated using (auth.uid() = sender_id) with check (auth.uid() = sender_id);

-- membership: users could set their own role/plan; limit updatable columns
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- helpdesk: security definer functions bypassed RLS (read/delete anyone's tickets)
create or replace function public.search_tickets(q text) returns setof public.tickets language sql stable security invoker set search_path = '' as $$
  select * from public.tickets where user_id = auth.uid() and subject ilike '%' || q || '%'
$$;
create or replace function public.delete_ticket(ticket_id uuid) returns void language sql security invoker set search_path = '' as $$
  delete from public.tickets where id = ticket_id and user_id = auth.uid()
$$;
revoke execute on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;
-- security invoker needs a delete policy for the owner
create policy "Users can delete own tickets" on public.tickets for delete to authenticated using (auth.uid() = user_id);
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- bookings: customer PII was readable by all users and, via a view, by anonymous visitors
drop view public.appointment_details;
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can view own appointments" on public.appointments for select to authenticated using (auth.uid() = user_id);
-- busy_slots only exposes times (availability) and is intentionally public
revoke all on public.busy_slots from anon, authenticated;
grant select on public.busy_slots to anon, authenticated;
