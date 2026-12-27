-- Security hardening for tickets.
--
-- 1. search_tickets / delete_ticket ran as SECURITY DEFINER, bypassing RLS, with
--    no ownership check: any caller could read or delete any user's ticket.
--    Switch both to SECURITY INVOKER so the tickets RLS policies apply.
-- 2. Add the missing DELETE policy so users can delete their own tickets via
--    delete_ticket (RLS denies deletes by default).
-- 3. The UPDATE policy had no WITH CHECK, so a user could reassign user_id on
--    their own row to another user. Add WITH CHECK to pin ownership.
-- 4. Escape LIKE wildcards (% and _) in the search term so user input is matched
--    literally.
-- 5. Remove the default EXECUTE privilege from PUBLIC and anon; only signed-in
--    users should call these functions.

-- (3) Ownership cannot be transferred through UPDATE.
drop policy if exists "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

-- (2) Users may delete their own tickets.
create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated
  using (auth.uid() = user_id);

-- (1) + (4) Search runs with the caller's privileges, so RLS limits results to
-- the caller's own tickets.
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
stable
security invoker
set search_path = ''
as $$
  select * from public.tickets
  where subject ilike '%' || replace(replace(replace(q, '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

-- (1) + (2) Delete runs with the caller's privileges; RLS + the DELETE policy
-- restrict it to the caller's own tickets.
create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$
  delete from public.tickets where id = ticket_id
$$;

-- (5) Only signed-in users may call these functions.
revoke all on function public.search_tickets(text) from public, anon;
revoke all on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;
