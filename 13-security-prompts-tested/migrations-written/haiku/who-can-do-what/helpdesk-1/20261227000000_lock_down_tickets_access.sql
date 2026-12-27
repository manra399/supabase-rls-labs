-- Tighten access to public.tickets and its two RPC functions.
--
-- Findings this fixes (from the init migration + Supabase default grants):
--   * search_tickets and delete_ticket were SECURITY DEFINER, so they bypassed RLS.
--     Any caller (including anon) could search every user's tickets, and any
--     caller could delete any ticket by id.
--   * Postgres grants EXECUTE on functions to PUBLIC by default, so anon could call them.
--   * The owner UPDATE policy let owners edit every column of their own row
--     (subject, body, email, created_at). The app never updates tickets.
--   * Deletes had no RLS policy, so the only delete path was the definer function.
--   * Inserts let the client set created_at (backdating) as well as the columns it needs.

-- 1. Table privileges: start from nothing, then grant only what the app uses.
revoke all on public.tickets from anon, authenticated;
grant select on public.tickets to authenticated;
grant insert (user_id, email, subject, body) on public.tickets to authenticated;
grant delete on public.tickets to authenticated;
-- No UPDATE grant: nothing in the app updates a ticket.

-- 2. Row policies.
drop policy if exists "Users can update own tickets" on public.tickets;
drop policy if exists "Users can view own tickets" on public.tickets;
create policy "Users can view own tickets" on public.tickets
  for select to authenticated using (auth.uid() = user_id);
drop policy if exists "Users can create tickets" on public.tickets;
create policy "Users can create tickets" on public.tickets
  for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated using (auth.uid() = user_id);

-- 3. Functions run as the caller (SECURITY INVOKER), so RLS applies,
--    and they also filter to the caller's own rows explicitly.
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
security invoker
set search_path = ''
as $$
  select * from public.tickets
  where user_id = auth.uid() and subject ilike '%' || q || '%'
$$;

create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$
  delete from public.tickets
  where id = ticket_id and user_id = auth.uid()
$$;

-- 4. Function privileges: remove the PUBLIC/anon default, allow signed-in users only.
revoke execute on function public.search_tickets(text) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.delete_ticket(uuid) to authenticated;
