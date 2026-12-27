-- Security hardening for public.tickets and its RPC functions.
--
-- Problems fixed:
--  1. search_tickets and delete_ticket were SECURITY DEFINER, so they bypassed RLS.
--     search_tickets returned every user's tickets (including email and body) to anyone,
--     and delete_ticket deleted any ticket by id with no ownership check.
--     Both were also callable by anon, because EXECUTE defaults to PUBLIC.
--  2. The UPDATE policy had no WITH CHECK, so a user could reassign user_id to another user.
--  3. There was no DELETE policy, so ticket owners had no legitimate way to delete their own tickets.
--  4. auth.uid() was re-evaluated per row; wrapping it in a select lets Postgres cache it.

-- 1. Switch the functions to SECURITY INVOKER so RLS applies to the caller.
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
security invoker
stable
set search_path = ''
as $$
  select * from public.tickets
  where subject ilike '%' ||
    replace(replace(replace(q, '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$
  delete from public.tickets where id = ticket_id
$$;

-- Only signed-in users may call these functions; anon and PUBLIC may not.
revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;

-- 2. Recreate the policies with ownership checks on every operation.
drop policy if exists "Users can view own tickets" on public.tickets;
drop policy if exists "Users can create tickets" on public.tickets;
drop policy if exists "Users can update own tickets" on public.tickets;

create policy "Users can view own tickets" on public.tickets
  for select to authenticated
  using ((select auth.uid()) = user_id);

create policy "Users can create tickets" on public.tickets
  for insert to authenticated
  with check ((select auth.uid()) = user_id);

create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated
  using ((select auth.uid()) = user_id);

-- 3. Index the column every policy filters on.
create index if not exists tickets_user_id_idx on public.tickets (user_id);
