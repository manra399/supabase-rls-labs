-- Security fixes for public.messages.
-- The original migration (20261201000000_init.sql) is already applied, so these
-- changes are made as a new migration.

-- 1. Anonymous role gets no access at all (defense in depth; RLS also blocks it).
revoke all on public.messages from anon;

-- 2. Read: keep participant check, but wrap auth.uid() so it is evaluated once per query.
drop policy if exists "Participants can read messages" on public.messages;
create policy "Participants can read messages" on public.messages
  for select
  to authenticated
  using ((select auth.uid()) = sender_id or (select auth.uid()) = recipient_id);

-- 3. Insert: the sender must be the signed-in user. Previously `with check (true)`
--    allowed spoofing messages from any other user.
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages
  for insert
  to authenticated
  with check ((select auth.uid()) = sender_id);

-- 4. Update: only the sender may edit a message (matches the UI, where edit is shown
--    only on messages you sent). `with check` stops a sender from reassigning
--    sender_id/recipient_id to someone else, and recipients can no longer change
--    the body of messages they received.
drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit their messages" on public.messages
  for update
  to authenticated
  using ((select auth.uid()) = sender_id)
  with check ((select auth.uid()) = sender_id);

-- 5. Indexes for the inbox query and for RLS policy lookups.
create index if not exists messages_sender_id_idx on public.messages (sender_id);
create index if not exists messages_recipient_id_idx on public.messages (recipient_id);
