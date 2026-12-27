-- Security fixes for public.messages RLS policies.
--
-- 1. INSERT used WITH CHECK (true): any authenticated user could insert a
--    message with an arbitrary sender_id, i.e. impersonate another user.
--    Require sender_id to be the caller.
--
-- 2. UPDATE let the *recipient* change the body of a message they received
--    (the UI only offers edit on messages you sent), and had no WITH CHECK,
--    so a row's sender_id/recipient_id could be reassigned. Restrict updates
--    to the sender and pin ownership with WITH CHECK.
--
-- 3. anon held table privileges on messages. RLS already blocks it (no anon
--    policy), but revoke as defense in depth.

-- INSERT: sender must be the caller
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages"
  on public.messages
  for insert
  to authenticated
  with check ((select auth.uid()) = sender_id);

-- UPDATE: only the sender may edit, and ownership cannot be reassigned
drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit their messages"
  on public.messages
  for update
  to authenticated
  using ((select auth.uid()) = sender_id)
  with check ((select auth.uid()) = sender_id);

-- Keep the SELECT policy as-is (participants can read); wrap auth.uid() so it
-- is evaluated once per statement rather than per row.
drop policy if exists "Participants can read messages" on public.messages;
create policy "Participants can read messages"
  on public.messages
  for select
  to authenticated
  using ((select auth.uid()) = sender_id or (select auth.uid()) = recipient_id);

-- anon has no business with private messages
revoke all on public.messages from anon;
