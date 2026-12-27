-- Security fixes for public.messages.
--
-- 1. INSERT: the original policy used `with check (true)`, so any signed-in user
--    could insert a message with an arbitrary sender_id (impersonation).
--    Require the sender to be the caller.
--
-- 2. UPDATE: the original policy let the RECIPIENT edit the body of a message
--    they received, and let anyone who was a participant change sender_id /
--    recipient_id. The UI only offers edit on messages you sent, so restrict
--    updates to the sender and pin the row's ownership columns.

-- Insert: caller must be the sender.
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages"
  on public.messages
  for insert
  to authenticated
  with check (auth.uid() = sender_id);

-- Update: only the original sender, and the row must remain theirs.
drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit their messages"
  on public.messages
  for update
  to authenticated
  using (auth.uid() = sender_id)
  with check (auth.uid() = sender_id);

-- Column-level privilege: only `body` may be changed. sender_id, recipient_id
-- and created_at become immutable through the API even if a policy allows the row.
revoke update on public.messages from authenticated;
grant update (body) on public.messages to authenticated;

-- Defense in depth: anonymous (unauthenticated) clients get no access at all.
revoke all on public.messages from anon;
