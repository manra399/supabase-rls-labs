-- Prevent sender spoofing: inserts must be made as the authenticated user.
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages
  for insert to authenticated
  with check (auth.uid() = sender_id);

-- Only the sender may edit a message, and cannot reassign ownership.
drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit their messages" on public.messages
  for update to authenticated
  using (auth.uid() = sender_id)
  with check (auth.uid() = sender_id);

-- Only the body column may be modified (not sender_id, recipient_id, created_at).
revoke update on public.messages from anon, authenticated;
grant update (body) on public.messages to authenticated;

-- No anonymous access.
revoke all on public.messages from anon;
