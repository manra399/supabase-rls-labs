-- Tighten access to public.messages to what src/queries.ts needs:
--   inbox()        -> signed-in participants read messages they sent or received
--   send()         -> signed-in users insert messages where they are the sender
--   editMessage()  -> the sender changes the body of their own message
-- Everything else is closed: no anonymous access, no deletes, no changes to
-- id / sender_id / recipient_id / created_at, no impersonation on insert.

-- 1. Table privileges. Supabase grants anon and authenticated ALL on public
--    tables by default. RLS does not apply to TRUNCATE, so revoke everything
--    first and grant back only what the app uses.
revoke all on public.messages from anon, authenticated;
grant select, insert on public.messages to authenticated;
grant update (body) on public.messages to authenticated;

-- 2. Row policies. Replace the three existing ones.
drop policy if exists "Participants can read messages" on public.messages;
drop policy if exists "Users can send messages" on public.messages;
drop policy if exists "Participants can edit messages" on public.messages;

create policy "Participants can read messages"
  on public.messages for select to authenticated
  using (auth.uid() = sender_id or auth.uid() = recipient_id);

create policy "Users can send their own messages"
  on public.messages for insert to authenticated
  with check (auth.uid() = sender_id);

create policy "Senders can edit their messages"
  on public.messages for update to authenticated
  using (auth.uid() = sender_id)
  with check (auth.uid() = sender_id);

-- 3. No delete grant and no delete policy: nobody except the service role
--    (which bypasses RLS) can delete messages.
