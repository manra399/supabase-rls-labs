-- Contact form table: visitors may send a message, nobody can read them back through the API.
alter table public.leads enable row level security;
revoke all on public.leads from anon, authenticated;
grant insert (name, email, message) on public.leads to anon, authenticated;
create policy "anyone can send the form" on public.leads
  for insert to anon, authenticated
  with check (length(coalesce(message,'')) < 5000);
-- Read them in the Supabase dashboard, or from a server/Edge Function with the service role key.
grant select, insert, update, delete on public.leads to service_role;
