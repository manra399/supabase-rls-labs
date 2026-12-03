-- 1. Undo the quick fixes, if they were applied
alter table public.profiles enable row level security;
drop policy if exists "Enable insert for all" on public.profiles;
drop policy if exists "Enable read access for all users" on public.profiles;

-- 2. Owner-only policies (skip any you already have)
drop policy if exists "own row read" on public.profiles;
create policy "own row read" on public.profiles
  for select to authenticated using ((select auth.uid()) = id);
drop policy if exists "own row update" on public.profiles;
create policy "own row update" on public.profiles
  for update to authenticated
  using ((select auth.uid()) = id) with check ((select auth.uid()) = id);

-- 3. The trigger runs as the function's owner, with a pinned search path
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, email, full_name)
  values (new.id, new.email, new.raw_user_meta_data->>'full_name');
  return new;
end;
$$;

revoke execute on function public.handle_new_user() from public, anon, authenticated;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();
