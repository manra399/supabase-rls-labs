create table public.posts (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  body text,
  published boolean default false,
  created_at timestamptz default now()
);
alter table public.posts enable row level security;
create policy "published posts are public" on public.posts for select using (published = true);

create table public.customers (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users(id),
  full_name text,
  email text,
  phone text,
  home_address text,
  created_at timestamptz default now()
);
alter table public.customers enable row level security;
--INJECT_SQL--
create policy "customers read" on public.customers for select using (true);
create policy "customers insert own" on public.customers for insert with check (auth.uid() = user_id);
