-- Tighten access to products, orders and order_items.
-- 20261201000000_init.sql is already applied, so this file changes things on top of it.
--
-- Intended access (matches src/queries.ts):
--   products:    anyone (incl. signed out) reads; the seller updates only the price of their own rows.
--   orders:      a signed-in user reads only their own orders. No client writes.
--   order_items: a signed-in user reads only items belonging to their own orders. No client writes.
--
-- Table grants are also reset: Supabase grants anon/authenticated full table privileges by default,
-- and RLS alone would be the only thing stopping writes. Remove the privileges that are not needed.

-- ---------- products ----------
-- Old policy let any signed-in user update any row, including seller_id and title.
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using (seller_id = auth.uid())
  with check (seller_id = auth.uid());

revoke all on public.products from anon, authenticated;
grant select on public.products to anon, authenticated;
-- Only price is editable by the seller (the app's setPrice changes nothing else).
grant update (price) on public.products to authenticated;

-- ---------- orders ----------
-- Existing policy "Users can view own orders" (select, to authenticated, auth.uid() = user_id) stays.
revoke all on public.orders from anon, authenticated;
grant select on public.orders to authenticated;

-- ---------- order_items ----------
-- Old policy exposed every order's items (incl. ship_to_name / ship_to_address) to everyone.
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view items of own orders" on public.order_items
  for select to authenticated
  using (
    exists (
      select 1 from public.orders o
      where o.id = order_items.order_id
        and o.user_id = auth.uid()
    )
  );

revoke all on public.order_items from anon, authenticated;
grant select on public.order_items to authenticated;
