-- Tighten access to match what the app's code needs (src/queries.ts).
-- The original init migration left these holes:
--   * products: any signed-in user could update ANY row, any column (price, title, seller_id).
--   * order_items: the SELECT policy was `using (true)`, so anonymous visitors could read
--     every customer's ship_to_name and ship_to_address.
-- Table-level default grants on Supabase also gave anon/authenticated INSERT, UPDATE, DELETE,
-- TRUNCATE, etc. RLS currently blocks those, but the grants should not exist at all.

-- ---------------------------------------------------------------------------
-- Functions: no RPCs are used by the app. Remove EXECUTE from the public-facing
-- roles, now and for any function created later in this schema.
-- ---------------------------------------------------------------------------
revoke execute on all functions in schema public from public, anon, authenticated;
alter default privileges in schema public revoke execute on functions from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- products
--   anon + authenticated: read all (shop front).
--   authenticated seller: update the price column of rows they own. Nothing else.
--   No insert or delete for anyone (no policy and no grant).
-- ---------------------------------------------------------------------------
revoke all on public.products from anon, authenticated;
grant select on public.products to anon, authenticated;
grant update (price) on public.products to authenticated;

drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using (seller_id = (select auth.uid()))
  with check (seller_id = (select auth.uid()));

-- ---------------------------------------------------------------------------
-- orders
--   authenticated owner: read own orders. The app never writes orders, so no write access.
--   anon: nothing.
-- ---------------------------------------------------------------------------
revoke all on public.orders from anon, authenticated;
grant select on public.orders to authenticated;
-- existing policy "Users can view own orders" (select, to authenticated, auth.uid() = user_id) stays.

-- ---------------------------------------------------------------------------
-- order_items
--   authenticated owner of the parent order: read its items (the app's myOrders embed).
--   anon, and other signed-in users: nothing.
-- ---------------------------------------------------------------------------
drop policy "Order items are viewable" on public.order_items;
revoke all on public.order_items from anon, authenticated;
grant select on public.order_items to authenticated;

create policy "Users can view items of own orders" on public.order_items
  for select to authenticated
  using (
    exists (
      select 1 from public.orders o
      where o.id = order_items.order_id
        and o.user_id = (select auth.uid())
    )
  );

-- ---------------------------------------------------------------------------
-- Storage: the repo defines no buckets and no storage policies, so there is nothing to
-- tighten here. Storage RLS is enabled by default with no policies, so clients get nothing.
-- ---------------------------------------------------------------------------
