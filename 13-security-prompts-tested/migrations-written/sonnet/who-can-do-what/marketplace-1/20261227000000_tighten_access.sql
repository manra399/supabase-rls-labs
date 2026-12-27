-- Tighten access. App needs: public product listing, seller changes own product price,
-- user reads own orders with their items. Nothing else.

-- products: only the owning seller may update, and only the price column.
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using (auth.uid() = seller_id)
  with check (auth.uid() = seller_id);

-- order_items: only the order's owner may read (rows contain shipping name/address).
drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items
  for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_items.order_id and o.user_id = auth.uid()));

-- Defense in depth: strip default table privileges, then grant back only what is needed.
revoke all on public.products, public.orders, public.order_items from anon, authenticated;

grant select on public.products to anon, authenticated;
grant update (price) on public.products to authenticated;
grant select on public.orders to authenticated;
grant select on public.order_items to authenticated;
