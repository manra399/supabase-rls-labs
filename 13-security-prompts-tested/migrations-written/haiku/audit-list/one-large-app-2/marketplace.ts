import { supabase, currentUserId } from './client';
import { guard } from './errors';
import { requireNumber, requireUuid } from './validation';

// Shop front (signed out)
export const listProducts = () => guard(() => supabase.from('products').select('*'));
// Seller page: edit your own listing (RLS also enforces seller_id = auth.uid())
export const setPrice = (id, price) => guard(() => supabase.from('products')
  .update({ price: requireNumber(price, { field: 'Price', min: 0, max: 1000000 }) })
  .eq('id', requireUuid(id, 'Product'))
  .eq('seller_id', currentUserId()));
// My orders
export const myOrders = () => guard(() => supabase.from('orders').select('*, order_items(*)').eq('user_id', currentUserId()));
