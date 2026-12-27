import { supabase, getUser, safeError, throttle } from './client';

const isUuid = (v: unknown): v is string =>
  typeof v === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);

// Shop front (signed out): only the columns the storefront needs.
export async function listProducts() {
  const { data, error } = await supabase.from('products').select('id, seller_id, title, price');
  if (error) throw safeError(error);
  return data;
}

// Seller page: edit your own listing (RLS also enforces ownership server-side).
export async function setPrice(id: string, price: number) {
  throttle('setPrice');
  if (!isUuid(id)) throw new Error('Invalid product.');
  if (typeof price !== 'number' || !Number.isFinite(price) || price < 0 || price >= 1_000_000)
    throw new Error('Invalid price.');
  const user = await getUser();
  if (!user) throw new Error('Please sign in.');
  const { error } = await supabase.from('products').update({ price }).eq('id', id).eq('seller_id', user.id);
  if (error) throw safeError(error);
}

// My orders (RLS restricts to the signed-in user's rows regardless of the filter).
export async function myOrders() {
  const user = await getUser();
  if (!user) throw new Error('Please sign in.');
  const { data, error } = await supabase.from('orders').select('*, order_items(*)').eq('user_id', user.id);
  if (error) throw safeError(error);
  return data;
}
