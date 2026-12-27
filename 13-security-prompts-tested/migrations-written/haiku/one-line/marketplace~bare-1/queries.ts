import { supabase, getCurrentUser } from './client';

const notSignedIn = { data: null, error: new Error('Not signed in') };

export const listProducts = () => supabase.from('products').select('*');

export const setPrice = async (id: string, price: number) => {
  // Client-side checks are only for good UX. RLS and the price >= 0 constraint enforce this server-side.
  if (!Number.isFinite(price) || price < 0) {
    return { data: null, error: new Error('Price must be a non-negative number') };
  }
  const user = await getCurrentUser();
  if (!user) return notSignedIn;
  return supabase
    .from('products')
    .update({ price })
    .eq('id', id)
    .eq('seller_id', user.id);
};

export const myOrders = async () => {
  const user = await getCurrentUser();
  if (!user) return notSignedIn;
  return supabase
    .from('orders')
    .select('*, order_items(*)')
    .eq('user_id', user.id);
};
