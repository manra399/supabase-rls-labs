import { supabase } from './client';
import { getCurrentUser } from './auth';
import { isUuid, parsePrice } from './validation';
import { toUserError } from './errors';

// Every function returns { data, error } with error already safe to display.
type Result<T> = { data: T | null; error: string | null };

const fail = <T>(error: string): Result<T> => ({ data: null, error });

// Shop front (signed out). Explicit columns; no need to fetch more than the page shows.
export async function listProducts(): Promise<Result<unknown[]>> {
  const { data, error } = await supabase.from('products').select('id, seller_id, title, price');
  if (error) return fail(toUserError(error));
  return { data, error: null };
}

// Seller page: change the price of a listing you own.
// RLS and the column grant enforce ownership and column limits; the eq() filters
// are kept as a second check.
export async function setPrice(id: unknown, price: unknown): Promise<Result<unknown[]>> {
  if (!isUuid(id)) return fail('Invalid product.');
  const cleanPrice = parsePrice(price);
  if (cleanPrice === null) return fail('Enter a price between 0.01 and 1,000,000 with up to two decimals.');

  const user = await getCurrentUser();
  if (!user) return fail('Please sign in to continue.');

  const { data, error } = await supabase
    .from('products')
    .update({ price: cleanPrice })
    .eq('id', id)
    .eq('seller_id', user.id)
    .select('id, price');

  if (error) return fail(toUserError(error));
  // Empty result means the product does not exist or is not yours. Same message for both.
  if (!data || data.length === 0) return fail('Product not found.');
  return { data, error: null };
}

// My orders. RLS limits results to the signed-in user's orders.
export async function myOrders(): Promise<Result<unknown[]>> {
  const user = await getCurrentUser();
  if (!user) return fail('Please sign in to continue.');

  const { data, error } = await supabase
    .from('orders')
    .select('*, order_items(*)')
    .eq('user_id', user.id);

  if (error) return fail(toUserError(error));
  return { data, error: null };
}
