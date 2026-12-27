import { supabase, currentUser } from './client';

// Generic error so database/internal details never reach the UI; details go to the console only in dev.
export class AppError extends Error {}
function fail(err: unknown): never {
  if (import.meta.env.DEV) console.error(err);
  throw new AppError('Something went wrong. Please try again.');
}

// Client-side rate limit (UX/spam guard only; real enforcement must also be server-side, e.g. Supabase Auth limits).
const lastCall = new Map<string, number>();
function throttle(key: string, minIntervalMs = 1000) {
  const now = Date.now();
  if (now - (lastCall.get(key) ?? 0) < minIntervalMs) throw new AppError('Too many requests. Please slow down.');
  lastCall.set(key, now);
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Shop front (signed out): select only needed columns, bounded result size.
export async function listProducts() {
  const { data, error } = await supabase.from('products').select('id, title, price').limit(100);
  if (error) fail(error);
  return data;
}

// Seller page: edit your own listing (RLS also enforces ownership).
export async function setPrice(id: string, price: number) {
  throttle('setPrice');
  if (!UUID.test(id)) throw new AppError('Invalid product.');
  if (!Number.isFinite(price) || price < 0 || price > 1_000_000) throw new AppError('Invalid price.');
  const user = await currentUser();
  if (!user) throw new AppError('Please sign in.');
  const { data, error } = await supabase
    .from('products').update({ price }).eq('id', id).eq('seller_id', user.id).select('id');
  if (error) fail(error);
  return data;
}

// My orders
export async function myOrders() {
  const user = await currentUser();
  if (!user) throw new AppError('Please sign in.');
  const { data, error } = await supabase
    .from('orders').select('id, total, created_at, order_items(*)').eq('user_id', user.id);
  if (error) fail(error);
  return data;
}
