import { supabase, getUser } from './client';

// Public booking page (signed out): only which times are taken
export const busySlots = () => supabase.from('busy_slots').select('starts_at, ends_at');

// RLS already restricts rows to the caller; the explicit filter is defence in depth.
export const myAppointments = async () => {
  const user = await getUser();
  if (!user) return { data: null, error: new Error('Please sign in.') };
  return supabase.from('appointments')
    .select('id, customer_name, customer_phone, reason, starts_at, ends_at')
    .eq('user_id', user.id);
};
export const myDetails = async () => {
  const user = await getUser();
  if (!user) return { data: null, error: new Error('Please sign in.') };
  return supabase.from('appointment_details').select('*').eq('user_id', user.id);
};

// Validate/sanitize on the client for UX; the database re-enforces via constraints.
const clean = (s: unknown, max: number) =>
  String(s ?? '').replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, max);

export const book = async (a: {
  customer_name: string; customer_phone?: string; reason?: string; starts_at: string; ends_at: string;
}) => {
  const user = await getUser();
  if (!user) return { data: null, error: new Error('Please sign in.') };
  const starts = new Date(a.starts_at), ends = new Date(a.ends_at);
  const name = clean(a.customer_name, 100);
  const phone = clean(a.customer_phone, 25);
  if (!name) return { data: null, error: new Error('Name is required.') };
  if (phone && !/^[0-9+()\-. ]{5,25}$/.test(phone)) return { data: null, error: new Error('Invalid phone number.') };
  if (isNaN(+starts) || isNaN(+ends) || ends <= starts) return { data: null, error: new Error('Invalid time range.') };

  // Explicit allow-list of fields: callers cannot inject id/user_id/etc.
  const res = await supabase.from('appointments').insert({
    customer_name: name,
    customer_phone: phone || null,
    reason: clean(a.reason, 500) || null,
    starts_at: starts.toISOString(),
    ends_at: ends.toISOString(),
    user_id: user.id,
  });
  if (res.error) {
    console.error('booking failed', res.error); // detail stays in logs, not the UI
    return { data: null, error: new Error('Could not complete your booking. Please try again later.') };
  }
  return res;
};
