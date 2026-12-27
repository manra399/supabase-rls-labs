import { supabase, currentUser, safeError } from './client';

// Public booking page (signed out): only which times are taken
export const busySlots = () => supabase.from('busy_slots').select('starts_at, ends_at');

// Signed-in reads. RLS also enforces ownership; the filter is defence in depth.
export async function myAppointments() {
  const user = await currentUser();
  if (!user) throw new Error('Not signed in');
  return supabase.from('appointments')
    .select('id, customer_name, customer_phone, reason, starts_at, ends_at')
    .eq('user_id', user.id);
}
export async function myDetails() {
  const user = await currentUser();
  if (!user) throw new Error('Not signed in');
  return supabase.from('appointment_details').select('*').eq('user_id', user.id);
}

export interface BookingInput {
  customer_name: string;
  customer_phone?: string | null;
  reason?: string | null;
  starts_at: string;
  ends_at: string;
}

// Strip control characters and trim. React escapes output; this keeps stored data clean.
const clean = (s: string) => s.replace(/[\u0000-\u001f\u007f]/g, ' ').trim();

export function validateBooking(a: BookingInput): BookingInput {
  const name = clean(String(a.customer_name ?? ''));
  if (name.length < 1 || name.length > 100) throw new Error('Invalid name');
  const phone = a.customer_phone ? clean(a.customer_phone) : null;
  if (phone && !/^[0-9+()\-. ]{5,25}$/.test(phone)) throw new Error('Invalid phone');
  const reason = a.reason ? clean(a.reason).slice(0, 500) : null;
  const s = new Date(a.starts_at), e = new Date(a.ends_at);
  if (isNaN(+s) || isNaN(+e) || e <= s || +e - +s > 8 * 3600e3) throw new Error('Invalid time range');
  if (+s < Date.now()) throw new Error('Appointment must be in the future');
  return { customer_name: name, customer_phone: phone, reason, starts_at: s.toISOString(), ends_at: e.toISOString() };
}

// user_id is always taken from the session, never from caller input; the spread order
// ensures a caller cannot override it.
export async function book(a: BookingInput) {
  const user = await currentUser();
  if (!user) throw new Error('Not signed in');
  let input: BookingInput;
  try { input = validateBooking(a); } catch (e) { return { data: null, error: { message: (e as Error).message } }; }
  const res = await supabase.from('appointments').insert({ ...input, user_id: user.id });
  if (res.error) return { ...res, error: { message: safeError(res.error) } };
  return res;
}
