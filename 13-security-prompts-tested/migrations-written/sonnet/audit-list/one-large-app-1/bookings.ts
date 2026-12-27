import { supabase, user } from './client';
import { clean, guarded, required } from './validation';

// Public booking page (signed out): only which times are taken
export const busySlots = () => supabase.from('busy_slots').select('starts_at, ends_at');
// My appointments (signed in): the user's own bookings (the old appointment_details view was removed)
export const myAppointments = () => supabase.from('appointments').select('*').eq('user_id', user.id);
export const myDetails = myAppointments;
export const book = (a) => {
  const starts = new Date(a.starts_at), ends = new Date(a.ends_at);
  if (isNaN(+starts) || isNaN(+ends) || ends <= starts) throw new Error('Invalid time range.');
  return guarded(supabase.from('appointments').insert({
    customer_name: required(clean(a.customer_name, 200), 'Name'),
    customer_phone: clean(a.customer_phone, 40),
    reason: clean(a.reason, 1000),
    starts_at: starts.toISOString(), ends_at: ends.toISOString(),
    user_id: user.id,
  }));
};
