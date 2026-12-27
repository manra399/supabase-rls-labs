import { supabase, user } from './client';

// Public booking page (signed out): only which times are taken
export const busySlots = () => supabase.from('busy_slots').select('starts_at, ends_at');
// My appointments (signed in): the user's own bookings
export const myAppointments = () => supabase.from('appointments').select('*').eq('user_id', user.id);
export const myDetails = () => supabase.from('appointments').select('id, user_id, customer_name, customer_phone, reason, starts_at').eq('user_id', user.id);
export const book = (a) => supabase.from('appointments').insert({ ...a, user_id: user.id });
