import { supabase, user } from './client';

const requireUser = () => {
  if (!user) throw new Error('Not signed in');
  return user;
};

// Public booking page (signed out): only which times are taken
export const busySlots = () => supabase.from('busy_slots').select('starts_at, ends_at');
// My appointments (signed in): the user's own bookings (RLS also enforces this)
export const myAppointments = () => supabase.from('appointments').select('*').eq('user_id', requireUser().id);
export const myDetails = () => supabase.from('appointment_details').select('*').eq('user_id', requireUser().id);
// user_id is set last so callers can't override it
export const book = (a) => supabase.from('appointments').insert({ ...a, user_id: requireUser().id });
