import { supabase, user } from './client';
import { LIMITS, ValidationError, requireText, sanitizeText } from './validation';

// Public booking page (signed out): only which times are taken
export const busySlots = () => supabase.from('busy_slots').select('starts_at, ends_at');
// My appointments (signed in): the user's own bookings
export const myAppointments = () => supabase.from('appointments').select('*').eq('user_id', user.id);
export const myDetails = () => supabase.from('appointment_details').select('*').eq('user_id', user.id);
export const book = (a) => {
  const starts = new Date(a?.starts_at);
  const ends = new Date(a?.ends_at);
  if (Number.isNaN(starts.getTime()) || Number.isNaN(ends.getTime()) || ends <= starts) {
    throw new ValidationError('Choose a valid time.');
  }
  return supabase.from('appointments').insert({
    user_id: user.id,
    customer_name: requireText(a.customer_name, 'Name', LIMITS.shortText),
    customer_phone: sanitizeText(a.customer_phone, 50) || null,
    reason: sanitizeText(a.reason, 1000) || null,
    starts_at: starts.toISOString(),
    ends_at: ends.toISOString(),
  });
};
