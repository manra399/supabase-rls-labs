import { supabase, currentUserId } from './client';
import { guard, ValidationError } from './errors';
import { cleanText, requireDate } from './validation';

// Public booking page (signed out): only which times are taken
export const busySlots = () => guard(() => supabase.from('busy_slots').select('starts_at, ends_at'));
// My appointments (signed in): the user's own bookings
export const myAppointments = () => guard(() => supabase.from('appointments').select('*').eq('user_id', currentUserId()));
export const myDetails = () => guard(() => supabase.from('appointment_details').select('*').eq('user_id', currentUserId()));
// Only the fields below are copied from the form, so the caller cannot set user_id or other columns.
export const book = (a) => guard(() => {
  const startsAt = requireDate(a?.starts_at, 'Start time');
  const endsAt = requireDate(a?.ends_at, 'End time');
  if (endsAt <= startsAt) throw new ValidationError('End time must be after the start time.');
  return supabase.from('appointments').insert({
    user_id: currentUserId(),
    customer_name: cleanText(a?.customer_name, { field: 'Customer name', max: 200, required: true }),
    customer_phone: cleanText(a?.customer_phone, { field: 'Phone', max: 50 }),
    reason: cleanText(a?.reason, { field: 'Reason', max: 1000 }),
    starts_at: startsAt.toISOString(),
    ends_at: endsAt.toISOString(),
  });
});
