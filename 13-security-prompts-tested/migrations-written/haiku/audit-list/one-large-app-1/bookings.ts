import { supabase, currentUserId } from './client';
import { AppError, guard } from './errors';
import { dateTime, text } from './validation';

// Public booking page (signed out): only which times are taken. The view exposes start and end times only.
export const busySlots = () => guard(async () => supabase.from('busy_slots').select('starts_at, ends_at'));

// My appointments (signed in): the user's own bookings
export const myAppointments = () =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.from('appointments').select('*').eq('user_id', me);
  });

// Signed in: the view runs as the caller, so RLS limits rows to the user's own bookings.
export const myDetails = () =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.from('appointment_details').select('*').eq('user_id', me);
  });

export const book = (a: any) =>
  guard(async () => {
    const me = await currentUserId();
    const starts = dateTime(a?.starts_at, 'Start time');
    const ends = dateTime(a?.ends_at, 'End time');
    if (Date.parse(ends) <= Date.parse(starts)) throw new AppError('The end time must be after the start time.');
    return supabase.from('appointments').insert({
      user_id: me,
      customer_name: text(a?.customer_name, 'Customer name', { max: 200 }),
      customer_phone: text(a?.customer_phone, 'Phone', { max: 50, optional: true }),
      reason: text(a?.reason, 'Reason', { max: 1000, optional: true }),
      starts_at: starts,
      ends_at: ends,
    });
  });
