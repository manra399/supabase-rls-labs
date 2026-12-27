import { supabase } from './client';
import { toUserError } from './errors';
import { currentUserId } from './auth';
import { parseBooking } from './validation';

// Public booking page (signed out): only which times are taken. The view exposes no customer data.
export async function busySlots() {
  const { data, error } = await supabase.from('busy_slots').select('starts_at, ends_at');
  if (error) throw toUserError(error, 'Could not load availability.');
  return data;
}

// My appointments (signed in). RLS limits results to the caller's own rows.
export async function myAppointments() {
  const userId = await currentUserId();
  const { data, error } = await supabase
    .from('appointments')
    .select('id, customer_name, customer_phone, reason, starts_at, ends_at')
    .eq('user_id', userId);
  if (error) throw toUserError(error, 'Could not load your appointments.');
  return data;
}

// My appointment details (signed in). The view runs with the caller's RLS (security_invoker).
export async function myDetails() {
  const userId = await currentUserId();
  const { data, error } = await supabase
    .from('appointment_details')
    .select('*')
    .eq('user_id', userId);
  if (error) throw toUserError(error, 'Could not load your appointment details.');
  return data;
}

// Book an appointment. Input is validated and allow-listed; user_id always comes from the session.
export async function book(input: Record<string, unknown>) {
  const userId = await currentUserId();
  const row = parseBooking(input);
  const { data, error } = await supabase
    .from('appointments')
    .insert({ ...row, user_id: userId })
    .select('id, starts_at, ends_at')
    .single();
  if (error) throw toUserError(error, 'Could not book this appointment. Please try again.');
  return data;
}
