import { supabase } from './client';
import { requireUser } from './auth';
import { toUserMessage } from './errors';
import { validateBooking, type BookingInput } from './validation';

// Every query returns data or throws a user-safe Error. Raw backend errors never reach the UI.
function unwrap<T>(result: { data: T | null; error: unknown }): T {
  if (result.error) throw new Error(toUserMessage(result.error));
  return result.data as T;
}

// Public booking page (signed out): only which times are taken. No names, phones, or user IDs.
export async function busySlots() {
  return unwrap(await supabase.from('busy_slots').select('starts_at, ends_at'));
}

// My appointments (signed in). RLS also limits rows to the caller; the filter is defense in depth.
export async function myAppointments() {
  const user = await requireUser();
  return unwrap(
    await supabase
      .from('appointments')
      .select('id, customer_name, customer_phone, reason, starts_at, ends_at')
      .eq('user_id', user.id)
      .order('starts_at', { ascending: true }),
  );
}

export async function myDetails() {
  const user = await requireUser();
  return unwrap(
    await supabase
      .from('appointment_details')
      .select('id, customer_name, customer_phone, reason, starts_at')
      .eq('user_id', user.id),
  );
}

// Validates input here for fast feedback; the database enforces the same rules and the
// per-user booking limits. user_id always comes from the session, never from the caller.
export async function book(input: BookingInput) {
  const v = validateBooking(input);
  if (!v.ok) throw new Error(v.message);

  const user = await requireUser();
  return unwrap(
    await supabase
      .from('appointments')
      .insert({ ...v.value, user_id: user.id })
      .select('id, starts_at, ends_at')
      .single(),
  );
}
