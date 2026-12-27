import { supabase, user } from './client';

const uid = () => {
  if (!user) throw new Error('Not signed in');
  return user.id;
};

export const busySlots = () => supabase.from('busy_slots').select('starts_at, ends_at');
export const myAppointments = () => supabase.from('appointments').select('*').eq('user_id', uid());
export const myDetails = () => supabase.from('appointment_details').select('*').eq('user_id', uid());
export const book = (a) => supabase.from('appointments').insert({ ...a, user_id: uid() });
