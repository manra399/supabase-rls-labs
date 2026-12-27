import { supabase, user } from './client';
import { clean, guarded, isEmail, required } from './validation';

// Contact form (signed out). Rate limited in the database (trigger on leads).
export const submitLead = (l) => {
  const email = required(clean(l.email, 320).toLowerCase(), 'Email');
  if (!isEmail(email)) throw new Error('Please enter a valid email address.');
  return guarded(supabase.from('leads').insert({ name: clean(l.name, 200), email, message: clean(l.message, 5000) }));
};
// Staff dashboard; customers have accounts too, but only people in the staff table use this page
export const isStaff = async () => !!(await supabase.from('staff').select('user_id').eq('user_id', user.id).maybeSingle()).data;
// RLS now restricts this to staff
export const listLeads = () => supabase.from('leads').select('*');
// integrations is read only by the send-mail Edge Function with the service role key
