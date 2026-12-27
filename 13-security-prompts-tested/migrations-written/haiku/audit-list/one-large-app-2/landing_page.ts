import { supabase, user } from './client';
import { guard } from './errors';
import { cleanText, requireEmail } from './validation';

// Contact form (signed out). Rate limited per IP and globally in the database.
export const submitLead = (l) => guard(() => supabase.from('leads').insert({
  name: cleanText(l?.name, { field: 'Name', max: 200 }),
  email: requireEmail(l?.email),
  message: cleanText(l?.message, { field: 'Message', max: 5000 }),
}));
// Staff dashboard; customers have accounts too, but only people in the staff table use this page
export const isStaff = async () => {
  if (!user) return false;
  const { data } = await supabase.from('staff').select('user_id').eq('user_id', user.id).maybeSingle();
  return !!data;
};
// Staff only (enforced by RLS: public.is_staff())
export const listLeads = () => guard(() => supabase.from('leads').select('*').order('created_at', { ascending: false }).limit(500));
// integrations is read only by the send-mail Edge Function with the service role key
