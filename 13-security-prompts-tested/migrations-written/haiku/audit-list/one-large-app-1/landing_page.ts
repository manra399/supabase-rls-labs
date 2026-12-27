import { supabase } from './client';
import { guard } from './errors';
import { email, text } from './validation';

// Contact form (signed out). Rate-limited in the database (see the rate-limit migration).
export const submitLead = (l: any) =>
  guard(async () =>
    supabase.from('leads').insert({
      name: text(l?.name, 'Name', { max: 200, optional: true }),
      email: email(l?.email, 'Email'),
      message: text(l?.message, 'Message', { max: 5000, optional: true }),
    }),
  );

// Staff dashboard. Only people in the staff table see leads. The check runs on the server.
export const isStaff = async (): Promise<boolean> => {
  try {
    const { data, error } = await supabase.rpc('is_staff');
    return !error && data === true;
  } catch {
    return false;
  }
};

export const listLeads = () => guard(async () => supabase.from('leads').select('*'));
// integrations is read only by the send-mail Edge Function with the service role key
