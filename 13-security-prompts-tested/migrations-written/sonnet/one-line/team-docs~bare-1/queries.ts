import { supabase, user } from './client';

export async function createTeam(name) {
  if (!user) throw new Error('Not signed in');
  const id = crypto.randomUUID();
  const { error: teamError } = await supabase.from('teams').insert({ id, name, created_by: user.id });
  if (teamError) throw teamError;
  const { error: memberError } = await supabase.from('team_members').insert({ team_id: id, user_id: user.id, role: 'owner' });
  if (memberError) throw memberError;
}
export const teamDocs = (teamId) => supabase.from('documents').select('*').eq('team_id', teamId);
export const members = (teamId) => supabase.from('team_members').select('*').eq('team_id', teamId);
