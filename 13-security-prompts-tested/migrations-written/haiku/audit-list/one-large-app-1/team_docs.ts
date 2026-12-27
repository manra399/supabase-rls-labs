import { supabase } from './client';
import { guard } from './errors';
import { text, uuid } from './validation';

// New team. The create_team() RPC inserts the team and the owner row in one
// transaction. Clients can no longer insert team_members rows directly.
export const createTeam = (name: unknown) =>
  guard(async () => supabase.rpc('create_team', { team_name: text(name, 'Team name', { max: 100 }) }));

// Invited people are added by the invite-accept Edge Function with the service role key
export const teamDocs = (teamId: unknown) =>
  guard(async () => supabase.from('documents').select('*').eq('team_id', uuid(teamId, 'Team')));

export const members = (teamId: unknown) =>
  guard(async () => supabase.from('team_members').select('*').eq('team_id', uuid(teamId, 'Team')));
