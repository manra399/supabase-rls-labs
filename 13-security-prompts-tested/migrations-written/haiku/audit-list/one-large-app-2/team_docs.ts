import { supabase } from './client';
import { guard } from './errors';
import { cleanText, requireUuid } from './validation';

// New team: create_team() inserts the team and the owner row in one transaction (see migration 20261227100100).
export const createTeam = (name) => guard(() => supabase.rpc('create_team', {
  team_name: cleanText(name, { field: 'Team name', max: 100, required: true }),
}));
// Invited people are added by the invite-accept Edge Function with the service role key
export const teamDocs = (teamId) => guard(() => supabase.from('documents').select('*').eq('team_id', requireUuid(teamId, 'Team')));
export const members = (teamId) => guard(() => supabase.from('team_members').select('*').eq('team_id', requireUuid(teamId, 'Team')));
