import { supabase, currentUserId } from './client';
import { guard } from './errors';
import { requireRole } from './auth';

// Staff directory (any signed-in employee). RLS limits it to rows in the employees table.
export const directory = () => guard(async () => supabase.from('employees').select('*'));

// Payslip page. get_salary() runs as the caller, so RLS returns only the caller's own salary (or all of them for HR).
export const mySalary = () =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.rpc('get_salary', { emp: me });
  });

export const mySalaryRow = () =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.from('salaries').select('*').eq('employee_id', me);
  });

// HR page. The HR role comes from profiles.role, which only the service role can set.
export const allSalaries = () =>
  guard(async () => {
    await requireRole('hr');
    return supabase.from('salaries').select('*, employees(full_name)');
  });
