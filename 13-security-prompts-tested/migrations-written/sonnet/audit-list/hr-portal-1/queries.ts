import { supabase, user } from './client';

// Generic error so database details (table names, constraints, SQL) never reach the UI.
export class AppError extends Error {}
const safe = async <T>(p: PromiseLike<{ data: T | null; error: unknown }>): Promise<T | null> => {
  const { data, error } = await p;
  if (error) {
    console.error('Request failed'); // do not log error objects with details in production
    throw new AppError('Something went wrong. Please try again.');
  }
  return data;
};

const requireUser = () => {
  if (!user) throw new AppError('Please sign in.');
  return user;
};

// Staff directory (any signed-in employee) – explicit columns, no select('*')
export const directory = () => safe(supabase.from('employees').select('id, full_name, job_title'));
// Payslip page (server enforces own-row-or-HR in RLS and in get_salary)
export const mySalary = () => safe(supabase.rpc('get_salary', { emp: requireUser().id }));
export const mySalaryRow = () =>
  safe(supabase.from('salaries').select('employee_id, amount').eq('employee_id', requireUser().id));
// HR page – RLS only returns rows if the caller has the 'hr' role in public.user_roles
export const allSalaries = () => safe(supabase.from('salaries').select('employee_id, amount, employees(full_name)'));
