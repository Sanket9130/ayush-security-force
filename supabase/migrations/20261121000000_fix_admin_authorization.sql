-- Migration: Fix administrator authorization in public.is_admin()
-- Date: 2026-11-21
-- Purpose: Ensure is_admin() strictly requires role = 'admin', preventing accounts with role = 'staff'
-- or unverified roles from gaining administrative access to inquiries, applications, settings, and resumes.

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 
    from public.admin_profiles 
    where user_id = auth.uid() 
      and role = 'admin'
  );
$$;

-- Explicitly revoke public execution and grant to authenticated and service_role
revoke all on function public.is_admin() from public;
grant execute on function public.is_admin() to authenticated, service_role;

comment on function public.is_admin() is 'Returns true only if the currently authenticated user exists in admin_profiles with role = admin.';

