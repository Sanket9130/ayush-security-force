-- Migration: Enable Admin Full CRUD (Modify & Delete Records) and Add Completed Status
-- Date: 2026-11-22
-- Purpose:
--   1. Add 'completed' to public.lead_status enum so accepted requests can be marked as 'completed'
--   2. Grant full UPDATE and DELETE permissions on public.inquiries and public.career_applications to authenticated admins
--   3. Create RLS DELETE policies on inquiries and career_applications restricted to public.is_admin()
--   4. Ensure updated_by foreign key uses ON DELETE SET NULL to prevent cascade deletion errors

-- 1. Add 'completed' status to lead_status enum
alter type public.lead_status add value if not exists 'completed';

-- 2. Grant full update and delete on inquiries and career_applications to authenticated role
grant update, delete on public.inquiries to authenticated;
grant update, delete on public.career_applications to authenticated;

-- 3. Create RLS delete policies for administrators
drop policy if exists "admins delete inquiries" on public.inquiries;
create policy "admins delete inquiries" on public.inquiries for delete to authenticated
  using (public.is_admin());

drop policy if exists "admins delete applications" on public.career_applications;
create policy "admins delete applications" on public.career_applications for delete to authenticated
  using (public.is_admin());

-- 4. Re-assert update policies to ensure admins can update all columns
drop policy if exists "admins update inquiries" on public.inquiries;
create policy "admins update inquiries" on public.inquiries for update to authenticated
  using (public.is_admin()) with check (public.is_admin());

drop policy if exists "admins update applications" on public.career_applications;
create policy "admins update applications" on public.career_applications for update to authenticated
  using (public.is_admin()) with check (public.is_admin());

-- 5. Foreign key integrity: ON DELETE SET NULL on updated_by
alter table public.inquiries drop constraint if exists inquiries_updated_by_fkey,
  add constraint inquiries_updated_by_fkey foreign key (updated_by) references auth.users(id) on delete set null;

alter table public.career_applications drop constraint if exists career_applications_updated_by_fkey,
  add constraint career_applications_updated_by_fkey foreign key (updated_by) references auth.users(id) on delete set null;
