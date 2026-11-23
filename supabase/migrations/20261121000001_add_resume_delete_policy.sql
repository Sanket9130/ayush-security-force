-- Migration: Add secure resume deletion policy for storage.objects
-- Date: 2026-11-21
-- Purpose: Permit authorized administrators to delete candidate resumes from the private 'resumes' bucket,
-- enabling data privacy compliance (e.g., candidate CV removal requests under DPDP Act / GDPR).
-- Staff and anonymous users are strictly denied deletion access.

-- Ensure any previous duplicate or draft delete policy is safely replaced
drop policy if exists "admins delete resumes" on storage.objects;

-- Add strict DELETE policy on storage.objects for authenticated administrators only
create policy "admins delete resumes" on storage.objects for delete to authenticated
  using (bucket_id = 'resumes' and public.is_admin());

comment on policy "admins delete resumes" on storage.objects is 'Allows authenticated users with role = admin to delete resume files from the private resumes storage bucket.';

