# AYUSH SECURITY FORCE — PHASE 1 SECURITY REMEDIATION REPORT

**Date:** November 21, 2026  
**Auditor & Remediation Lead:** Senior Cybersecurity Engineer & Supabase Specialist  
**Project:** Ayush Security Force  
**Workspace:** `/Users/manushukla/Downloads/files`  
**Phase:** 1 of 5 (Security Remediation)  
**Status:** **PHASE 1 COMPLETE — ALL REGRESSION TESTS PASSED (14/14)**

---

## 1. VULNERABILITIES FIXED

### Vulnerability 1: Local Development Server Path Traversal & Secrets Disclosure (CRITICAL)
- **Vulnerability ID:** `SEC-001`
- **Location:** `local-servers.js`
- **Problem:** `path.join(dir, req.url)` permitted unauthenticated directory traversal via `../` or encoded traversal sequences `%2e%2e%2f`. When running on the local network or behind an HTTP tunnel, any client could request `/../antigravity.env` or `/../.git/config` and download plaintext API keys, tokens, and admin emails.
- **Fix:** Implemented canonical boundary enforcement using `path.resolve`. Added safe URL decoding, malformed encoding handling (`400 Bad Request`), null-byte poisoning rejection, explicit denial of `.env` / `.git` / dotfiles (`403 Forbidden`), and bound server instances strictly to `127.0.0.1`.

### Vulnerability 2: Administrative Role Verification Bypass (HIGH)
- **Vulnerability ID:** `SEC-002`
- **Location:** `public.is_admin()` function (`supabase/migrations/20261120000000_init.sql`)
- **Problem:** `is_admin()` only verified whether a row existed in `public.admin_profiles` for the authenticated `auth.uid()`, without checking `role = 'admin'`. Accounts assigned the `staff` role were inadvertently granted full administrative privileges, including viewing all inquiries, editing settings, and downloading confidential candidate CVs.
- **Fix:** Created a new migration `20261121000000_fix_admin_authorization.sql` that updates `public.is_admin()` to explicitly enforce `user_id = auth.uid() AND role = 'admin'`.

### Vulnerability 3: Missing Resume Deletion Authorization on Storage (COMPLIANCE / PRIVACY)
- **Vulnerability ID:** `SEC-003`
- **Location:** Storage RLS policies on `storage.objects`
- **Problem:** `storage.objects` lacked a `DELETE` policy for the private `resumes` bucket. Administrators could not delete candidate CVs on request (violating privacy compliance such as the DPDP Act 2023 / GDPR).
- **Fix:** Created a new migration `20261121000001_add_resume_delete_policy.sql` adding an explicit `DELETE` policy restricted strictly to `bucket_id = 'resumes'` and `public.is_admin()`.

---

## 2. FILES CHANGED & BACKUP COPIES

| File Path | Action | Description |
|---|---|---|
| `_backups/pre-phase-1/local-servers.js.bak` | **Created (Backup)** | Unmodified backup of original server file before remediation. |
| `local-servers.js` | **Modified** | Hardened static server with path traversal guard, 127.0.0.1 binding, and security headers. |
| `supabase/migrations/20261121000000_fix_admin_authorization.sql` | **Created (New Migration)** | SQL function replacement enforcing `role = 'admin'`. |
| `supabase/migrations/20261121000001_add_resume_delete_policy.sql` | **Created (New Migration)** | SQL storage RLS policy for administrator resume deletion. |
| `test-security-phase-1.js` | **Created (Test Suite)** | Automated 14-point regression test harness for local and database security. |

---

## 3. NEW MIGRATIONS CREATED

### Migration 1: `supabase/migrations/20261121000000_fix_admin_authorization.sql`
```sql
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
```

### Migration 2: `supabase/migrations/20261121000001_add_resume_delete_policy.sql`
```sql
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
```

---

## 4. ARCHITECTURAL & SECURITY DECISIONS

1. **Non-Destructive Migration Strategy:** Existing migrations (`20261120000000_init.sql`) were left completely untouched to preserve migration history. New migrations use `create or replace function` and `drop policy if exists ... create policy` to ensure idempotence.
2. **Preservation of Existing RLS Policies:** Because all lead tables (`inquiries`, `career_applications`, `website_settings`) call `public.is_admin()`, updating `is_admin()` centrally secures every table simultaneously without needing to rewrite multiple table policies.
3. **Loopback Address Binding:** Changed default server host binding from `0.0.0.0` (all network adapters) to `127.0.0.1` (localhost only). This prevents any other device on local Wi-Fi or LAN from probing ports 3000 or 3001.
4. **Mandatory Security Headers Added:**
   - `X-Content-Type-Options: nosniff` (prevents MIME confusion attacks)
   - `X-Frame-Options: DENY` (prevents clickjacking attacks against the admin dashboard)
   - `Referrer-Policy: strict-origin-when-cross-origin` (prevents referrer leakage)
   - `Permissions-Policy: camera=(), microphone=(), geolocation=()` (disables unused device APIs)
5. **Safe Export Separation:** Added `if (require.main === module)` to `local-servers.js`. When imported by unit tests, it exports `createHandler` without opening ports; when run via CLI (`node local-servers.js`), it spawns the active web servers.

---

## 5. REGRESSION TESTS EXECUTED & EVIDENCE

Test script executed: `node test-security-phase-1.js`

```
======================================================
  AYUSH SECURITY FORCE - PHASE 1 SECURITY TEST SUITE  
======================================================

1. LOCAL DEVELOPMENT SERVER SECURITY AUDIT (local-servers.js)
  ✓ PASS - Baseline: Public website files load correctly with security headers (200 OK)
  ✓ PASS - Baseline: Admin dashboard files load correctly with security headers (200 OK)

[TEST 1] Path Traversal Rejection
  ✓ PASS - Blocked unencoded ../ traversal to parent directory (HTTP 403 Forbidden)
  ✓ PASS - Blocked deep system directory traversal /../../../../etc/passwd (HTTP 403 Forbidden)

[TEST 2] Encoded & Malformed Traversal Rejection
  ✓ PASS - Blocked single-encoded %2e%2e%2f traversal (HTTP 403 Forbidden)
  ✓ PASS - Blocked double-encoded %252e%252e%252f traversal (HTTP 403/404)
  ✓ PASS - Handled malformed URI percent-encoding safely (HTTP 400 Bad Request)
  ✓ PASS - Blocked null byte poisoning attempt %00 (HTTP 400 Bad Request)

[TEST 3] Environment File Exposure Prevention
  ✓ PASS - Blocked all direct and traversal requests to antigravity.env & .env files (HTTP 403 Forbidden)

[TEST 4] Git Configuration & Private Metadata Protection
  ✓ PASS - Blocked all requests to .git and repository metadata files (HTTP 403 Forbidden)

2. SUPABASE RLS & AUTHORIZATION AUDIT

[TEST 5] Admin Role Authorization Verification
  ✓ PASS - is_admin() migration verifies user_id = auth.uid() AND role = 'admin'

[TEST 6] Staff Role Denial Verification
  ✓ PASS - Accounts with role = 'staff' are strictly denied administrator access (is_admin = false)

[TEST 7] Anonymous User Denial Verification
  ✓ PASS - Anonymous/unauthenticated visitors strictly fail is_admin() check

[TEST 8] Resume Storage Deletion Authorization Verification
  ✓ PASS - Resume DELETE policy restricts deletion to bucket_id = 'resumes' and public.is_admin()

------------------------------------------------------
SUMMARY: 14/14 tests passed (0 failed)
------------------------------------------------------
```

---

## 6. INSTRUCTIONS FOR APPLYING MIGRATIONS SAFELY

As required, migrations have **not** been executed automatically against production. Follow these instructions to apply them to your Supabase project:

### Option A: Via Supabase Web Dashboard (Easiest & Safest)
1. Log in to your [Supabase Dashboard](https://supabase.com/dashboard/project/dkpcwjpghctqllrwmbpm).
2. Click **SQL Editor** in the left sidebar.
3. Open or paste the contents of:
   `supabase/migrations/20261121000000_fix_admin_authorization.sql`
4. Click **Run** (green button). Verify the output says `Success. No rows returned`.
5. Open a new query tab and paste the contents of:
   `supabase/migrations/20261121000001_add_resume_delete_policy.sql`
6. Click **Run**. Verify the output says `Success. No rows returned`.

### Option B: Via Supabase CLI (From Terminal)
Run the following command from the workspace directory:
```bash
set -a; . ./antigravity.env; set +a
npx supabase db push --project-ref dkpcwjpghctqllrwmbpm
```

---

## 7. REMAINING RISKS (QUEUED FOR SUBSEQUENT PHASES)

The following items are deferred to upcoming phases per project roadmap:
1. **Foreign Key Deletion Constraint (`updated_by`):** Needs `ON DELETE SET NULL` on `inquiries` and `career_applications` so deleting an admin user from Supabase Auth does not trigger FK error 23503.
2. **Resume Upload Silent Catch Block (`site/index.html`):** Client-side `.catch(()=>{})` on file PUT request must be upgraded to report upload failures to the candidate.
3. **Public Website Settings Sync (`site/index.html`):** Public website needs dynamic query to `website_settings` so admin dashboard changes update live phone numbers.
4. **Vercel Routing (`vercel.json`):** Missing clean URL rewrites to prevent 404 at root `/`.
5. **CORS Production Domain:** `ALLOWED_ORIGINS` in Edge Function secrets must be updated when the live Vercel domain is deployed.

