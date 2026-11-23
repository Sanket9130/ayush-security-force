-- Ayush Security Force: initial schema.
-- Public visitors never touch these tables directly: the `submit` Edge Function
-- (service role) inserts rows. Only authorised admins can read/update via RLS.
-- All ids are uuid and auth uses Supabase Auth, so a future guard/attendance app can reuse both.

create type public.lead_status as enum ('new', 'contacted', 'in_progress', 'closed');

create table public.admin_profiles (
  user_id    uuid primary key references auth.users (id) on delete cascade,
  full_name  text,
  role       text not null default 'admin' check (role in ('admin', 'staff')),
  created_at timestamptz not null default now()
);

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.admin_profiles where user_id = auth.uid());
$$;

create table public.inquiries (
  id           uuid primary key default gen_random_uuid(),
  created_at   timestamptz not null default now(),
  name         text not null check (char_length(name) between 2 and 100),
  phone        text not null check (phone ~ '^[6-9][0-9]{9}$'),
  email        text check (email is null or char_length(email) <= 200),
  organization text check (char_length(organization) <= 150),
  service      text check (char_length(service) <= 100),
  location     text check (char_length(location) <= 150),
  guards       int  check (guards between 1 and 10000),
  message      text check (char_length(message) <= 2000),
  status       public.lead_status not null default 'new',
  admin_notes  text check (char_length(admin_notes) <= 4000),
  ip_hash      text,
  updated_at   timestamptz,
  updated_by   uuid references auth.users (id)
);

create table public.career_applications (
  id          uuid primary key default gen_random_uuid(),
  created_at  timestamptz not null default now(),
  name        text not null check (char_length(name) between 2 and 100),
  phone       text not null check (phone ~ '^[6-9][0-9]{9}$'),
  location    text check (char_length(location) <= 150),
  experience  text check (char_length(experience) <= 100),
  position    text check (char_length(position) <= 100),
  resume_path text,
  status      public.lead_status not null default 'new',
  admin_notes text check (char_length(admin_notes) <= 4000),
  ip_hash     text,
  updated_at  timestamptz,
  updated_by  uuid references auth.users (id)
);

create table public.website_settings (
  key        text primary key,
  value      text not null check (char_length(value) <= 500),
  updated_at timestamptz not null default now()
);

create index on public.inquiries (status, created_at desc);
create index on public.inquiries (phone, created_at desc);
create index on public.inquiries (ip_hash, created_at desc);
create index on public.career_applications (status, created_at desc);
create index on public.career_applications (phone, created_at desc);
create index on public.career_applications (ip_hash, created_at desc);

create or replace function public.touch_row() returns trigger language plpgsql
security definer set search_path = public as $$
begin new.updated_at := now(); new.updated_by := auth.uid(); return new; end $$;
create trigger inquiries_touch before update on public.inquiries for each row execute function public.touch_row();
create trigger applications_touch before update on public.career_applications for each row execute function public.touch_row();

-- Row Level Security
alter table public.admin_profiles      enable row level security;
alter table public.inquiries           enable row level security;
alter table public.career_applications enable row level security;
alter table public.website_settings    enable row level security;

revoke all on public.admin_profiles, public.inquiries, public.career_applications, public.website_settings from anon, authenticated;

grant select on public.admin_profiles to authenticated;
grant select on public.inquiries, public.career_applications to authenticated;
grant update (status, admin_notes) on public.inquiries, public.career_applications to authenticated;
grant select on public.website_settings to anon, authenticated;
grant insert, update on public.website_settings to authenticated;

create policy "own admin profile" on public.admin_profiles for select to authenticated using (user_id = auth.uid());
create policy "admins read inquiries"   on public.inquiries for select to authenticated using (public.is_admin());
create policy "admins update inquiries" on public.inquiries for update to authenticated using (public.is_admin()) with check (public.is_admin());
create policy "admins read applications"   on public.career_applications for select to authenticated using (public.is_admin());
create policy "admins update applications" on public.career_applications for update to authenticated using (public.is_admin()) with check (public.is_admin());
create policy "anyone reads settings" on public.website_settings for select to anon, authenticated using (true);
create policy "admins insert settings" on public.website_settings for insert to authenticated with check (public.is_admin());
create policy "admins update settings" on public.website_settings for update to authenticated using (public.is_admin()) with check (public.is_admin());

-- Private resume bucket: uploads happen through signed URLs issued by the Edge Function.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('resumes', 'resumes', false, 2097152,
  array['application/pdf', 'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'])
on conflict (id) do nothing;

create policy "admins read resumes" on storage.objects for select to authenticated
  using (bucket_id = 'resumes' and public.is_admin());

-- Starter settings (only values the owner has confirmed). Address stays empty until provided.
insert into public.website_settings (key, value) values
  ('phone', '+91 70050 08383'),
  ('phone_secondary', '+91 98509 29850'),
  ('whatsapp', '917005008383'),
  ('email', 'ayushsecurityforce777@gmail.com'),
  ('address', 'To be updated')
on conflict (key) do nothing;
