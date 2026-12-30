create extension if not exists pgcrypto;

create table if not exists public.gvp_settings (
  id uuid primary key default gen_random_uuid(),
  channel_id text,
  timezone text not null default 'Asia/Kolkata',
  default_privacy text not null default 'private',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.gvp_jobs (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text default '',
  video_path text,
  status text not null default 'pending'
    check (status in ('pending', 'processing', 'uploaded', 'failed')),
  scheduled_at timestamptz,
  youtube_video_id text,
  error_message text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.gvp_settings enable row level security;
alter table public.gvp_jobs enable row level security;

revoke all on public.gvp_settings from anon, authenticated;
revoke all on public.gvp_jobs from anon, authenticated;
