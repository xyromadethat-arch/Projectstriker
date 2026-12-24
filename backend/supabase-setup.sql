-- PROJECT: STRIKER Supabase backend additions
-- Run this in Supabase SQL Editor after the initial profile/save setup.
-- The server uses the service-role key; never put that key in the game HTML.

alter table public.player_profiles
  add column if not exists recovery_hash text;

create table if not exists public.player_sessions (
  token_hash text primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

create index if not exists player_sessions_user_id_idx
  on public.player_sessions(user_id);

create table if not exists public.player_redeemed_codes (
  user_id uuid not null references auth.users(id) on delete cascade,
  code text not null,
  created_at timestamptz not null default now(),
  primary key (user_id, code)
);

alter table public.player_sessions enable row level security;
alter table public.player_redeemed_codes enable row level security;

-- No client-side policies for sessions or redeemed codes.
-- The trusted backend accesses them with the service-role key.
