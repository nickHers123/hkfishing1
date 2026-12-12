-- HK Angler cloud accounts (apply in Supabase SQL editor if needed)
-- Client sends salted SHA-256 only; passwords never stored in plain text.

create table if not exists public.angler_accounts (
  id uuid primary key default gen_random_uuid(),
  username_key text not null unique,
  username text not null,
  password_hash text not null,
  district text not null default 'Hong Kong',
  created_at timestamptz not null default now()
);

alter table public.angler_accounts enable row level security;
revoke all on table public.angler_accounts from anon, authenticated;

create or replace function public.register_angler_account(
  p_username text,
  p_password_hash text,
  p_district text default 'Hong Kong'
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_key text;
  v_row public.angler_accounts%rowtype;
begin
  v_key := lower(trim(p_username));
  if char_length(v_key) < 2 then
    raise exception 'USERNAME_TOO_SHORT';
  end if;
  if char_length(trim(p_password_hash)) < 32 then
    raise exception 'INVALID_HASH';
  end if;
  insert into angler_accounts (username_key, username, password_hash, district)
  values (
    v_key,
    trim(p_username),
    trim(p_password_hash),
    coalesce(nullif(trim(p_district), ''), 'Hong Kong')
  )
  returning * into v_row;
  return jsonb_build_object(
    'id', v_row.id,
    'username', v_row.username,
    'district', v_row.district,
    'createdAt', (extract(epoch from v_row.created_at) * 1000)::bigint
  );
exception
  when unique_violation then
    raise exception 'USERNAME_TAKEN';
end;
$$;

create or replace function public.login_angler_account(p_username_key text, p_password_hash text)
returns jsonb
language sql
security definer
set search_path = public
as $$
  select jsonb_build_object(
    'id', id,
    'username', username,
    'district', district,
    'createdAt', (extract(epoch from created_at) * 1000)::bigint
  )
  from public.angler_accounts
  where username_key = lower(trim(p_username_key))
    and password_hash = trim(p_password_hash)
  limit 1;
$$;

grant execute on function public.register_angler_account(text, text, text) to anon;
grant execute on function public.login_angler_account(text, text) to anon;