-- SKY MAX SOLAR: additive setup for the new modules
-- Run in Supabase SQL Editor while signed in as project owner.
-- This script does not drop or recreate existing tables.

create extension if not exists pgcrypto;

create table if not exists public.customer_documents (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.customers(id) on delete cascade,
  branch_code text not null check (branch_code in ('wellawaya','embilipitiya')),
  document_type text not null,
  file_name text not null,
  object_path text not null unique,
  notes text,
  uploaded_by uuid references auth.users(id),
  created_at timestamptz not null default now()
);

create table if not exists public.customer_followups (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.customers(id) on delete cascade,
  branch_code text not null check (branch_code in ('wellawaya','embilipitiya')),
  followup_date date not null,
  note text not null,
  created_by uuid references auth.users(id),
  created_by_email text,
  created_at timestamptz not null default now()
);

create table if not exists public.technician_jobs (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.customers(id) on delete cascade,
  branch_code text not null check (branch_code in ('wellawaya','embilipitiya')),
  job_date date not null,
  job_type text not null,
  location text,
  technician_name text not null,
  status text not null default 'Scheduled',
  notes text,
  created_by uuid references auth.users(id),
  created_at timestamptz not null default now()
);

create table if not exists public.warranty_claims (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.customers(id) on delete cascade,
  branch_code text not null check (branch_code in ('wellawaya','embilipitiya')),
  equipment text not null,
  claim_date date not null,
  status text not null default 'Opened',
  supplier text,
  reference_no text,
  notes text,
  created_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.branch_expenses (
  id uuid primary key default gen_random_uuid(),
  branch_code text not null check (branch_code in ('wellawaya','embilipitiya')),
  expense_date date not null,
  category text not null,
  amount numeric(14,2) not null check (amount >= 0),
  receipt_no text,
  description text,
  created_by uuid references auth.users(id),
  created_at timestamptz not null default now()
);

create table if not exists public.staff_attendance (
  id uuid primary key default gen_random_uuid(),
  employee_id uuid not null references public.employees(id) on delete cascade,
  branch_code text not null check (branch_code in ('wellawaya','embilipitiya')),
  attendance_date date not null,
  status text not null check (status in ('Present','Absent','Half Day','Leave')),
  marked_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  unique(employee_id, attendance_date)
);

create table if not exists public.salary_advances (
  id uuid primary key default gen_random_uuid(),
  employee_id uuid not null references public.employees(id) on delete cascade,
  branch_code text not null check (branch_code in ('wellawaya','embilipitiya')),
  advance_date date not null,
  amount numeric(14,2) not null check (amount > 0),
  note text,
  deducted_month date,
  created_by uuid references auth.users(id),
  created_at timestamptz not null default now()
);

create table if not exists public.activity_audit_log (
  id uuid primary key default gen_random_uuid(),
  table_name text not null,
  action text not null,
  record_id text,
  branch_code text,
  user_id uuid,
  user_email text,
  old_data jsonb,
  new_data jsonb,
  created_at timestamptz not null default now()
);

create table if not exists public.customer_qr_tokens (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.customers(id) on delete cascade,
  branch_code text not null check (branch_code in ('wellawaya','embilipitiya')),
  public_token uuid not null unique default gen_random_uuid(),
  created_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);

-- RLS: owner can access both branches; staff only their assigned branch.
do $$ declare t text; begin
  foreach t in array array['customer_documents','customer_followups','technician_jobs','warranty_claims','branch_expenses','staff_attendance','salary_advances','customer_qr_tokens'] loop
    execute format('alter table public.%I enable row level security',t);
    execute format('drop policy if exists %I on public.%I',t||'_branch_access',t);
    execute format('create policy %I on public.%I for all to authenticated using (public.skymax_is_owner() or branch_code = public.skymax_my_branch()) with check (public.skymax_is_owner() or branch_code = public.skymax_my_branch())',t||'_branch_access',t);
    execute format('grant select, insert, update, delete on public.%I to authenticated',t);
    execute format('revoke all on public.%I from anon',t);
  end loop;
end $$;

-- Audit log is readable only by Owner. Trigger function writes through SECURITY DEFINER.
alter table public.activity_audit_log enable row level security;
drop policy if exists activity_audit_owner_read on public.activity_audit_log;
create policy activity_audit_owner_read on public.activity_audit_log for select to authenticated using (public.skymax_is_owner());
revoke all on public.activity_audit_log from anon;
grant select on public.activity_audit_log to authenticated;

create or replace function public.skymax_write_audit_log()
returns trigger language plpgsql security definer set search_path=public,auth as $$
declare j jsonb; oldj jsonb; branch text; rid text;
begin
  if TG_OP='DELETE' then j:=to_jsonb(OLD); oldj:=j; else j:=to_jsonb(NEW); if TG_OP='UPDATE' then oldj:=to_jsonb(OLD); end if; end if;
  branch:=coalesce(j->>'branch_code',oldj->>'branch_code');
  if branch is null and TG_TABLE_NAME='customer_extra_details' then
    select coalesce(c.branch_code,'wellawaya') into branch from public.customers c where c.id=(j->>'customer_id')::uuid;
  end if;
  rid:=coalesce(j->>'id',j->>'customer_id');
  insert into public.activity_audit_log(table_name,action,record_id,branch_code,user_id,user_email,old_data,new_data)
  values(TG_TABLE_NAME,TG_OP,rid,branch,auth.uid(),auth.jwt()->>'email',oldj,case when TG_OP='DELETE' then null else j end);
  if TG_OP='DELETE' then return OLD; else return NEW; end if;
end $$;

drop trigger if exists skymax_audit_customers on public.customers;
create trigger skymax_audit_customers after insert or update or delete on public.customers for each row execute function public.skymax_write_audit_log();
drop trigger if exists skymax_audit_customer_extra_details on public.customer_extra_details;
create trigger skymax_audit_customer_extra_details after insert or update or delete on public.customer_extra_details for each row execute function public.skymax_write_audit_log();
drop trigger if exists skymax_audit_loans on public.loans;
create trigger skymax_audit_loans after insert or update or delete on public.loans for each row execute function public.skymax_write_audit_log();

-- Private Storage bucket. File objects are readable only through authenticated branch-scoped policies.
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('customer-private-documents','customer-private-documents',false,15728640,array['image/jpeg','image/png','image/webp','application/pdf'])
on conflict(id) do update set public=false,file_size_limit=15728640,allowed_mime_types=array['image/jpeg','image/png','image/webp','application/pdf'];

drop policy if exists skymax_private_docs_insert on storage.objects;
create policy skymax_private_docs_insert on storage.objects for insert to authenticated with check (
 bucket_id='customer-private-documents' and (public.skymax_is_owner() or split_part(name,'/',1)=public.skymax_my_branch())
);
drop policy if exists skymax_private_docs_select on storage.objects;
create policy skymax_private_docs_select on storage.objects for select to authenticated using (
 bucket_id='customer-private-documents' and (public.skymax_is_owner() or split_part(name,'/',1)=public.skymax_my_branch())
);
drop policy if exists skymax_private_docs_delete on storage.objects;
create policy skymax_private_docs_delete on storage.objects for delete to authenticated using (
 bucket_id='customer-private-documents' and (public.skymax_is_owner() or split_part(name,'/',1)=public.skymax_my_branch())
);

-- Public QR lookup reveals only limited warranty-facing information, never NIC / phone / address / loan data.
create or replace function public.skymax_public_warranty_lookup(p_token uuid)
returns table(customer_name text,customer_code text,branch_code text,warranty_start_date date,panel_warranty_years integer,motor_warranty_years integer,service_warranty_years integer)
language sql stable security definer set search_path=public as $$
  select c.full_name,c.customer_code,c.branch_code,
    nullif(x.details->'warranty'->>'start_date','')::date,
    nullif(x.details->'warranty'->>'panel_years','')::integer,
    nullif(x.details->'warranty'->>'motor_years','')::integer,
    nullif(x.details->'warranty'->>'service_years','')::integer
  from public.customer_qr_tokens q
  join public.customers c on c.id=q.customer_id
  left join public.customer_extra_details x on x.customer_id=c.id
  where q.public_token=p_token and q.revoked_at is null
  limit 1;
$$;
revoke all on function public.skymax_public_warranty_lookup(uuid) from public;
grant execute on function public.skymax_public_warranty_lookup(uuid) to anon,authenticated;

-- Indexes for date-based work lists.
create index if not exists idx_followups_customer_date on public.customer_followups(customer_id,followup_date desc);
create index if not exists idx_jobs_branch_date on public.technician_jobs(branch_code,job_date);
create index if not exists idx_claims_branch_date on public.warranty_claims(branch_code,claim_date desc);
create index if not exists idx_expenses_branch_date on public.branch_expenses(branch_code,expense_date desc);
create index if not exists idx_attendance_branch_date on public.staff_attendance(branch_code,attendance_date desc);
create index if not exists idx_advances_employee_month on public.salary_advances(employee_id,deducted_month);
create index if not exists idx_audit_created on public.activity_audit_log(created_at desc);
