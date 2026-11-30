alter table account
    add column administrator boolean not null default false,
    add column mfa_secret bytea,
    add column mfa_last_step bigint,
    add column mfa_generation bigint not null default 0,
    add column mfa_recovery_required boolean not null default false,
    add column mfa_failures integer not null default 0,
    add column mfa_locked_until timestamptz;

create table mfa_recovery_code (
    account_id uuid not null references account(id) on delete cascade,
    digest char(64) not null,
    primary key (account_id, digest)
);
