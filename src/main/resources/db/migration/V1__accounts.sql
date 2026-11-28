create table accounts (
    id uuid primary key,
    email varchar(254) not null unique,
    password_hash text not null,
    verification_digest char(64) unique,
    verification_expires timestamptz,
    activated_at timestamptz,
    failures integer not null default 0,
    locked_until timestamptz
);

create table activation_outbox (
    id uuid primary key,
    account_id uuid not null references accounts(id),
    activated_at timestamptz not null,
    published_at timestamptz
);

create index activation_outbox_pending on activation_outbox (activated_at, id) where published_at is null;
