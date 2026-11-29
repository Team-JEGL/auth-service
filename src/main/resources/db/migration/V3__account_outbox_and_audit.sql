alter table accounts rename to account;

create table verification_email_outbox (
    id uuid primary key,
    account_id uuid not null references account(id),
    verification_digest char(64) not null,
    encrypted_token bytea not null,
    expires_at timestamptz not null,
    available_at timestamptz not null default current_timestamp,
    created_at timestamptz not null default current_timestamp,
    updated_at timestamptz not null default current_timestamp
);

create index verification_email_outbox_available on verification_email_outbox (available_at, id);
create index verification_email_outbox_expiration on verification_email_outbox (expires_at);

alter table account
    add column created_at timestamptz not null default current_timestamp,
    add column updated_at timestamptz not null default current_timestamp;
alter table activation_outbox
    add column created_at timestamptz not null default current_timestamp,
    add column updated_at timestamptz not null default current_timestamp;
alter table oauth2_authorization
    add column created_at timestamptz not null default current_timestamp,
    add column updated_at timestamptz not null default current_timestamp;
alter table refresh_history
    add column created_at timestamptz not null default current_timestamp,
    add column updated_at timestamptz not null default current_timestamp;

create function set_updated_at() returns trigger language plpgsql as $$
begin
    new.updated_at := clock_timestamp();
    return new;
end;
$$;

create trigger account_updated_at before update on account
    for each row execute function set_updated_at();
create trigger activation_outbox_updated_at before update on activation_outbox
    for each row execute function set_updated_at();
create trigger verification_email_outbox_updated_at before update on verification_email_outbox
    for each row execute function set_updated_at();
create trigger oauth2_authorization_updated_at before update on oauth2_authorization
    for each row execute function set_updated_at();
create trigger refresh_history_updated_at before update on refresh_history
    for each row execute function set_updated_at();
