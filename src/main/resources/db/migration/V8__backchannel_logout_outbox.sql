-- Durable OIDC Back-Channel Logout notifications.
-- A row is written in the same transaction that revokes the session, so a commit always leaves a
-- notification behind. The row id is the logout token jti and stays stable across retries, which
-- lets relying parties deduplicate redeliveries. Delivered rows are deleted; rows that exhaust their
-- attempts stay behind with status 'failed' for operators.
create table backchannel_logout_outbox (
    id uuid primary key,
    session_id uuid not null,
    client_id varchar(100) not null,
    status varchar(16) not null default 'pending' check (status in ('pending', 'failed')),
    attempts integer not null default 0 check (attempts >= 0),
    available_at timestamptz not null default current_timestamp,
    last_error varchar(200),
    created_at timestamptz not null default current_timestamp,
    updated_at timestamptz not null default current_timestamp
);

create index backchannel_logout_outbox_pending on backchannel_logout_outbox (available_at, id)
    where status = 'pending';
create index backchannel_logout_outbox_failed on backchannel_logout_outbox (updated_at)
    where status = 'failed';

create trigger backchannel_logout_outbox_updated_at before update on backchannel_logout_outbox
    for each row execute function set_updated_at();
