create table op_login (
    id uuid primary key,
    account_id uuid not null references account(id),
    revoked boolean not null default false
);

create index op_login_account_active on op_login (account_id) where not revoked;

alter table oauth2_authorization add column op_login_id uuid references op_login(id);
create index oauth2_authorization_op_login on oauth2_authorization (op_login_id);
