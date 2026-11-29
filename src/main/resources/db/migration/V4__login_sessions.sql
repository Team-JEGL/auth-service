alter table oauth2_authorization
    add column session_id uuid,
    add column session_revoked boolean not null default false;

-- Preserve existing grants and their refresh history. The old authorization ID
-- supplies the random bits, and the authorization code supplies the timestamp.
update oauth2_authorization
set session_id = (
    lpad(to_hex(floor(extract(epoch from authorization_code_issued_at) * 1000)::bigint), 12, '0')
    || '7' || substr(md5(id), 1, 3) || '8' || substr(md5(id), 4, 15)
)::uuid
where authorization_grant_type = 'authorization_code' and authorization_code_issued_at is not null;

create unique index oauth2_authorization_session_id on oauth2_authorization (session_id);
create index oauth2_authorization_session_owner on oauth2_authorization (principal_name)
    where session_id is not null and not session_revoked;
