alter table account
    add column account_type varchar(16) not null default 'HUMAN'
        check (account_type in ('HUMAN', 'AI_AGENT')),
    add column provisioning_key varchar(128) unique,
    alter column email drop not null,
    alter column password_hash drop not null,
    add constraint account_type_invariants check (
        (
            account_type = 'HUMAN'
            and email is not null
            and password_hash is not null
            and provisioning_key is null
        )
        or (
            account_type = 'AI_AGENT'
            and email is null
            and password_hash is null
            and not administrator
            and mfa_secret is null
            and mfa_last_step is null
            and not mfa_recovery_required
            and mfa_failures = 0
            and mfa_locked_until is null
            and failures = 0
            and locked_until is null
            and verification_digest is null
            and verification_expires is null
            and activated_at is not null
            and provisioning_key is not null
        )
    );

create function prevent_account_type_change() returns trigger language plpgsql as $$
begin
    if new.account_type <> old.account_type then
        raise exception 'account_type is immutable' using errcode = '23514';
    end if;
    return new;
end;
$$;

create trigger account_type_immutable before update of account_type on account
    for each row execute function prevent_account_type_change();

create function enforce_human_mfa_recovery_code() returns trigger language plpgsql as $$
begin
    if not exists (
        select 1 from account where id = new.account_id and account_type = 'HUMAN'
    ) then
        raise exception 'MFA recovery codes require a HUMAN account' using errcode = '23514';
    end if;
    return new;
end;
$$;

create trigger mfa_recovery_code_human_only before insert or update on mfa_recovery_code
    for each row execute function enforce_human_mfa_recovery_code();
