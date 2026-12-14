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
            and verification_digest is null
            and verification_expires is null
            and activated_at is not null
            and provisioning_key is not null
        )
    );
