alter table activation_outbox rename column activated_at to occurred_at;
alter table activation_outbox
    add column event_type text not null default 'ACTIVATED'
        check (event_type in ('REGISTERED', 'ACTIVATED'));

create unique index activation_outbox_registered_account
    on activation_outbox (account_id) where event_type = 'REGISTERED';
