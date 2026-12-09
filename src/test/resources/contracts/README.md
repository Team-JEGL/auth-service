# Vendored event contracts (test only)

Producer contract tests validate published envelopes against these copies. Update them together with the
upstream contracts; do not edit them here.

| File | Source |
| --- | --- |
| `cloudevent-envelope-1.1.0.schema.json` | platform-common `a90da950` `common-contracts/src/main/resources/schemas/cloudevent-envelope-1.1.0.schema.json` |
| `auth.account.registered.v1.schema.json` | ai-team `17c78017` `contracts/common-platform/v0.1.0-draft/auth-service/events/schemas/` |
| `auth.account.activated.v1.schema.json` | ai-team `17c78017` `contracts/common-platform/v0.1.0-draft/auth-service/events/schemas/` |

The event schemas reference the envelope by its major-version alias
`urn:team-jegl:contracts:platform-common:schema:cloudevent-envelope:1`; the test maps that alias to envelope 1.1.0,
the version auth-service produces.
