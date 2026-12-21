# Opt-in generic enterprise OAuth2 role snapshots

Set `EnterpriseOAuth2Configuration.RoleSnapshot` only for an already-installed
linked-member provider whose complete authenticated identity-endpoint response
has the configured bounded snapshot timestamp. Supply the exact installed
`IdentityProofPolicy`/`AttributeMapping`, organization/provider IDs and fixed
custom-role rules. Register that selected proof with the native
`ProviderRegisterOauthWithRoleSnapshot`; existing credential installation,
domain verification and enablement remain unchanged. Configuration alone
registers or enables nothing. No named provider driver is involved.

The existing organization configuration must select its custom-role policy.
The graph reuses the original provider-role reader and the existing registered
OAuth2 callback, current authority, MFA, session and encrypted token-vault
participants. It selects the published standalone snapshot adapter for the
original typed proof, including custody-free start; it does not add a route,
protocol engine, token exchange, raw handle or organization writer. Same-profile
JIT co-selection is rejected. Nil leaves ordinary profiles unchanged.

True grants only the configured custom role; false withdraws only this provider's
set. Missing/null/string observations are denials, never implicit withdrawal.
Native mapping validates genuine endpoint evidence and original source/member
generations; it stores distinct snapshot provenance, never an ID-token assertion.
Provider and browser custody, original command replay and same-transaction
rollback remain owned by the published native callback.

## Migration and disabling

Before enabling traffic for this profile, apply the Reference migration plan.
Install the role/source history before registering the selected provider: its
existing source projector deliberately does not backfill pre-existing providers.
This profile does not convert an ordinary provider or issuer-only grant row.
It reuses the exact `identity_organization_provider_roles` versions 1–2 and
the existing `identity_enterprise_oidc` provider-source version 7; these shared
history names do not select OIDC runtime. Existing OAuth2/OIDC/SAML histories
retain every installed version and checksum. The dedicated
`identity_enterprise_oauth2_role_snapshot` namespace appends the public
organization owner's expansion version 1 and validation version 2. They commit
separately, use its bounded lock timeout and `NOT VALID` then validation, and
must both be installed before the selected callback runs. No DDL is rewritten,
row backfilled, or issuer-only grant reinterpreted.

After installation, disabling the writer requires clearing `RoleSnapshot` and
setting `RetainRoleSnapshotHistory=true`. Keep the existing organization
custom-role configuration and OAuth2 profile. This retains migration recognition
and effective role reads, not snapshot processing. With selected stored provider
metadata still installed, the unselected callback denies before contacting the
provider; retaining history cannot activate synchronization. Disabling does not
erase durable grants or convert evidence. Both migration steps are forward-only.

The consumer example shows a selection fragment for a complete graph. The
focused integration journey uses the existing task-owned PostgreSQL and
loopback TLS issuer/signup harness, native registration and HTTP organization
role administration. It covers grant/withdrawal, common session/cookie/replay
custody, incomplete denial without effects and retained-only refusal. Ordinary
OAuth2 remains a separate affected acceptance case.
