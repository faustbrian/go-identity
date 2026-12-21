# Guarded canonical family event

`CanonicalSessionRevokeFamilyRegistration` selects only the published
`session-family-revoke-canonical` command schema of the original session owner.
The selected profile requires a service-account actor, one protected revocation
audit, the original independently supplied event ID and a positive family
predecessor with its immediate successor. No bearer, reason or member list
enters the event.

The original native `FamilyReplayGuard` remains responsible for deriving the
user/family from retired-token lineage, current service-actor policy and the
original absolute expiry. Its protected command fields stay in the original
command fingerprint and retained plan. Kernel requires the native
`FeatureCommitContributor` final source check; this registration cannot grant
authority to a raw family ID or create a missing source.

The original outbox must implement
`CanonicalSessionFamilyRevokedLifecycleSchema() identity.LifecycleEventSchemaV1`
with `LifecycleSessionFamilyRevokedV1`. A single-session or scalar-only outbox
does not satisfy that selection. After the native receipt, `Work.StageLifecycle`
projects the exact original event, binding and family before/after versions.
`Work.StagedLifecycle` retains the existing scalar transport identity beside
the distinct canonical envelope. No ID is allocated during staging.

This structural prerequisite activates no native mutation or consumer. The
native original family journal must capture the actual staged event in the
same Work before downstream invalidation/confirmation can use it. It introduces
no journal, inbox, dispatcher, transaction owner or alternate replay mechanism.
