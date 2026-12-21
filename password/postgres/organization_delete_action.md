# Organization deletion-action proof prerequisite

This explicitly selected profile adds only the password owner's original
`identity.organization.delete` reauthentication custody and one-use marker. It
does not implement organization deletion, its durable cascade plan, membership
disposition, legal holds, cleanup or terminal acknowledgements. Archive and
restore retain their existing schemas and behavior; user deletion is unrelated.

## Composition and custody

Configure the existing `ReauthenticationService` with the exact delete action,
password-verification purpose and trusted audience. Select the matching existing
`ActionPrimarySource`, bearer/cookie transport and at most 15-minute proof age.
No proof, session, credential or authority is minted by descriptor selection.
The source authenticates the real signed committed password record and original
session, and retains the original exclusive deadline rather than renewing it.

The dedicated `organization-deletion` schema belongs to the existing
`organization/postgres` / `organization.membership` participant. Its command
binds the exact original tenant, authenticated self actor/user, organization
record and command ID. Archive/restore framing, foreign records and distinct
target users cannot substitute for that original admission. The native owner
must separately authorize the organization, retain its original deletion plan,
check current factor/risk policy and use the sole coordinator Work.

`Admit`, `Consume` and final `Check` remain the existing password participant
methods. Consumption uses the existing signed-record row, command foreign key
and unique one-use marker, atomically with the protected owner effects. A late
failure rolls consumption back; a committed consuming command prevents another
command from reusing its proof. Historical proof custody alone supplies neither
current permission nor a completed organization mutation.

## Forward-only installation

`OrganizationDeletionReauthenticationMigrationSource` takes the complete
installed native `Base` and three strictly increasing versions:
`AddVersion`, `ValidateVersion` and `CutoverVersion`. The base must include the
organization lifecycle proof predecessor and every selected native optional
purpose; a complete existing anonymize expansion is retained when installed.
Unknown, changed, incomplete or incompatible histories fail closed. No old
migration, signed record, consumption marker, foreign key or index is rewritten.

Install the suffix before selecting the new consuming profile:

1. Add the expanded check `NOT VALID` with a five-second lock acquisition bound.
2. Validate it in a separate transaction, leaving the old check effective.
3. Perform the guarded metadata-only cutover in another bounded transaction.

The old check continues denying delete consumption until cutover. Existing
purposes retain their exact prior predicate and tuple guards throughout. The
new check adds only the exact organization-delete purpose, not arbitrary future
actions. The existing native three-phase constraint-expansion implementation is
reused; there is no new replay table or migration execution owner. No data
backfill or destructive downgrade is provided. Reverting consuming code leaves
the additive schema intact and older purposes usable.

## Evidence boundary

The selected native witness creates a real password signup/session and signed
reauthentication, consumes archive and restore predecessors, applies the suffix
without changing their retained signed rows, then exercises delete proof
foreign-scope refusal, consumption rollback, commit and reuse denial through
the original Work. Its controlled organization participant proves the proof
owner only, not organization policy or any deletion effect. External risk
counting remains the existing explicit fixture boundary.
