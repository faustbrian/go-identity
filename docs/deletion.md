# Native self-service deletion admission

This finite profile supports a fresh single-factor password cookie session.
It is a native Go service, not an HTTP/reference mount or a hard-delete worker.
Passkey, provider-only emailed confirmation and administrator recovery profiles
are not enabled by these constructors.

## Request and confirm

1. Freeze `identity.DeletionRequestCommandSpec` from the authenticated native
   session and observed primary user, authority, privacy and legal-hold versions.
   Pin the complete `postgres.DeletionConsumerManifestDigest` from the configured
   contracts for every owner returned by `identity.DeletionConsumers()`.
2. Obtain a genuine signed password proof through the existing
   `password/postgres.CookieVerificationWorkflow`, explicitly configured for
   purpose `identity.password.verify` and action `identity.deletion.request`.
   `DeletionPrimarySource` requires the original cookie, stored CSRF token,
   same session/version, current password authority and at most five-minute
   original session/proof freshness. Caller fields do not establish freshness.
3. Call `DeletionService.Request` with `NewDeletionRequestCommand`. It burns
   that password proof's original native one-use marker and issues the exact
   intent-bound confirmation capability in the same Coordinator transaction as
   the request row, protected audit and original command result. The user stays
   active. Only a proven new commit releases the opaque confirmation proof.
   Keyed replay returns the immutable receipt without another bearer.
4. Read the original grant through the same native issuer and construct
   `NewDeletionConfirmCommand` with a distinct command ID and the unchanged
   request. Confirmation requires the same original native session and CSRF,
   current primary authority and every expected version. The native capability
   participant reserves, applies and finalizes that one original proof.
5. A committed confirmation suspends the identity, advances its user,
   identifier, credential and privacy epochs, sets `deletion-pending`, and
   atomically records `identity.deletion_requested.v1` with a cascade ID,
   generation one and all 29 required consumer contracts. Records remain.

The existing command journal owns idempotency and unknown commit outcomes.
No proof is reconstructed or redelivered after an ambiguous response. Repeating
the original request while its original proof and session remain eligible can
observe its receipt; changing its frozen intent conflicts. A revoked or blocked
session cannot disclose an old receipt. Confirmation does not reactivate the
old session for receipt recovery.

## Composition

Register the exact native domain repository, audit contributor, lifecycle
outbox contributor, capability issuer and one-use participant in one
Coordinator. `DeletionServiceConfig` binds the native
`DeletionPrimarySource.PreparePassword` and `PrepareSession` methods. Its
confirmation preparation calls the same native issuer's `Prepare` with
`BuildDeletionConfirmationPayload`; `PreparedIssuance` directly implements
`DeletionPreparedConfirmation`. The capability adapter must provide the typed
`PrepareDeletionConsumption` method. Do not substitute an application replay
store, fabricated grant, session projection or generic caller transaction.

Apply `postgres.DeletionMigrationSource` after the existing native status,
privacy and validated privacy-active fence. It only adds empty tables.
Apply all three `password/postgres.DeletionConsumptionMigrationSource` phases
before enabling the writer. That source accepts authenticated native password
histories, with or without the anonymization consumption suffix installed
before it; that suffix must then be the last step changing consumption.
Earlier migrations and proof records are never rewritten.

## HTTP

`http/session.NewDeletionOperations` serves POST `/v1/deletion/request` and
POST `/v1/deletion/confirm` for this profile only, with the original session
cookie, exact HTTPS Origin and stored session synchronizer in `X-CSRF-Token`.

1. The client calls POST `/v1/password/verify` for purpose
   `identity.password.verify` and action `identity.deletion.request`.
2. It sends that response's unchanged `proof` object as
   `{"proof": {...}}` to POST `/v1/deletion/request` with one
   Idempotency-Key. The route loads the original signed record by its
   `proofID` through `DeletionConfig.Proofs` and refuses one whose tenant,
   purpose, action, audience or timing differs from the object with the
   owner's own 403 `forbidden`, so the answer does not say which layer
   refused. The
   object grants nothing; the owner verifies the record against the session
   and consumes it once. No password reaches this route and there is no
   second password verification endpoint. The confirmation token is in the
   response body of the call that issued it only.
3. It sends `{"confirmationToken": "..."}` to POST `/v1/deletion/confirm`
   without an Idempotency-Key. A committed confirmation answers
   deletion-pending and clears the session cookie; a 401 clears it too.

A 503 without `commitOutcome` means nothing was committed: retry a request
with a new Idempotency-Key, or retry the same confirmation, which was not
reserved. A 503 with `commitOutcome` `unknown` means the outcome may have
committed. It carries no `commandID`, because the transport cannot verify
which command the attempt ran, so the client recovers by retrying: repeat the
same request with the same Idempotency-Key, which replays its original
outcome, or repeat the same confirmation, which stays reserved and completes
once the original attempt's lease has passed. Only a refusal after
reservation (403) spends it, and a 409 means it is already spent; either way
the user requests deletion again.

Each route's owner must call its admit callback exactly once, after
authenticating the session and before consuming a proof or committing. An
outcome reported without that call answers 503 with `commitOutcome`
`unknown`, like every other outcome that may have committed.

## Consumer boundary

Native consumers borrow their existing bounded primary transaction through
`LockDeletionConsumerAdmission`. It verifies the original committed command,
exact pending generation, frozen contract, retention revision and live user
barrier. It returns the live hold; it grants no permission to erase held data.

`DeletionConsumerApplication` is configured with one trusted same-primary
completion reader. It accepts only that reader's already committed,
authenticated `LifecycleAcknowledgementV1` for the exact consumer, original
kernel event, contract and generation. Pending, unknown, limited and unproved
not-applicable observations remain unacknowledged. Exact replay preserves the
original digest. This owner does not mint a replacement acknowledgement.

Even acknowledgement by every consumer leaves the cascade pending. There is
no terminalizer, `identity.deleted.v1`, hard deletion, external deletion claim,
erasure worker or retention/hold reconciliation in this baseline. The native
locale/proxy cleanup implementations are separate consumers of this seam.

## Evidence

`password/postgres.TestDeletionNativePasswordRequestConfirm` exercises actual
native cookie signin, signed password verification, one-use capability
issuance/consumption, audit, outbox, command journal and authority denial on
PostgreSQL. Its consumer-application partition uses an explicitly documented
same-primary fixture reader, not a claim that locale or proxy cleanup exists.
