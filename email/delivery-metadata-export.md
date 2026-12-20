# Selected native email delivery metadata export

Select `postgres.NewEmailWithDeliveryHistoryPrivacyExportContributor(source)`
with `delivery/postgres.NewEmailDeliveryMetadataSource(deployment)` instead of
the current-only or verification-history-only email factory. Register only one
email contributor. Existing factories and operational delivery remain unchanged.
This library profile does not select a public privacy request endpoint.

The original privacy-export Work and exact V1 subject snapshot remain the sole
scope, transaction, fragment encryption, digest and terminal-outcome authorities.
The consumer-owned `EmailDeliveryMetadataSource` borrows only a closed
`EmailDeliveryMetadataReadWork`: authenticated tenant/subject and fixed bounded
reads. It has no pool, transaction getter, arbitrary SQL, write, send or commit
authority. The native source starts no provider calls or delivery workflow.

Install the existing original intent, attempt and status-version migrations,
the birth-tracked email/lifecycle schema, and then the forward-only
`EmailMetadataExportIndexMigrationSource`. Its separate concurrent partial
subject-prefix index runs outside a transaction, before opting in to the new
reader. The selected reader denies a missing, invalid, unready or dead index.
An interrupted concurrent build may leave an invalid index; inspect and remove
that exact invalid build concurrently before reapplying the migration. Existing
factories work without the new index; code rollback leaves durable metadata
and the index intact. There is no destructive down migration or row backfill.
Concurrent creation still consumes IO and can wait for older transactions;
schedule it with the existing migration owner's operational limits.

The combined fragment uses `identity.email.lifecycle-export.v1`, preserving
current canonical identifiers and actual birth-tracked verification history.
`delivery_history` contains only original opaque intent/command IDs, two exact
email purposes, retained local state/status version, original creation/expiry
times and bounded attempt generation, number, outcome and observed timestamps.
It excludes recipients, OTPs, links, message bodies, provider diagnostics,
provider references, worker identity and lease custody. Local `submitted` with
an `accepted` attempt is not evidence of provider delivery or email ownership.
Database timestamps remain original clock facts, not invented monotonic times.

Only original native password/username signup, email verification-send,
change-request and change-confirm operations qualify. Anonymous signup requires
the actual birth-command and successful non-accepted-only registration binding;
neither a matching subject string nor an arbitrary send purpose establishes
membership. Missing registration stays a candidate and fails validation rather
than silently dropping an intent. Other delivery purposes are not exported by
this finite profile.

The V1 cut is the checked sum of the positive native lifecycle frontier and
the selected retained intents' status versions. This is valid only because the
native immutable trigger forbids deletion/rebinding, every relevant update
advances the database-owned status version, and payload retirement changes
status without removing membership. Original command correlation is required
even after payload erasure. No existing native retention writer removes attempt
history. Attempt lease renewal changes no exported fields. The original user
lock fences new user-bound intents; fixed SHARE locks fence the original birth
marker and selected intents against async status/custody changes until export
commit. Staging recomputes both frontiers and rejects a different sum, scope,
contract or retained invocation. Overflow never wraps to a previous cut.

At most 128 intents, ten attempts per intent and 256 total attempts are admitted.
The reader uses one-row look-ahead and fails atomically on larger histories;
it never exports a truncated usable prefix. Per capture it performs readiness,
birth and bounded candidate reads plus at most one fixed attempt read per
selected intent, in addition to the existing email projection reads. Subject
links and command IDs remain personal metadata, not anonymous data.

The selected Reference proof uses real signup confirmation, managed enqueue and
async Claim/Send/Complete, then original encrypted staged-fragment reads. A later
privacy request invalidates earlier disclosure authority without rewriting the
earlier ciphertext. This adds no lifecycle erasure of verification/delivery
history, zero-email deletion producer, whole-export qualification or full email
W2/W3 closure.
