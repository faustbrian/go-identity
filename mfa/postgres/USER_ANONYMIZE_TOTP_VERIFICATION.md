# Native TOTP signed-verification disposal

This slice owns only persisted active-TOTP signed verification material. It
does not erase OTP proofs, continuations or enrollment output and does not
acknowledge the full MFA consumer.

## Caller and custody shape

The caller begins a primary transaction, invokes
`stepUp.EraseUserAnonymizeTOTPVerificationPage(ctx, tx, scope, selection, page)`,
commits, then retains the returned proof cursor. Each call repeats exact native
account anonymization admission and legal-hold locking. The caller must roll
back every error. A page is limited to 1..64 original verification rows plus one
lookahead; no credential leaves the operation.

Two shapes were considered: retain the existing issuance/use row with nullable
signed material, or create a separate disposal tombstone and copy retained
identity/use metadata into it. The former preserves the existing recovery and
foreign-key authority without a second history owner. Only `record` becomes
absent. An irreversible trigger rejects absent inserts, material resurrection,
and changes to disposed history. Present originals must pass canonical tuple
and signature validation before disposal, using the active-step-up service's
frozen verification keys. Already disposed rows are unchanged.

Disposed rows cannot be deleted. The optional schema rejects table truncation
because that operation cannot preserve individual retained originals; its guard
does constant work rather than scanning history. Ordinary deletion of an
undisposed row remains unchanged for existing canonical command retirement.

## Expand, code, activate

Install the add-only `UserAnonymizeTOTPVerificationErasureMigrationSource`
suffix in an earlier schema deploy. Existing migration bytes and non-null
writers remain unchanged. The suffix uses a five-second lock wait and only
metadata changes; it scans, backfills and erases no rows. There is no new
CHECK/FK that needs a populated-table validation scan. Preserve the schema if
runtime code is reverted; terminal material absence cannot be undone.

Next deploy the disposal-aware TOTP proof reader and original outcome recovery
to all workers while erasure remains unselected. Old workers may continue
operating during schema expansion and this upgrade because no absent record
exists yet. Drain all old recovery readers before activating erasure. Only then
select the consumer operation, before exposing it through Reference startup and
readiness. Reverting to pre-upgrade readers after activation is unsupported:
their recovery assumes the signed record still exists. Do not weaken existing
recovery authorization to compensate for an anonymized account.

Disposed proofs are unavailable to every fresh signed-proof lookup. Original
committed command recovery remains credential-free, using the retained original
native row and existing kernel recovery/audit evidence. Ordinary undisposed
recovery still verifies the original signed record. No outcome is synthesized
from a missing row or malformed present original.
