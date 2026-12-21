# Selected current-address email factor fence

`RequireManagedEmailFactors` admits the public Kernel's exact
`CurrentAddressChangeRequestOperation` and
`CurrentAddressChangeConfirmationOperation` for the registered
`identity/email/postgres`, `identity.email`, version-one owner. Both must be
bound to the same nonempty self-user subject, original command and complete
schema. Service actors, distinct actors, other owners, mixed operation/schema
pairs, changed record/version policies and future schemas deny.

This is the existing known-empty MFA profile, not a new factor permission or
an independently executable admission. The original command must match the
currently invoked owner's coordinator Work. Missing, enrolled or changed factor
state still denies at the exact retained positive generation. The same existing
`readKnownEmptyFactors` implementation and Work-held primary factor lock apply
during preparation, Apply and final checks; no initialization, copied SQL,
factor use, enrollment or absence inference is added. Ordinary managed email
and explicitly selected TOTP profiles retain their existing owners and schemas.

Use the normal public Kernel dependency before composing these native email
phases. This prerequisite does not consume an old-address capability, attach a
candidate, issue a new-address link or prove the complete email-change journey.
Those effects and the real PostgreSQL acceptance remain the native managed
email owner composing the original Work.
