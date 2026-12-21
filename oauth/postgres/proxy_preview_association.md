# Preview account attribution

`ProxyPreviewConfig.RetainAccountAssociation` selects an additive, preview-only
attribution record. Apply `ProxyPreviewAssociationMigrationSource` to the same
preview OAuth schema, using an unused migration version after the existing
preview-binding history, before enabling the selection. The default profile
does not require or write this table.

The existing native callback authenticates the original browser and encrypted
provider evidence, then resolves the exact local account and link generation.
Only its acknowledged preparation can produce the association. The callback's
existing coordinator writes it in the same Work as the session and one-use
preview handoff consumption; a rollback retains neither session nor association.
The original callback command commits the selection, so retrying it with a
different profile cannot add attribution to an older committed result.

The record contains opaque tenant, user, account, flow and command identifiers,
the exact account/social-link versions and the preparation generation. It
contains no provider subject, email, profile, code, token or browser credential.
It is a correlated observation, not an identity/link authorization grant.

Anonymous initiation and Bind do not establish an account and create no
association. Production custody remains unchanged and is not associated with
this preview account. This profile adds no unlink consumer or cross-deployment
cancellation authority and does not close the proxy lifecycle catalog.
