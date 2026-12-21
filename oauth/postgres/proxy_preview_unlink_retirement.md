# Exact preview retirement after account unlink

Select `ProxyPreviewConfig.RetainAccountAssociation` and install the existing
association history plus both preview `ProxyRetirementMigrationSource` steps
before using `ProxyPreviewService.RetireUnlinkedAccountOrigin`.

Dispatch the original `social_provider.unlinked.v1` envelope alongside its
existing consumers. Supply a new command ID and one original preview flow and
origin command. The existing unlink decoder and kernel observer authenticate
the retained event binding, exact committed action and original account/link
generations. Current account state is not substituted for that history.

The preview owner authenticates its original encrypted custody and point-reads
the association under the existing retirement Work. Tenant, user, account,
account version and social-link generation must all match the original unlink.
Provider replacement or removal does not invalidate this historical selection:
the authenticated original binding must still match the exact tenant,
production deployment, preview deployment, origin, redirect and recipient.
Only then does the existing grant owner classify the exact original grant and
the same Work mark the preview custody retired, with its normal audit/event.
A settled grant remains settled; retirement never rewrites its provider or
session outcome. The association and original settlement time remain intact.

Retry the exact command, event and target after an interrupted or ambiguous
result. The existing native journal owns replay/recovery; no second queue,
receipt or terminal cascade acknowledgement is introduced. Relay retry metadata
does not change the original envelope binding.

This operation selects one already-associated completed preview artifact. It
does not discover an estate, retire another account or generation, associate
anonymous initiation, affect production custody, revoke sessions or call a
provider. Unbound anonymous/production flows and complete unlink, anonymization
and deletion consumer closure remain separate work.
