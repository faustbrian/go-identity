# Selected preview retirement after account unlink

`FeatureSet.RetireUnlinkedOAuthProxyPreviewOrigin` accepts the original committed
`social_provider.unlinked.v1` envelope and one explicit native
`ProxyPreviewUnlinkRetirementRequest`. It dispatches to the selected preview
owner; it adds no HTTP route or independent unlink authority.

The preview configuration must select `RetainAccountAssociation` before the
original callback. Install both `ProxyPreviewAssociationMigrationSource` and
the preview `ProxyRetirementMigrationSource` histories before using that
profile. Ordinary callbacks do not retain this association or opt into this
consumer. Existing anonymous artifacts cannot be attributed retroactively.

The native owner authenticates the original unlink's committed command receipt
and immutable event binding. Within the existing retirement Work, it matches
the exact original flow, origin and callback command to the opaque tenant,
user, account, account version and social-link version retained at callback
completion. A different original, account or link generation is refused.

Retain the same retirement command, flow, origin and original envelope for
retry or unknown-commit recovery. A successful result concerns only that
selected completed preview. Its already-spent grant remains spent, its
settlement and original binding remain intact, and no provider exchange,
provider revocation or production write occurs.

This is not a lifecycle subscriber acknowledgement or a terminal cascade
claim. It neither discovers other artifacts nor retires unbound anonymous
production flows. Session revocation and wider account/user lifecycle work
remain separate consumers.

The dedicated integration witness uses the existing real signup, social link,
two-origin proxy completion and password-authorized native unlink producer.
It does not seed unlink history. It checks wrong-original refusal, one exact
retirement, preservation of a second completed preview and both spent grants,
and exact replay without duplicate audit or lifecycle effects.
