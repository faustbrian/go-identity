# OAuth proxy production-global compromise

This opt-in profile binds the original production directory authority and epoch
to the existing tokenless encrypted OIDC handoff. A preview's independent local
directory epoch cannot establish that production's authority remains current.
The preview therefore reads the configured production primary on binding,
reservation, evidence opening and delivery. It caches no observation; an outage,
unknown result, mismatched source or old epoch denies without a session bearer.
Each primary read is capped at five seconds and the selected preview command
lifetime is capped at twenty seconds. No observation renews the original flow,
envelope or command deadline.

## Select both origins

Set `productionConfig.Start.BindProductionGlobalAuthority = true` before
constructing the existing `OAuthProxyProduction`. Construct a separate
`oauth/postgres.NewProxyProductionAuthority(primaryReadPool, tenant,
productionDeployment, globalAuthorityID, maximumReadDuration)` and assign it to
`previewConfig.OAuthProxyPreview.Native.ProductionAuthority` before composing the
preview. The read pool must target that exact authoritative primary, not a
replica, and need only read the selected global and tenant directory authority.
The caller owns its lifetime and cleanup. Production and preview keep separate
local transaction pools; neither the reader nor handoff writes production users,
accounts or sessions.

For remote initiation, also set
`OAuthProxyRemoteConfiguration.ProductionGlobalAuthority` to the same configured
ID. The authenticated control protocol selects version 2 on both ends and binds
the original production epoch. Unselected peers retain version 1 and its original
wire shape. There is no cross-version or missing-field fallback. Global evidence
uses a separate authenticated context; changing the authority or epoch, or
downgrading the binding to legacy, cannot open the original envelope.

Deploy globally bound writers and readers together. The selected reader denies
legacy handoffs; it does not guess their production snapshot. Retain and reconcile
legacy custody through its original owner before selecting cleanup. Available
but unretained wrapping keys remain rejected by the existing evidence codec.

## Consume the original global-compromise admission

This finite composition is for exactly one tenant/provider and its one actual
production/preview pair. Additional or historical custody estates cannot be
claimed complete by this profile. Foreign-tenant custody and unsupported legacy
or mismatched bindings fail closed instead of being silently skipped.

Install the existing native `ProxyRetirementMigrationSource` and
`ProxyRetirementDrainMigrationSource` in each actual custody database. When
this graph composes the global-authority advance, its own ledger owns the
global-consumer acknowledgement-shape chain: it installs the kernel
`OAuthProxyGlobalConsumerMigrationSource` suffix, then the risk and One Tap
suffixes, after `GlobalAuthorityCascadeMigrationSource` (versions 1501-1506).
Do not install these suffixes yourself on that primary; an install found
outside the ledger is refused at startup by name, never adopted. The proxy
suffix expands nullable consumer checkpoint/acknowledgement fields with a
two-second lock timeout; validation is a separate migration. It neither
backfills data nor advances an epoch. Keep the chain listed with
`RetainGlobalConsumerShapeHistory` if the advance is later deselected.
Old pending-source writers remain compatible. Disabling the new consumer leaves
the additive history and unresolved admission intact; do not reverse the schema
to erase acknowledgements.

Obtain `features.OAuthProxyGlobalCompromise(production, globalConsumerPool)`.
The separate operator-owned production-primary pool needs the exact global
source/journal reads and proxy-consumer checkpoint/acknowledgement writes, never
production identity mutation. The production runtime keeps only the native
custody, command/grant, audit/outbox and bounded local drain-table privileges.
This does not grant it global-advance or global-consumer authority.

Before issuing the original native `GlobalAuthorityAdvanceService.Advance`, freeze
the handle's `Contract()` under `identity/oauth/proxy` in its existing consumer
manifest. The fingerprint includes the exact pair, schemas, provider profile and
maximum writer lifetime. A different configuration cannot adopt an older
admission. The existing native global command remains the sole epoch, source,
audit and outbox owner.

After that command commits, identify its exact authority, cascade and source
command with `kernel.OAuthProxyGlobalConsumerScope`. `StepProduction` and
`StepPreview` reuse the existing native retirement journal, one-use grant effect
and bounded durable drain. Custody discovery scans at most 32 rows plus one
lookahead; each call retires at most one original and uses bounded source, estate
and checkpoint probes. The first observation latches a primary-clock scan
cutoff after the selected in-flight writer lifetime; retry never restarts it.
Until that cutoff, return conflict rather than sleeping or treating source
occurrence time as commit time. New-epoch originals remain untouched. Unknown
provider exchanges retain their original unresolved callback history; local
erasure does not classify an external outcome.

Call `Acknowledge` only after both native traversals report exhausted. It also
independently reads both actual durable checkpoints before updating this exact
pending proxy consumer. It changes no other consumer and never marks the whole
global cascade complete. After an interrupted or unknown result, retry the same
scope; retained source, journal, page and acknowledgement records own recovery.

The profile adds no HTTP endpoint, provider driver, token relay, privacy platform
or authority transition. Identity anonymization/deletion and social-provider
unlink remain separate catalog consumer work; this profile does not claim them.
