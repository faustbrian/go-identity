# Selected anonymous display-name transfer

Leave `Anonymous.Upgrade.DisplayNameTransfer` false for the existing no-transfer
profile. Set it true only when the graph's real anonymous signin schema already
admits an output-readable Public system-owned string display field. The graph
derives that source schema/field and the existing permanent signup target schema;
no alternate schema mapping, replacement name or application merge is accepted.

`Anonymous.Upgrade.DisplayNameTransferHistory` independently selects the exact
two forward suffixes and successor readiness guard. Live transfer implies this
history. After installing it, retain this flag when disabling live transfer;
the graph then uses default no-transfer native/HTTP owners while keeping its
installed ledger and CHECK expectations. Fresh defaults with both flags false
still require the predecessor. History-only selection never enables transfer,
adopts foreign history, or migrates schema backwards.

Select a separately named Public guest schema at signin when permanent signup's
schema is Personal. Do not relabel the permanent schema or its stored document.
`PasswordSignup` is required for this bounded Reference target profile. Native
complete-document validation still requires each actual target record to match
that schema; missing or incompatible profiles fail closed.

After constructing the graph, apply its selected native migrations through the
existing runner before serving selected HTTP. The display expansion follows
collision history; separate validation follows in another transaction. Existing
journals and authority are not rewritten. Their native five-second lock limits
and forward-only rollback rules remain unchanged. No backfill runs. If a step
fails, keep selected serving disabled and resume the failed forward step.

`HTTPAnonymous.Upgrade` remains independent. When selected, the existing route
accepts `{"field":"profile.display_name","disposition":"keep_source"}` inside
the unchanged bounded `conflicts` array. The canonical request schema advertises
only that extra combination. Identifier KeepTarget decisions remain available;
source identifiers, credentials, profile images and application resources never
transfer. Ordinary and CAPTCHA signin/deletion retain independent constructors.

The original target password proof, both cookies and synchronizers, original
request key and exact native Work still own the transition. The existing Kernel
profile writer copies the admitted source name, bumping only target core version
once while retaining complete attributes, image and security authority epochs.
Required failure rolls the entire consuming transaction back. Replay/recovery
retain both original command correlations and deliver no new session. Keep the
existing custody keys and use original queries if COMMIT is unknown.

The native schema suffixes stay installed when runtime selection is disabled;
retain `DisplayNameTransferHistory=true` for the reopened Reference graph.
The native default owner can recover already committed selected history without
executing another transfer. Default HTTP never accepts a new KeepSource request.
