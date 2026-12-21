# Selected API-key last-used observation

Set `APIKeyConfiguration.Usage` to an `apikey.NewUsageObserver` value to select
the native owner's bounded successful-use observation. Composition copies the
policy into its existing native service. Nil preserves the original catalog,
verification and metadata behavior; it does not require the usage table.

The selected API-key migration catalog installs the independent
`identity_api_key_usage` history after the key schema. Apply that complete
catalog before initializing/using the selected graph. The native migration is
additive, leaves unknown historical use unset and has no destructive rollback.

Current authorized owner `Get` and `List` return `Record.LastUsedAt`. Original
attempt replay, denied permission use and quota exhaustion do not advance it.
The timestamp is sampled metadata, not authority or an audit history; it does
not alter credential bytes, owner/configuration epochs, permissions or expiry.
Every writer must retain the same configured interval for each observed key.

Selecting existing TLS Valkey metadata does not change observation ownership:
even a warm positive entry calls the actual native verifier, whose original
successful Work records use. The cache's original absolute deadline is not
renewed by this projection. No cache authority, new route or HTTP wire property
is added. HTTP metadata remains its independently versioned explicit projection.

The dedicated integration witness uses actual signup, native creation, owned
PostgreSQL and TLS Valkey. It proves default operation without the optional
table, original successful timestamps, warm advancement, replay/denial no-write,
current owner Get/List, copied policy, tenant refusal and unchanged key expiry.
