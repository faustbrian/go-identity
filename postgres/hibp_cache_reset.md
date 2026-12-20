# HIBP cache-reset projection

`HIBPCacheResetRegistration` is the exact service-owned record operation.
`risk/postgres` owns provisioned state, expected-version CAS and current service
authority. Kernel admits the exact descriptor, independently allocated original
event and actual receipt, then projects `hibp.cache_reset.v1` through the existing
canonical Work outbox phase. No generic risk dispatch or cache maintenance is
added. Historical FeatureReceipt metadata never grants current cache authority.

The outbox explicitly implements
`CanonicalHIBPCacheResetLifecycleContributor`; a legacy contributor cannot
downgrade selected events to JSON. Existing command/event uniqueness, required
audit, reservation, original recovery and transaction ownership are unchanged.
