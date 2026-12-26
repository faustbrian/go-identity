# Anonymization consumers and settlement

A user anonymization freezes the 28 lifecycle consumers of
`identity.UserAnonymizeConsumers()` with its admission. Settlement
(`postgres.UserAnonymizeSettlementService`) terminalizes the generation only
when every frozen consumer is closed and no export object blocks it.

A consumer closes in one of two ways:

- **Applied.** Its owner records the consumer's signed acknowledgement as an
  owner application. This is evidence that the consumer erased, or found
  nothing to erase, for the admitted generation.
- **Never composed.** Inside the settlement transaction, the composition owner
  proves through `postgres.UserAnonymizeConsumerAbsence` that this graph never
  composed the consumer and that none of the consumer's storage holds rows for
  the user. Settlement then records an application with
  `absence_reason = 'never-composed'` and no acknowledgement.

A never-composed application is evidence of absence, not of erasure. It
states that this deployment never held that consumer's data for the user; it
says nothing about any other deployment or store.

A consumer stays open, and settlement stays pending and names it, when:

- it has no application and cannot be proven never composed;
- it was composed at any earlier time, even if it is disabled now;
- its storage still holds rows for the user;
- its data lives only outside the PostgreSQL database (a Valkey cache or a
  separate preview database) in a deployment whose composition record
  predates the identity schema's ledger, so absence cannot be proven there.

Proving absence takes a share lock on the composition record, so a
composition that commits concurrently keeps the consumer open: the
settlement then conflicts instead of closing it.
