# Bounded usage observations

`NewUsageObserver(minimumInterval)` selects an immutable positive,
microsecond-exact sampling interval. `Observe(previous, authenticatedAt)` is a
pure decision: no authentication, I/O, storage, timer or callback is introduced.
Only the existing native owner may persist that decision after proven successful
authentication inside its original Work. Caller timestamps are not credentials.

The first successful use records its original authenticated timestamp. A later
success may advance it only after the minimum interval. Repeated original time,
backward clocks and successful use inside that interval retain the prior sample.
Zero previous time means historical usage is unknown; zero or noncanonical
authenticated time is invalid. No prior use is invented or backfilled.

`Record.LastUsedAt` is a sampled management projection, not credential identity
or verification evidence. It does not change `Version`, `AuthorityVersion`,
configuration/owner epochs, permission ceilings, quota or original key expiry.
It cannot renew an observation's `ValidUntil` or a cache deadline. Zero means no
selected durable usage observation is known. A sample is not an exact access
log or a count of all requests.

Native tracking must be explicitly selected. Its owning table and successful
Work must enforce the same interval for the exact tenant/configuration/key.
Denied, quota-exhausted and failed transactions must not advance the sample;
original replay/recovery must never record a new use. Existing native ownership
and tenant checks remain mandatory before exposing sampled management fields.
