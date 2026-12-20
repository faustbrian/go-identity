# Shared session-cache membership cutoff

Select `Session.Cache` together with `Organization.ActiveSelection` to reuse
encrypted session admission across independently composed Reference graphs.
Each graph owns its session service, encrypted codec and Valkey transport.
Sharing requires the same trusted deployment profile, envelope keys, retained
lookup keys, namespace key, namespace and deployment epoch. Valkey remains a
positive projection, not a membership or session authority.

Issue the bearer through the native password flow and select its organization
with `FeatureSet.Organizations().SetActiveOrganization`. Ordinary
`FeatureSet.Sessions().Get` and the opt-in session GET route may then reuse the
same original admission in another graph. Hits and resealing preserve the
first authoritative deadline, which expires no later than 20 seconds after
that read began. They cannot acquire a fresh lease from the other graph.

Remove membership through the native organization owner. Protected operations
read primary authority; even if no cache invalidation arrives, both ordinary
read graphs must refresh at the original deadline and deny within 30 seconds
of removal. Readmission does not repair the stale session's retained
organization authority. Never retry by changing cached timestamps or treating
the projection as current membership.

The focused characterization test
`TestReferenceSessionCacheIndependentGraphsMembershipRemoval` uses genuine
registration, verification delivery, bearer issuance, active selection, member
removal and readmission. It checks both Go and HTTPS consumers on two graphs,
including an actual shared encrypted hit without a second primary read.
It uses the original system clock and waits only for that admission's original
cutoff. It does not claim separate-OS-process, failover or whole-unit qualification.

With a task-owned disposable PostgreSQL server containing the empty
`identity_test` fixture-admin database and the repository's TLS Valkey fixture
harness:

```sh
cd tools
GOWORK=off go build -mod=readonly -o /absolute/task-owned/testenv ./testenv
cd ../reference
GOWORK=off IDENTITY_REFERENCE_POSTGRES_PORT=56567 \
  /absolute/task-owned/testenv -services=valkey-tls -- \
  go test -mod=readonly -tags=integration -count=1 \
  -run '^TestReferenceSessionCacheIndependentGraphsMembershipRemoval$' .
```

Use Go 1.27 and task-owned `GOCACHE`, `GOMODCACHE` and `GOTMPDIR`. The harness
creates its own TLS CA, credentials, network and random loopback ports and
removes them on exit. The test accepts its `VALKEY_TLS_*` environment directly
and verifies the configured certificate hostname; it does not weaken TLS or
require a pre-existing cache. The existing
`IDENTITY_REFERENCE_SESSION_CACHE_FIXTURE` format is also supported.
