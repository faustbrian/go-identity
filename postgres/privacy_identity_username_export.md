# Identity profile and username staged export

Select `NewIdentityWithUsernamePrivacyExportContributor()` **instead of** the
profile-only `NewIdentityPrivacyExportContributor()` in the native contributor
registry. Both use `identity/privacy-cut-v1` and the `identity` owner; registering
both is not supported. Email and phone remain separate contributors.

The combined fragment contains the existing canonical active identity row first,
then current username identifier rows in native identifier-ID order. It retains
the existing public portable V1 allowlist. Retired values, contact values,
normalization policy, internal versions, profile images, attributes and credentials
are not serialized. Non-username values are CASE-redacted before database transfer.

This is opt-in for the explicitly qualified native tracked cohort, not a way to
qualify imported or previously untracked history. Select the existing identifier
normalization migration used by username writers. Registration, profile and
identifier writers must preserve the same user lock and tracked lifecycle path.
Missing tracking, a changed cut, missing/nonactive identity, unbound/malformed
username state, or a complete identifier partition above 128 fail closed.

## Local verification, 2026-12-16

Executed in the private source snapshot based on
`edd15a4d02b6c13d412e9142383ba80fc8cce9fa`, using Go 1.27.5, `GOWORK=off`,
`GOMAXPROCS=2`, `-p=1`, `-mod=readonly`, public sumdb verification, task-owned
caches and a fresh UTF8 PostgreSQL 18.7 instance restricted to loopback.

The exact tagged selection passed in 1.382s:

```sh
go test -C postgres -tags=integration -p=1 -mod=readonly \
  -run '^TestPrivacyIdentityUsernameExport' -count=1 -v .
```

Tagged `go vet -C postgres -tags=integration -p=1 -mod=readonly .` also passed.
Affected existing profile/contact and new contributor regressions passed in
0.293s with `go test -C postgres -p=1 -mod=readonly -run
'^TestPrivacy(Identity|Identifier)' -count=1 .`. The task-owned PostgreSQL process
was stopped normally; its data/logs and the task-owned caches were removed.

This proves the actual predeclared-user registration writer, actual username
rename/retirement writer with staged audit and lifecycle, encrypted fragment/job
storage in the same original locked Work, and the published V1 fragment renderer.
The current renamed username appears exactly once with the canonical profile;
its predecessor and contact values do not appear. A later real tracked
`UserUpdateUnitOfWork` changes the frontier and the old cut is refused before
staging. Missing tracking/subject, foreign tenant, unbound username, future
verification time and the 129-row overflow sentinel also deny without staging.

The populated query proof uses 20,000 users, 40,250 identifiers, nine tenants and
16,000 users in the hot tenant. Native bindings are text/text/int4 OIDs
`25/25/23`, binary formats. Normal unforced plans use the existing scoped
`identifiers_pkey`; some select a bitmap scan and small complete-partition sort.
No sequential scan, schema change, new index or planner-setting override was used.

| Case | New-query warm client samples | All three contributor reads |
| --- | --- | --- |
| 129-row sentinel | 192.958, 197.542, 174.792 microseconds | 303.542, 327.500, 281.042 microseconds |
| Exact 128-row bound | 179.458, 165.958, 160.041 microseconds | 291.458, 265.375, 248.292 microseconds |
| Missing subject | 78.208, 68.542, 76.958 microseconds | 172.209, 158.958, 163.416 microseconds |

Samples include native transfer/decoding after one discarded warmup. They exclude
transaction setup, admission/allocation, encryption, EXPLAIN and rollback. This
is synthetic warm-query evidence, not production latency or contention evidence.

The registration material/audit/outbox participants, privacy admission and other
owners' absence are explicit test seams. This component does **not** prove the
ordinary authenticated username signup/verification/signin/protected-rename
journey or whole-export activation. That distinct existing Reference journey is
`TestReferencePostgresUsernameHTTPS`; all relevant native coordinators must opt
into tracking, and its export integration is outside these files.
