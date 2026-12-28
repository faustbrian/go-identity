# Canonical configured HIBP screening

## Opt in to canonical cache reset

`NewHIBPCacheScreening` composes the same configured screening with an explicitly
provisioned `risk/postgres.HIBPCacheResetExecutor`. Its immutable provider
`PolicyVersion` must match that exact native profile. The instance accepts only
its configured tenant; default Reference graphs and endpoints are unchanged.

Pass the original committed reset command ID to `ResetCache`. It freshly checks
native current query permission, exact original effect/current revision and
service epoch before touching cache. Stale/foreign/unavailable control leaves
cache unchanged. Duplicate current application does not discard warmed data;
an applied newer selection excludes a late older observation. This is snapshot
admission, not a database lease. No caller-supplied receipt grants authority.

Client reset cancels/fences abandoned fetches and clears bounded private cache,
without renewing provider freshness or closing borrowed dependencies. It emits
no second event and adds no journal, checkpoint, runner or provider request.
Stop and join callers before bounded `Close`; retain existing sink/transport
ownership. Native schema, provisioning and Work semantics are documented in
[the native profile](../risk/postgres/hibp_cache_reset.md).

`NewHIBPScreening` explicitly composes the existing HIBP client, observed checker
and neutral risk provider. It does not change existing graphs, mount an HTTP
endpoint, decide password acceptance, or introduce a configuration database or
lifecycle journal. The baseline command screens signup, reset and change
through it by default, with fail-closed audit delivery to its audit custody,
so it caches range responses in memory for 24 hours with the Reference
concurrency and timeout; `-hibp-lifecycle` selects the managed lifecycle
instead.

## Configure and compose

Supply a current immutable `risk.Policy` enabling HIBP for the actual password
creating operations, with `HIBP.CacheTTL` of 24 hours. Transport, clock, audit
sink/buffer/alert and optional telemetry remain host-owned, bounded and
concurrent-safe. The transport must verify TLS, honor cancellation and avoid
credential injection or sensitive logging. The fixed range endpoint cannot change.

```go
screening, err := reference.NewHIBPScreening(ctx, reference.HIBPConfiguration{
    ModuleVersion: "v1.0.0",
    SecurityContactURL: "https://example.test/security",
    PolicyVersion: "password-screening-v1",
    MaxWaiters: 64,
    MaxCandidateBytes: 128,
    CacheBytes: 8 << 20,
    Observation: hibp.ObservationConfig{
        Delivery: audit.RecorderConfig{
            Sink: hostAuditSink,
            Mode: audit.DeliveryFailClosed,
        },
        AuditTimeout: time.Second,
        Telemetry: hostHIBPTelemetry,
    },
}, hostHTTPClient, hostClock, passwordRiskPolicy)
if err != nil {
    return err
}
```

This walkthrough's `host*` names are actual application dependencies, not public
request fields or replacement provider callbacks. All three extra resource bounds
are mandatory: 1..1024 waiters, 1..1MiB candidate bytes and 1KiB..128MiB cache bytes.
Choose the candidate maximum consistently with the password owner's exact-byte
input policy. The zero configuration is invalid, not a screening opt-out.

The selected Reference defaults are memory-only LRU caching enabled, 10,000 prefix
entries, 24-hour original TTL, per-prefix coalescing, `Add-Padding: true`, a 1MiB
response limit, a one-billion breach-count limit, 8 outbound requests and a
10-second total timeout. Core consumers retain other bounded profiles unchanged.

The header is exactly
`golib-identity-reference/<module-version> (+<security-contact-URL>)`, at most 256
visible-ASCII bytes. Version is a nonempty 1..64-byte token using ASCII letters,
digits, dot, hyphen and plus. The contact is an absolute HTTPS URL with no
credentials, query, fragment, whitespace or parentheses. These selected metadata
restrictions keep the public header unambiguous and exclude credential-bearing
forms; neither value may contain secrets or user data. Invalid metadata, limits,
dependencies, observation configuration, disabled HIBP policy or incompatible
TTL returns `hibp.ErrInvalidConfiguration` and no owner.

## Preserve original workflow custody

Call `screening.Assess(ctx, originalCheckRequest)` from trusted existing password
provider orchestration. Retain the original synchronous borrowed `password.Secret`,
operation, tenant, action, purpose, subject scope, provider version and replay ID.
Trusted `SecurityAttribution` retains the original command/correlation/actor, real
pre-authentication or issuer challenge ID, and numeric audit policy version.
Never invent an attempt or convert evidence into another proof. Attribution's
CommandID must equal ReplayID; public HIBP `e3da5359e267` enforces this before
candidate/provider work. Provider string and numeric risk/audit versions differ.

The result is a neutral `risk.Signal`. Pass it and the unchanged other mandatory
facts to the existing policy/password workflow. That owner denies breaches,
unavailable/unknown evidence and unacknowledged audit even when another factor
exists. An error-accompanied result is not success, native authorization, one-use
proof or commit evidence. Only the locally derived five-character uppercase
prefix leaves the process; no password or full hash is sent.

Private cached ranges are provider data, not reusable decisions. Each call is
matched and bound independently and emits original-attribution audit records.
`ObservedAt` and `ProviderValidUntil` retain original provider age; a new local
`CheckedAt` and assessment deadline cannot extend that validity. Failures never
cache as no-match or stale success. Formatting redacts both owner/configuration;
JSON/text serialization reject implicit export.

## Shutdown and remaining lifecycle dependency

Construction's caller context bounds setup/failed-setup cleanup and is not
retained for later independently bounded Assess calls. No context is detached.
Configuration is immutable. Stop and join callers, then use
`screening.Close(boundedContext)` before releasing borrowed owners. Existing
idempotent Client shutdown clears its private cache and drains provider work,
not separate synchronous audit calls or their dependencies. Zero owners deny;
closed owners cannot resume.

This profile does not implement `hibp.configuration_changed.v1` or
`hibp.cache_reset.v1`. Current root canonical envelope and Kernel/native
configuration owner do not yet admit their typed authoritative versioned
command/outbox transitions. Close/reconstruction is not a durable reset
acknowledgement; no local epoch or second lifecycle authority substitutes for it.

`hibp_configuration_test.go` drives actual configured screening over loopback TLS
and actual risk policy clean/breach/outage/audit-loss outcomes, plus original
freshness, per-caller audit and pre-provider foreign-command/profile denials.
Audit acknowledgement is a controlled seam, not a durable PostgreSQL claim.
No live HIBP traffic, password mutation or full lifecycle/W2 qualification is claimed.
