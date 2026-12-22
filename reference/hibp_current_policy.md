# Opt-in HIBP current native risk policy

Select this composition after provisioning the existing native HIBP
configuration/reset owners and the actual native risk-policy owner. Both concrete
Clients must already have their exact public native configuration bindings.
The host supplies the same service principal to the two native controls.

```go
screening, err := reference.NewHIBPCurrentPolicyScreening(
    currentCache, nextCache, configurationControl, policyControl,
)
if err != nil {
    return err
}
signal, err := screening.Assess(ctx, request)
```

This constructor is opt-in and does not change the default graph, standalone
screening, cache reset or configuration-only composition. It retains the existing
configuration selection, caller-admission and bounded old-Client drain engine.
There is no second switch, cache, reset checkpoint, policy registry or worker.
Borrowed cache owners are not copied or mutated during construction. Route this
selected pair only through the new owner; do not bypass it using either Client.

Each concrete Client is bound to the published native current-policy provider,
using the original Reference observation delivery/telemetry dependencies. Its
pure normalizers come only from the actual native policy owner's definitions,
not the standalone providers' startup policies. Both configuration and actual
policy/key custody are read natively before and after provider/cache IO.
Stale numeric policy attribution, a foreign tenant/service, unavailable primary
state, or transitions during IO return no usable signal. The provider-profile
version remains distinct from the numeric risk-policy/audit version.

The selected native policy transition tightens the Authentication limit while
preserving all other settings, existing key/reference and counter windows.
Cached provider data retains its original observation and validity; only caller
attribution and ordinary local candidate-check time are new. No derived signal
is cached or replayed across caller bindings. Configuration changes retain
separate caches and use the original drain before next-Client provider access.

Collect other required trusted facts and call
`screening.AssessCurrent(ctx, originalScope, signals)` to use the actual native
owner's current assessment. Original scope and signal instants are passed
unchanged. This returns neither password acceptance nor durable RiskEvidence or
protected-effect authority; those operations must keep their selected original
native Work, current selection checks and nonrenewing receipt recovery.

The host retains pool, transport, clock, audit/telemetry and Client lifetimes.
Stop and join callers before closing the original cache owners and then their
borrowed dependencies. Admission remains bounded by the smaller Client's
MaxWaiters; native and leaf owners retain their existing context and IO bounds.
No observation, provider validity or original command receipt is renewed here.

This finite composition selects current native risk policy/configuration and
denies for a disabled or missing directory tenant, not actual digest-key
rotation or whole-HIBP W2/W3. See the
[configuration handoff](hibp_configuration_lifecycle.md) and published native
[current-policy provider](../risk/postgres/hibp_current_policy.md) for owner
installation and authority boundaries. Retain all installed histories when
disabling selection; never fall back to an old startup policy after transition.
