# Selected HIBP current risk-policy consumer

`HIBPCurrentPolicyProvider` borrows an actual immutable `hibp.Client`, ordinary
observation/audit configuration, `HIBPConfigurationChangeExecutor` and the
published `RiskPolicyChangeExecutor`. Install/provision both native owners before
selecting this provider. Construction does no IO and accepts no parallel startup
`risk.Policy`, key bytes, provider result or purported current generation.

```go
provider, err := riskpg.NewHIBPCurrentPolicyProvider(riskpg.HIBPCurrentPolicyProviderConfig{
    Client: client, Observation: observation,
    Configuration: configurationControl, Policy: policyControl,
})
if err != nil {
    return err
}
signal, err := provider.Assess(ctx, request)
```

The exact concrete Client must be selected by the actual primary HIBP profile.
Current service authorization/epochs, native configuration/revision/generation,
actual core policy binding/generation and existing digest-key reference/generation
are checked before provider/cache access and again before returning usable facts.
Request provider-version and numeric audit risk-policy version are distinct and
must match their respective current owners. A foreign tenant or service owner,
stale attribution, unknown selection, changed custody or unavailable owner denies.
There is no local current-policy cache, generation advancement or event consumer.

One existing observed checker and its Client cache serve both pure normalizers,
which are constructed only from the actual native owner's concrete Current/Next
definitions. The supported native policy change tightens Authentication limit
with the same key/reference and counter windows. It does not rotate keys or make
old native evidence usable. Unexpected key metadata fails closed; actual key
rotation remains a separately required owner profile.

For assessment, collect the other required trusted facts and call
`provider.AssessCurrent(ctx, originalScope, signals)` with the unchanged signal
and scope instants. It invokes the actual native owner's assessment under the
same custody fences, not a local evaluator. Neither method issues RiskEvidence,
accepts a password or grants protected-effect authority. Existing native
issuance/reservation/apply participants still own original-Work current checks,
original receipt recovery, counter continuity and evidence expiry.

Configuration advance denies this provider's immutable Client. The existing
Reference configuration switch/drain owner remains responsible for a new Client
handoff; this provider does not duplicate that engine or close borrowed Clients.
Cache resets continue through the existing authorized reset owner. No lifecycle
transition copies or refreshes observations, provider validity or original audit
identity. Provider/audit failures preserve ordinary leaf failure and reconciliation
metadata. All dependencies and request attribution remain stable during calls.

Admission rejects immediately at the concrete Client's MaxWaiters bound. The
existing owners bound their IO and audit callbacks; caller cancellation is
preserved. The host stops and joins callers before closing the Client and then
its borrowed pools, transport, audit and telemetry. This provider owns no workers,
store, secret or shutdown operation. The default unselected graph is unchanged.

This profile proves tenant binding and existing service policy/epoch denial.
Tenant disable/restore is enforced through `CurrentConfiguration` (see
[tenant disablement](hibp_configuration.md#tenant-disablement)); it does not
prove actual digest-key rotation, password/OTP
workflow completion or whole-unit qualification. Reference adoption and those
separate owner profiles must be delivered before the broader HIBP W2 claim.
