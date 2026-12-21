# Selected native risk-policy lifecycle

`RiskPolicyChangeRegistration` admits only the closed
`identity.risk.policy-change` operation from `identity/risk/postgres`, targeting
one provisioned `risk_policy` record. Admission and recovery require the exact
service caller and `identity.risk-policy` resource under the existing current
command authorization policy. User, anonymous-flow and provider-configuration
targets cannot substitute.

The original command retains `risk-policy.event-id`; the frozen plan binds the
same independent canonical ID and positive immediate predecessor/successor.
Only an actual validated native receipt is projected into the typed
`risk.policy_changed.v1` envelope through the existing Work lifecycle phase.
Required audit, native mutation, command result and outbox remain atomic.

The existing lifecycle participant must implement
`CanonicalRiskPolicyLifecycleContributor` and return
`identity.LifecycleRiskPolicyChangedV1`. This is a capability of the existing
canonical adapter, not another emitter. Legacy JSON fallback fails before
reservation. The durable feature-plan codec preserves the original event ID.

This registration does not install/provision a current-policy row or supply a
policy evaluator. The native owner must bind actual immutable core settings,
existing digest-key reference/generation and current tenant/service epoch,
recheck current policy through original Work in its selected evidence paths,
and preserve original evidence validity and counter history. Key rotation and
cross-owner HIBP composition are not enabled by these Kernel contracts.
