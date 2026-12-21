# Selected risk-policy lifecycle contract

`RiskPolicyChangeOperation` names the closed `identity.risk.policy-change`
operation on a provisioned tenant risk-policy record. The current native
`identity/risk/postgres` owner must bind the actual immutable core policy,
original service actor authority, expected revision and policy generation.
The structural descriptor alone grants none of that authority.

`LifecycleRiskPolicyChangedV1` is the catalog `risk.policy_changed.v1` event
for the opaque `risk_policy` aggregate. Its only payload is the positive
predecessor revision and the schema-fixed `policy_changed=true` marker.
The aggregate version is the immediate successor. Only the original service
actor is admitted; policy settings, digest-key references, key material and
evidence do not enter the event. Known foreign union markers fail at every
minor version; bounded unknown future minor fields retain their original bytes.

This contract does not install a native owner, select a current evaluator,
rotate digest keys, renew old evidence, reset counters or activate HIBP
configuration composition. Native current-policy selection and same-Work
evidence guards remain required; retained command receipts are historical,
not current evaluation or mutation authority.
