# Selected current-address email change

`NewEmailCurrentAddressChangeService` composes the existing managed email owner
with an explicit old-address delivery configuration. It requires a genuine
password-origin `EmailPrimarySource` for `identity.email.change-request`, known
empty MFA at its retained generation, `RequirePrimaryAddress`, no resend and no
preferred-language callback. Both challenges use `EmailManagementConfig.Lifetime`.
The old/new delivery configurations must use the same durable owner and resolver;
their templates and HTTPS endpoints may differ. Version both configurations in
`ConfigurationID` and retain original keys/configuration while commands exist.

Install the existing Kernel identifier-mutation, normalization,
preparation/admission/counter and email-verification histories; native email
reauthentication; known-empty MFA and its TOTP/OTP pending-factor histories;
command/verification/email-change counters; capability one-use/issuance;
encrypted delivery; audit and scalar lifecycle histories. This profile adds no
table, migration, transaction, journal or sender. Its dependency graph must
include the selected Kernel, email policy, capability bridge and MFA selector.

```go
native, err := passwordpostgres.NewEmailCurrentAddressChangeService(
    primary, management, passwordpostgres.EmailCurrentAddressConfig{
        Delivery: oldAddressDelivery,
    }, envelopeKeys,
)
// Handle err before accepting traffic.

challenge, err := native.RequestCurrentAddress(ctx, originalRequest)
// A committed challenge has not attached or verified the candidate.
// Keep the original command and old-address scope for receipt-only recovery.

pending, err := native.ConfirmCurrentAddress(ctx,
    passwordpostgres.EmailCurrentAddressConfirmRequest{
        Primary: freshContinuationPrimary,
        Token: originalOldAddressProof,
        Network: trustedNetwork,
    })
// A committed pending result still has not promoted the new address.

confirmed, err := native.ChangeConfirm(ctx, explicitNewAddressConfirmation)
```

The initial request selects the actual verified primary before constructing
original fresh-proof custody. It binds that snapshot and the full original
candidate, callback, initiating-proof fields and selected configuration. The
challenge is delivered only to the old address, uses the distinct
`identity.email.change-request` purpose and leaves identifier/user versions
unchanged. It does not issue a session or any new-address verification authority.

Continuation requires a separate genuine fresh action proof, the original old
token and the exact originally selected candidate ID. Candidate mailbox/callback
come only from authenticated committed preparation output. The public typed
capability bridge preserves original tenant, previous versions, candidate
commitment, issuance envelope, replay-key version and exclusive expiry. The
existing Kernel consumes the old proof before native child issuance/attachment
inside the sole Work; rollback commits no proof use or candidate and preserves
the old primary. The original reservation remains command-bound: terminal
release does not make an unused grant reusable under another command. No
clearance receipt or prior proof-consuming transaction substitutes for that gate.

The new-address link uses the existing managed verification policy and native
`ChangeConfirm`/`ChangeRecover` owner. Promotion, identifier-session invalidation
and non-secret old-address notification remain atomic and exactly-once. Scanner
inspection does not confirm either mailbox. No actual sender acceptance is
implied by staged delivery.

After submission, recover the original challenge with
`CurrentAddressRequestRecover` and an exact old-address recovery query. Recover
pending attachment with `ChangeRequestRecover` and the continuation command and
candidate scope. Both use current disclosure policy and the existing journal,
not spent session/action proof. Challenge recovery exposes no address/versions;
pending recovery returns historical metadata only. New-address completion keeps
its existing exact retry and recovery behavior. Do not retry an unknown outcome
under a new command. An aborted command is never rewritten; a new attempt after
terminal abort requires a newly issued old-address challenge.

`NewKeyedEmailManagementService` over this service exposes only the keyed
stages. `CurrentAddressRequest` takes empty command and address IDs; the winning
request mapping selects the command and a server-generated candidate, prepares
and executes the native challenge, and returns `CandidateID`.
`CurrentAddressConfirm` takes an empty command ID, that candidate as
`Primary.AddressID`, a separate fresh proof and the old-address token. The
mapping retains only authenticated command/record correlation: a matching retry
observes the original command through the recovery owners above and never
prepares, consumes, charges or delivers again. Changed intent conflicts. A
mapping whose original call never reached the journal, such as a lost
acknowledgement, is run once by a matching retry. The replay reads command
absence through `ObserveCommandAdmission`, so this needs the proof source's
`Coordinator.AdmissionPolicy` at the request-key policy version. It then
prepares again from the retry's own proof, bearer and token, which the
intent digest binds, at the retained command and candidate. Re-prepared input
that differs is refused with nothing attached, and a spent proof or token
denies. Preparation only reads and plans: counter charges are planned into
the command (`PrepareCommandCounters`) and protected providers are evaluated
in `PrepareFeatureAdmission` during execution, so a refused or abandoned
re-preparation charges nothing. A journaled original, whether committed, denied or pending, is only
observed. Keyed `VerificationSend`,
`ChangeRequest` and `RequestRateSource` deny this selection.

This finite profile does not select TOTP/current-address fallback,
sole-nonprimary establishment, resend, privacy cleanup or new storage
authority. Ordinary `NewEmailManagementService` keeps its schemas and output
bytes; selected and ordinary services must retain their own original encrypted
configuration rather than fall back after a failed origin read.

`TestNativeEmailCurrentAddressChangeJourney` exercises genuine happy attachment,
delivery, receipt-only recovery, new-address promotion, completion replay and
one old-address notice. The independent
`TestNativeEmailCurrentAddressChangeRollback` retains wrong-candidate/foreign
denial, rollback after the old-proof gate, exact historical aborted outcome and
proof-reassignment denial. Both require the repository's isolated PostgreSQL fixture.
It controls provider observations and the in-process sender, and seeds only the starting verified address;
known-empty MFA and authorization provenance come from actual Signup. It makes
no HTTP, external sender or production claim.
