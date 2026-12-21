# Selected old-address proof continuation

`CurrentAddressChangeConfirmationOperation` selects
`identity.email.change-request.current-confirm-v1` for the existing
`identity.email.change-request` action. It is not a new HTTP operation or an
alias for new-address confirmation. Ordinary `native-v1`, resend, registration
and OTP profiles retain their own schemas, purposes and plan bytes.

The selected native email owner implements
`CurrentAddressChangeConfirmationContributor`. It combines existing
`EmailAttachmentContributor`, `FeaturePreparationContributor` and a pure
`CurrentAddressChangeConfirmation` mapper. The mapper must authenticate the
original encrypted request and the verified old grant, including the complete
candidate, callback, initiating session/recent proof, policy and factor intent.
Its returned metadata is not permission or proof of possession.

## Native caller shape

1. Authenticate the old link with the existing managed issuer. Read the original
   `current-address-v1` preparation using `QueryManagedEmailPreparation` under
   current `identity.email.change-request` disclosure authority, against the
   **old** identifier. Match its original binding, output generation, exact
   verified-primary snapshot and original candidate commitment. No candidate
   may be replaced using values submitted at continuation time.
2. Obtain the old `CapabilityPlan` through the public capability identity
   issuer's `PrepareCurrentAddressChangeConsumption` and its closed typed scope.
   Preserve the original envelope fingerprint, absolute expiry, replay digest
   and retained replay-key version. A plan alone is not clearance.
3. Select `CurrentAddressChangeConfirmationOperation` with a distinct original
   command ID and the server-selected **candidate** record ID. Include both
   `EmailAttachmentFields` and `CurrentAddressChangeConfirmationFields` before
   fingerprinting. The attachment's `ManagedEmailPrevious` must exactly match
   the original verified primary, without the initial-primary exception.
   Original user and identifier-authority predecessors must remain unchanged.
4. Use the existing prepared-feature path. Its declaration already contains
   the original old grant and protected command counters, but no new issuance
   or delivery. Kernel admission repeats the original recipient/authority fence
   before generation. Generated prospective output remains original encrypted
   preparation, not independently committed issuance or consumption.
5. Restoration must conserve the entire original declaration. The final plan
   adds only one `identity.identifier.verify` grant and its matching
   `identity.email.verification-request` delivery, to the same user and exact
   candidate, with equal output expiry. No session or permanent authority is
   supported. It cannot change or renew the old input proof.
6. During the original coordinator Work, the kernel repeats the old-recipient
   fence and existing complete identifier partition/predecessor checks. It
   provisionally consumes the old grant before invoking native ApplyFeature.
   Only that invocation can stage the original managed change-confirm child.
   The existing directory owner attaches a still-unverified, nonprimary email;
   the same Work persists issuance, delivery, audit and lifecycle, and finalizes
   the original one-use grant before commit. Failures poison Work and use the
   existing whole-transaction abort/release/recovery protocol, never a separate
   proof-consuming commit or a reusable clearance object.

The retained grammar is finite: proof → flat declaration for preparation, or
proof → delivery → issuance → flat declaration for final execution. The public
codec never accepts a proof-free standalone current-confirm plan, recursive
proof envelopes, another owner/schema, OTP substitution or permanent issuance.

After this request commits, `QueryManagedEmailPreparation` admits the selected
`current-confirm-v1` origin only under `identity.email.change-confirm`, against
the **candidate**. Existing new-address verification, primary replacement and
old-address notification remain the later managed change-confirm owner. The
selected old-address origin is not readable under that action, and neither
selected origin is an OTP or generic verification origin.

This module supplies a prerequisite, not a standalone email service. Native
email/root-policy/issuer composition, public pins and an actual old-link →
pending attachment → new-link confirmation PostgreSQL journey remain required
before claiming the complete current-address policy works. No new SQL, tables,
transaction, verifier, signer, HTTP route, permission or generic proof engine
is introduced here.
