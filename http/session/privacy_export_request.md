# Requesting a privacy export

`NewPrivacyExportRequestOperation` contributes only the explicitly selected
`POST /v1/privacy-export/request` fresh ordinary password-browser variant.
It performs no registration, native proof issuance, key preparation, export
execution or recovery by itself. Configure the actual composed native callback,
the shared secret limiter, an exact HTTPS origin and the original ordinary
cookie policy before selecting its descriptor in the existing router.

The strict bounded JSON body contains exactly `scope: "subject"`,
`format: "identity-portable-json-v1"` and the current `password`. The password
is a transport-only credential for this selected profile, not a new domain
request field or export fingerprint. The direct operation remains
Scope/Format/IdempotencyKey. The original singleton `Idempotency-Key` header,
original session cookie, exact `Origin` and original stored `X-CSRF-Token`
are required. Query values, trailers, bearer authorization, caller versions,
job IDs, cuts, prepared intent and client-supplied proofs are not accepted.

`PrivacyExportRequestInput` borrows both original session and cookie custody,
the network owner's facts, synchronizer, exact request key, closed intent and
the existing password primitive's secret. `ExportFormat` maps to the wire
`format` field. The transport destroys that password after every request,
including refusal, cancellation and panic. Native callbacks must not retain,
serialize, fingerprint, log or persist the password.

The callback must authenticate the original fresh session and stored CSRF,
then synchronously invoke subject admission exactly once before protected
work. Its existing native keyed owner resolves the original key under the
authenticated subject; a previously admitted command recovers that original
intent before any replacement proof or Work. For new admission the trusted
native preparer derives an opaque exact intent; existing
`CookieVerificationWorkflow.VerifyPrivacyExport` verifies the borrowed password
and hands its original `capability.Proof` only to that same native request.
No proof or prepared intent crosses HTTP, and a generic password proof is not
an export authorization. The native owner retains all current source,
authorization, privacy and commit fences; the transport does not replace them.

Only an error-free acknowledged committed queued result returns `commandID`,
`commitOutcome: "committed"`, opaque `jobID` and `status: "queued"`. This
does not attest publication or completion. Failures return a redacted error
and retain a structurally valid original command observation when supplied,
but no job, snapshot, object key, archive, provider secret or download bearer.
Retry the same original key; never replace it to escape an unknown outcome.
Every response is no-store/nosniff and emits no cookie.

Transport tests replace only native authority and rate boundaries. They do
not prove native PostgreSQL commit, exact-key recovery, password verification,
contributor snapshots or a complete Reference browser journey.
