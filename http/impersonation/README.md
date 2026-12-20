# Impersonation HTTP

This opt-in contribution exposes approved-grant or direct Start, browser self-stop,
distinct-administrator denial, quorum inspection, and grant revocation.
Install the native self-stop and existing request-key preparation migrations
before composing native services for the selected routes. Select
`NewStartStopFeature` to use one ingress policy for both, or
`NewStartFeature` or `NewStopFeature` to expose just one. Base HTTP does not
import this adapter. Select `NewDenyFeature` for denial alone or
`NewStartStopDenyFeature` for all three on the same ingress.

Approved Start requires `StartConfig.Rate` to select the same configured
administrative quota as other privileged routes. Supply the native keyed
owner's `StartWithAdmission` boundary: it authenticates the original
administrator and authorizes the exact grant before charging each attempt,
including metadata-only retries. A known audited limit returns `429` with
`Retry-After` in whole seconds (1–60); unavailable admission fails closed.
Neither response returns retained command correlation or changes cookies.
Go-only native `Start` remains available without transport admission.

## Request a grant

Select `NewRequestFeature` for the selected native positive approval count.
Send `POST /v1/impersonation/request` with the original administrator cookie,
stored `X-CSRF-Token`, exact mapped `Origin`, and one `Idempotency-Key`.
Send only `targetID`, `scope`, `reason`, `durationSeconds` (1–900), and
`requiredApprovals` (the configured count). A successful request creates
version 1 of a pending grant; its ID is also the command ID. An exact retry
with the same key returns the original metadata after current authorization
and quota admission. Changed intent conflicts. The route never issues a
credential or returns the private reason or retry key.

## Approve a grant

Select `NewApproveFeature` for the native owner's exact positive quorum. A distinct
reviewer sends `POST /v1/impersonation/approve` with their own ordinary cookie,
stored `X-CSRF-Token`, exact mapped `Origin`, one `Idempotency-Key`, and only
`grantID`, `expectedVersion`, and private `reason` in the body. A committed
decision advances the original version once, returning `pending_approval`
below quorum and `approved` at quorum. An exact retry returns that original
decision, not today's grant state. The route never starts impersonation or
issues credentials.

## Revoke a grant

Select `NewRevokeFeature` for fixed-one approvals or
`NewConfigurableRevokeFeature` with the native policy's required approvals.
Send `POST /v1/impersonation/revoke` with the original ordinary administrator
cookie, exact mapped `Origin`, stored `X-CSRF-Token`, and only `grantID`,
`expectedVersion`, and private `reason` in the JSON body. Do not send
`Idempotency-Key`. The native service authorizes the exact grant, and the
route checks the shared administrative quota before execution. A committed response
contains the original command ID and the grant ID, `revoked` status, and
committed version. It has no cookies or private reason. Stale versions do not
repeat the effect; an ambiguous result carries no grant state.

## Read a grant's quorum

Select `NewQuorumFeature` with the native `QuorumWithAdmission` owner and
the shared `rate.admin` limiter. Send
`GET /v1/impersonation/quorum?grantID=<canonical-grant-id>` on the mapped
HTTPS tenant with the original ordinary administrator cookie. The request
has no body, CSRF proof, or `Idempotency-Key`. Selecting the read does not
enable any write route.

After exact native grant authorization, the service charges the shared
quota once and returns the single-approval requirement, safe approver
metadata, and current retained status. Responses never set a cookie or
include approval reasons, credentials, or private diagnostics.

## Start without approval

Use `NewDirectStartFeature` instead of the approved-grant Start selector.
It requires the explicit native no-approval policy, the existing shared
administrative quota, and the v12 and prepared request-key migrations.
Use the same ordinary administrator cookie, exact mapped HTTPS Origin,
stored `X-CSRF-Token`, and one `Idempotency-Key`. The JSON accepts only
`targetID`, `reason`, `durationSeconds` (1–900), and `scope`; no grant ID,
version, or approval count is accepted.

An acknowledged first commit creates an active version-one grant and can
issue the child cookie pair once. Exact replay returns only the original
metadata. Independently select `NewDirectStopFeature`,
`NewDirectRevokeFeature`, or `NewDirectQuorumReadFeature` for the same native
profile. Stop and Revoke advance the direct active version to 2; Quorum
returns zero required approvals and an empty approval list.

## Start with one approval

`POST /v1/impersonation/start` requires the exact mapped HTTPS Origin,
the original ordinary administrator cookie and its `X-CSRF-Token`,
one `Idempotency-Key`, and JSON with only `grantID` and
`expectedVersion: 2`. The grant must independently be approved. Native
`NewKeyedStartService` owns policy, current authority, durable keyed
admission and replay. Child cookies never substitute for the original
administrator or its synchronizer.

The original acknowledged commit alone returns a host-only, Secure,
SameSite=Strict child credential and a separately readable child
synchronizer. Neither the ordinary cookie nor its proof is changed.
The child bearer is HttpOnly. Browser cookie lifetime is capped at 15
minutes; authoritative grant expiry can be sooner. The credential-free
JSON marks the actor, target and grant. A receipt-only retry returns
`credentialIssued: false` without setting any cookie.

## Stop

`POST /v1/impersonation/stop` accepts strict JSON `{}`, the exact mapped
HTTPS Origin, the `__Host-identity_impersonation` cookie and its
`X-CSRF-Token` synchronizer. The client reads the separate
`__Host-identity_impersonation_csrf` cookie for the header. The configured
ordinary actor cookie is optional. Its value, when present, is passed
separately for native verification against the original parent; it does not
authorize self-stop or substitute for child credentials. The adapter never
issues or clears an ordinary session cookie.

This repeat operation accepts no Idempotency-Key or client command ID. Each
call uses one native command; only its exact successful commit clears the
two child cookies. Failed, canceled and ambiguous attempts do not clear
cookies, and the adapter does not retry an unresolved mutation. An exact
known response includes the command ID for operator correlation. There is no
automatic HTTP recovery, approval, revoke or Reference composition in
this selection.

## Deny

`POST /v1/impersonation/deny` requires the mapped HTTPS Origin and the
distinct ordinary administrator's cookie and stored `X-CSRF-Token`.
Send only `grantID`, `expectedVersion: 1` and a private non-blank
`reason` of at most 1024 UTF-8 bytes. Do not send `Idempotency-Key`,
a caller-selected command ID, or a bearer header.

Compose the native `NewServiceWithDenial` only after its migration history
through version 9. Use the existing shared audited admin quota, with the
same namespace and key as other administrative operations. The admitted
native preparation supplies the actual actor before the rate debit; a quota
failure never invokes native Execute.

On success, JSON includes `denied: true`, the committed outcome, and the
exact command and grant IDs. No response includes the reason or changes
any cookie. Repeating the semantic request after a denial returns a
conflict, without another terminal effect. The transport never retries an
unresolved native command. This selection enables no approval, quorum or
revocation endpoint.
