# Identity test toolkit

Use Go 1.27 and import `github.com/faustbrian/go-identity/identitytest` from
tests. The cookie profile adopts the ordinary session cookie from a real HTTPS
sign-in response. A separate password-only driver performs the public baseline
preauth and sign-in dialog; it never creates or signs a credential itself.
Reference does not depend on this module.

For explicit ordinary user creation through the fixture's existing public
service and trusted request, see [user-create fixture](USER_CREATE_FIXTURE.md).
It supplies no credentials or authorization and preserves native outcomes.
For administrative deletion of a disposable user through the fixture's
native owner, see [user-delete fixture](USER_DELETE_FIXTURE.md).
For repeat-safe deletion of an isolated organization fixture through a
deleter that drives the native lifecycle, see
[organization deletion](ORGANIZATION_FIXTURES.md#organization-deletion).

For synthetic, native-valid public OAuth client metadata with independent
parallel defaults and explicit overrides, see the
[public-client fixture guide](PUBLIC_CLIENT_FIXTURE.md). It creates no client,
registration authority or external resources.

For deterministic time advancement and isolated parallel fixtures, see
[clock fixture](CLOCK_FIXTURE.md).

For isolated Valkey namespaces with consumer-owned cleanup, see
[Valkey namespace fixture](VALKEY_NAMESPACE_FIXTURE.md).

For a real composed Reference handler served on a test-owned verified HTTPS
listener, use the optional [Reference fixture module](reference/README.md).

For isolated PostgreSQL setup and bounded cleanup through the existing native
container owner, use the optional [PostgreSQL fixture module](postgresfixture/README.md).

For normalization followed by exact username directory lookup using a
consumer-owned disposable fixture, see
[canonical username lookup conformance](CANONICAL_USERNAME_CONFORMANCE.md).

## Run directory store conformance

In each disposable repository test, call `IdentitytestStoreConformance` with
the owning `testing.TB`, its context, one explicitly supported capability and
a `StoreConformanceFactory`.
The factory provisions the supplied pair of synthetic active users in a new
isolated store using its existing supported fixture setup, registers cleanup
of each acquired resource immediately with the supplied owner, and returns
the native `identity.UserDirectoryRepository`. Cleanup has its own bounded
lifetime; it must not rely on the profile context still being active.

| Capability | Synthetic user IDs |
| --- | --- |
| `StoreConformanceDirectoryReads` | Independently generated canonical SubjectIDs, unchanged from the original profile. |
| `StoreConformanceNumericIDs` | Decimal IDs `9` and `10`; directory pages must place `10` before `9` under bytewise ordering. |
| `StoreConformanceUUIDs` | Two fixed canonical lowercase UUIDv4 IDs, which must be preserved unchanged in queries and results. |

Select the numeric or UUID profile only if your native fixture's canonical
ID policy supports its exact representation. All calls receive an independent
synthetic tenant; the numeric and UUID user IDs deliberately recur, so those
fixtures must own independent store namespaces rather than reuse a store that
already contains the IDs. The toolkit does not alter ID policies or normalize
any user ID.

The profile checks exact structural `Get` snapshots and ordered, one-row
`List` pages with the original continuation and terminal cursor. It does not
open a connection, construct authority, write directory users or reset data.
Use only a factory whose store and snapshot cleanup are entirely test-owned;
the helper cannot validate a caller's store isolation. Fail the owning test
on any error. The compiling `ExampleIdentitytestStoreConformance` and
`ExampleIdentitytestStoreConformance_idFormats` examples show composition with
individually owned fixture constructors. The toolkit's own transcript tests
do not qualify a PostgreSQL store. CRUD writes, identifier lookup and
transaction coverage remain outside these directory profiles.

For user/profile aggregate consistency, select `StoreConformanceProfileJoin`
with `IdentitytestStoreProfileConformance` and a
`StoreConformanceProfileFactory`. This separate factory is responsible for a
fresh aggregate with the supplied synthetic active user at version two,
name and inert `example.invalid` image URI. The directory and profile
repository ports must observe the same disposable store, and the factory
registers each resource's cleanup on the owning test as in the other profiles.
The image URI is stored data; the helper never requests it.

The join profile checks the structural directory lookup and single-user page
against the seeded aggregate, then checks two `GetProfile` projections. The
first explicitly selects name and image; the second selects only name and must
omit the previously observed image. Both must preserve the same user, tenant
and aggregate version. The compiling
`ExampleIdentitytestStoreProfileConformance` shows use of the separate
factory. The toolkit's transcript tests do not establish native database
join or transaction conformance; a consumer must supply its real isolated
fixture and run the profile against its own repositories.

For the independent name-only profile-write conformance helper, see
[profile-write conformance](PROFILE_WRITE_CONFORMANCE.md). It exercises a
consumer-provided disposable fixture through the existing typed service, not
an arbitrary transaction API.

## Reuse original native credential headers

Use `IdentitytestAuthHeaders` with `IdentitytestAuthHeadersRequest.Fixture`
containing `AuthFixtureSession` and the original session token, or
`AuthFixtureAPIKey` and the original modern `idk_` key. The result contains
exactly one bearer header; native authorization remains the server's decision.
`IdentitytestCookieCreate` and `IdentitytestCookieHeaders` take the original
`SessionToken` and a closed `CookieProfileReferenceDefault` or
`CookieProfileBrowserSession`. The former returns a native-attribute browser
cookie; the latter returns only its request header. Neither issues, signs or
renews a credential. Domain widening and persistent/companion profiles are
not selected.

All three helpers take a test owner and context, return independent collections
and clear their own results at cleanup. Do not log raw collections or share
them with concurrent mutation or cleanup. Caller-made copies remain your
responsibility. Raw headers have no automatic origin fence: use only the exact
trusted fixture origin with redirects disabled. See the
[native consumer walkthrough](../reference/toolkit_header_fixtures.md) for
the selected profiles, genuine consumer checks and remaining W2 scope.

## Switch the active account in a two-account test browser

Use `IdentitytestSessionAccountSetSelect` with the original sealed browser
container, its two issued account-slot cookies, the caller slot, both stored
CSRF values, the container and target session IDs, the expected set version
and your request key. It sends one request to the selected Reference endpoint
over verified loopback TLS. It does not enroll accounts, use the client's
cookie jar, follow redirects or automatically retry.

Read and close the returned native response. A nil error means the HTTP
request completed, not that the switch committed. To recover an uncertain
result, repeat the original request unchanged, even if the active account
has since changed. Do not log the request or response custody.

## Drive a confidential OAuth device grant

Use `IdentitytestOAuthDeviceBasicAuthorization` with an already registered
disposable client and a verified loopback HTTPS connection. Pass the original
client ID and secret; the helper sends them only through Basic authentication.
Set the optional resource and scope explicitly, or omit both to let the
configured server select defaults. Read the native response, then pass the
same client and original device code to `IdentitytestOAuthDeviceBasicPoll`.
The caller controls poll timing and browser approval. Neither helper retries,
follows redirects or obtains a browser session.

The response body is unread on return and may carry credentials or tokens.
Close it promptly; do not log it or the request. The Reference integration
uses the explicit scope/resource profile with an external test binary. It
passes fixture input and bounded native responses through private pipes and
leaves browser approval and native token/consumption assertions in Reference.

## Rotate a managed confidential OAuth client secret

Use `IdentitytestOAuthClientSecretRotation` with an
`OAuthClientSecretRotationRequest` containing the verified loopback TLS client,
physical `Origin`, exact configured `ReferenceOrigin`, original ordinary
browser jar, stored `CSRF`, original `IdempotencyKey`, registered `ClientID`,
original `Version` and explicit `OverlapMicroseconds` (zero through 24 hours).
The helper sends one POST to `/v1/oauth-server/client-rotate-secret`. It does
not mint management authority, normalize intent, follow redirects, replay a
body or automatically retry. Native session, tenant and policy admission own
the outcome. Split issuer routing changes only Host and Origin; native cookies
remain attached to the same original physical browser jar.

The response is returned unread, including denials and uncertainty. Only a
fresh committed result may contain its one-time successor secret; explicitly
read and adopt it without logging the response. A nil error means HTTP
completion only. Explicit same-input recovery must retain the original key,
version and overlap; native recovery does not repeat the secret. Earlier
deadlines win over the eight-second bound. Close the response promptly; test
cleanup also closes it and cancels IO without revoking native state.

`TestOAuthClientSecretRotationReferenceLoopback` is an external-consumer seam.
Its native Reference parent supplies private stdin only when
`IDENTITYTEST_REFERENCE_OAUTH_CLIENT_SECRET_ROTATION_STDIN=1`: `Origin`,
`ReferenceOrigin`, PEM `Certificate`, original `Cookie`, stored `CSRF`,
`IdempotencyKey`, registered `ClientID`, `Version` and positive
`OverlapMicroseconds` (at most 24 hours). This external fixture proves retained
predecessor expiry; the public helper separately accepts zero overlap.
The child returns the bounded native responses only through inherited private
FD 3. The parent checks native registry state and old/new credential overlap,
then acknowledges on stdin before the child explicitly repeats the original
request for recovery. Only a fixed success marker is emitted on standard
output. The parent provisions the genuine managed client; the helper neither
supplies a registry nor grants authority. Reference does not import this module.

## Read authenticated OAuth client public metadata

Use `IdentitytestOAuthClientPublicRead` with an `OAuthClientPublicReadRequest`
containing the verified loopback TLS `Client`, exact `Origin`, adopted original
ordinary `Session` and original canonical managed `ClientID`. A nil session
selects an anonymous negative exercise. Native current authentication and the
configured issuer tenant remain server-owned; cookie adoption grants no
management authority. The selected native projection is only `client_id` and
the `public` class, not management metadata or credentials.

The helper sends one bodyless `GET /v1/oauth-server/client-get-public` with
only `clientID`, the same-origin header and original ordinary cookie. It uses
the existing cookie-reader transport and does not consult the caller's jar,
create a bearer or management grant, retry, follow redirects or adopt response
cookies. The original response is returned unread, including denials and
redirects. A nil error means HTTP completed, not an authorized metadata read.
Inspect and promptly close its body; never log or serialize the response,
because its request retains original session custody. Earlier context/client
deadlines win over the shared eight-second bound, including response reads.
Test cleanup closes the response and helper-owned cookie copies and transport,
without changing caller configuration or revoking the native session.

The optional native witness is `TestOAuthClientPublicReadReferenceLoopback`,
enabled only with `IDENTITYTEST_REFERENCE_OAUTH_CLIENT_PUBLIC_READ_STDIN=1`.
Its bounded private stdin JSON contains `Origin`, `Certificate`,
`SigninSetCookie`, `CookieName`, `SameSite`, `ClientID` and `Public`. Supply
the existing Reference fixture's original successful host-session cookie and
genuinely registered client, after removing its management grant. Do not put
credentials in environment variables, arguments or diagnostics. The witness
observes the original current native session, then reads exact public metadata
and anonymous denial. The parent must retain its live HTTPS/PostgreSQL graph
through child cleanup and owns both real Basic and public-client fixtures.
Synthetic transport tests do not establish native session authorization.

For the opt-in saved-locale profile, use
`IdentitytestLocalePreferenceGet` with the adopted original password session.
`IdentitytestLocalePreferenceSet` also takes the native sign-in CSRF value,
the caller's original command ID, the exact selected locale and both versions.
An expected version of zero selects creation only. Inspect and close each
unread native response; a completed HTTP request does not imply a commit.
On an intentional retry, preserve the original command and preference fields.

Use `IdentitytestOrganizationList` with the original bearer and an explicit
limit from 1 to 200. Pass an unchanged native cursor for the next page. The
helper does not supply cookies, switch subjects, or follow pages automatically.
Use `IdentitytestOrganizationGet` with that bearer and an exact native
organization ID to read its authorized organization and membership projection.
Use `IdentitytestOrganizationMemberList` with that bearer and organization ID to
page current members. Leave the limit unset for the native default and pass a
returned user-ID cursor unchanged for an intentional continuation.
Use `IdentitytestOrganizationMyTeams` for the caller's own native teams in
one organization. Set the required limit explicitly and never substitute a
different user's authority for a continuation.

Use `IdentitytestOrganizationMFASelfList` for the separately configured native
completed-MFA cookie self-list at `/v1/organization/list`. Supply an
`OrganizationMFASelfListRequest` with the verified loopback TLS `Client`, exact
`Origin`, original adopted ordinary `Session`, explicit `Limit` from 1 to 200,
and the unchanged opaque `Cursor` when continuing. A nil `Session` selects an
anonymous negative exercise. Only the server determines completed MFA, current
session evidence, membership and operation policy; adopting a cookie does not
establish any of them. Each page is a live read, not a held snapshot.

This cookie-only helper adds no bearer, Origin header, CSRF, subject selector
or other authority metadata, and does not consult the caller's jar. It sends
one request without retries, redirects, automatic pagination, session refresh
or response-cookie adoption. The original response is returned unread,
including denials and redirects; a nil error means HTTP completion, not an
authorized page. Inspect and promptly close its body, and never log or serialize
it because its Request retains the cookie and cursor. Earlier caller/client
deadlines win over the shared eight-second bound, including response reads.
Test cleanup closes the body, purges helper-owned cookie copies, cancels IO and
closes cloned idle connections without changing the caller's client or session.
The existing `IdentitytestOrganizationList` bearer profile remains separate.

For the optional native consumer proof, build this module's test binary with
`go test -race -c -o /absolute/path/identitytest.test .` and set
`IDENTITYTEST_REFERENCE_ORGANIZATION_MFA_SELF_LIST_BINARY` to that path. From
the Reference module, run
`go test -race -tags=integration -run '^TestReferencePostgresOrganizationCompletedMFASelfListToolkit$' .`
with its existing disposable local PostgreSQL integration setup. The real OTP
witness invokes `TestReferenceOrganizationMFASelfListLoopback` in the external
binary; a synthetic transport fixture is not proof of completed MFA.

Use `IdentitytestUsernameRename` with the original session, CSRF value,
request key, reauthentication proof and both native identifier versions.
Use `IdentitytestSCIMUserGet` with the existing managed bearer, exact User ID
and any required SCIM attribute projection. Use `IdentitytestOAuthWorkloadExchange`
with the configured Basic client, original workload access token, and exact
scope and resource. Each helper returns the native response unread. Close it
promptly and assert the native outcome; never log a request or response that
retains the original credential or a newly issued token.

## Download an already-ready privacy export

`IdentitytestPrivacyExportDownload` takes a `PrivacyExportDownloadRequest` with
the original adopted ordinary session, original issuance `CSRF` synchronizer,
exact already-ready `JobID`, publication `ExpectedVersion` and configured
`Audience`. Use the verified HTTP/1 loopback TLS client and exact origin described
below. The helper does not create, start, poll or prepare an export job.

It sends one native capability-issuance request. Only the exact successful
bounded native response, without a response cookie, permits one original
download request using the unchanged opaque capability and original session.
The capability stays transient inside the dialog. The server alone determines
authorization, expiry, generation validity and one-use disclosure. The helper
does not manufacture a proof or repeat an uncertain operation.

The original download response is yours to read and promptly close, including
native archive bytes, digest/length metadata, denials and redirects. A nil error
means HTTP completion, not a successful download. The helper never retries,
follows redirects or adopts response cookies, and never forwards an issuance
denial to download. Do not log or serialize the response: its request retains
the original session, and its body may contain private data. Test cleanup closes
the body, cancels remaining IO and closes only cloned idle connections. The
shared eight-second bound includes both requests and response reads; earlier
caller/client deadlines win. Caller inputs and client configuration must not be
mutated during the dialog or response read.

For the native integration test, build this module's test binary with
`go test -race -c -o /absolute/path/identitytest.test .`. Set
`IDENTITYTEST_REFERENCE_PRIVACY_DOWNLOAD_BINARY` to that path and run
`go test -race -tags=integration -run '^TestNativePrivacyExportLocalSealIntegration$' ./integration/password`
from the Reference module with its existing disposable PostgreSQL fixture.
The test uses the real local-seal archive, verifies its HTTPS bytes and
digest, and checks that the original download commits one spend and audit.

## Drive a real password sign-in

Use only a caller-owned disposable Reference fixture, a canonical HTTPS
`127.0.0.1` origin with an explicit port, and its certificate trust. Provision
and verify the account through the existing public flow first.

```go
signInResponse, err := identitytest.IdentitytestLogin(t, ctx, identitytest.PasswordLoginRequest{
    Client: verifiedTLSClient,
    Origin: referenceOrigin,
    Identifier: address,
    Password: password,
    CallbackURL: referenceOrigin + "/confirm",
})
if err != nil {
    t.Fatal("password login dialog failed")
}
defer signInResponse.Body.Close()
// Assert the native committed sign-in outcome on this original response,
// then adopt its original cookie using NewSessionFixture below.
```

The client needs its own standard `*cookiejar.Jar` and an explicit
`*http.Transport` with fixture `RootCAs`, verified TLS, no proxy and no custom
dialers or protocol overrides. TLS `ServerName` must be empty or exactly
`127.0.0.1`, never an alternative certificate identity. Do not change client or
transport configuration or use its jar in a concurrent dialog. The helper clones the transport and client,
preserves the original jar and exact origin, and refuses every redirect. It
calls only password preauth followed by password signin, once each, without
signup, retries, provider configuration or credential substitution.

Set `Remember` to `nil` for the native default, a pointer to `false` for a
browser session, or a pointer to `true` for a persistent session. The helper
sends the same explicit choice in both requests. Assert the native cookie
attributes on the original response; the helper does not extend its lifetime.
To exercise all three choices against real Reference, use the compiled
external test binary with `IDENTITYTEST_REFERENCE_PASSWORD_REMEMBER_BINARY`
and select `TestReferencePostgresSelfSessionList` in the Reference PostgreSQL
integration harness.

The whole dialog and final response reads stop at the earlier caller deadline
or eight seconds; a shorter client timeout is retained. Encoded requests and
the consumed preauth response are limited to the baseline's 16 KiB envelope.
Test cleanup closes the returned body, cancels IO and closes cloned idle
connections, without clearing the caller's cookies or signing out. Password
and identifier strings remain caller-owned; the original response's `Request`
can contain them and must not be logged. Request formatting is redacted and
implicit JSON/text serialization is refused.

The final response, including body, cookies, TLS and request, is returned
without being read or reconstructed. A nil error is only HTTP-dialog success:
the server may still have denied signin, required a challenge, or returned a
redirect. Assert the native outcome before adopting any session. Signup,
verification, OTP and server logout retain their existing owners.

## Identified passkey signin

`IdentitytestPasskeyLogin` drives only the existing single-factor identified
passkey flow. Supply a `PasskeyLoginRequest` with the verified loopback TLS
`Client` and physical `Origin`, its original isolated browser jar, exact
configured DNS `ReferenceOrigin`, selected `Identifier`, stable `OptionsKey`
and explicit native completion `CommandID`. The logical origin changes only
HTTP Host and Origin; TLS and cookies still belong to the physical listener.
The native options' `rpId` must match that logical origin's hostname.

The synchronous `Assert` callback receives `PasskeyLoginOptions`: the bounded
original `Options` JSON, unchanged `Challenge`, `RelyingPartyID` and
`ReferenceOrigin`. Use your existing disposable authenticator fixture to
produce the assertion for that exact challenge and RP. Honor the supplied
context; do not log, mutate or retain the borrowed options, which are cleared
after the callback. Return a UTF-8 assertion JSON object of at most 262144
bytes. The driver neither generates credentials nor implements an authenticator.

One explicit passkey preauth with `remember=false`, one keyed identified
options request and one verify request share the original browser flow and
eight-second budget. Earlier caller/client deadlines win. Refused or invalid
earlier stages stop the dialog; there is no retry, redirect, discovery, MFA
continuation or authentication fallback. The server alone determines
authentication, consumption and replay denial.

Inspect and promptly close the original unread final response, including a
native denial or challenge. A nil error means only HTTP completion. Assert
ordinary native signin before adopting its cookie with `NewSessionFixture`.
Do not log or serialize the response: its request retains assertion and cookie
custody. Test cleanup closes it, clears helper-owned wire copies, cancels IO
and closes cloned idle connections without clearing your jar or assertion.

## Drive a verified-phone password sign-in

Use `IdentitytestPhoneOTPLogin` with `PhoneOTPLoginRequest` for the distinct
verified-number SMS sign-in profile. Configure the original loopback HTTPS
client and isolated browser jar, a verified fixture number, an explicit send
key and the desired `Remember` value. The callback receives the original
committed send command ID and must return the code from that fixture's private
SMS capture under the supplied context. Transfer ownership of the returned
bytes; the helper clears them. There is no resend, retry, fallback or redirect.
The final response remains unread; inspect the native outcome before adopting
its session. Never print the fixture, code, request or response.

Use `IdentitytestPhonePasswordLogin` with `PhonePasswordLoginRequest` for the
separate native phone/password profile. First provision and verify the phone
through the public disposable Reference flow. Supply the verified loopback
`Client`, exact `Origin`, original `PhoneNumber`, `Password`, configured
`CallbackURL` and optional `Remember` choice. Client trust, cookie-jar ownership,
deadlines and response cleanup follow the password driver above.

The helper sends `method: "phone-password"` and the exact phone identifier to
`/v1/session/preauth-issue`, then sends the same unmodified phone as `phoneNumber`
to `/v1/phone/password-signin`. It sends the same remember choice in both
requests. It bounds encoded bodies without normalizing the phone or replacing
the server's configured number-validation profile. There is no endpoint or
preauth-mode selector, automatic retry, redirect, authentication fallback,
account creation, OTP or CAPTCHA step.

Inspect the original unread response, including native denials and redirects;
a nil error means the HTTP dialog completed, not successful authentication.
Only adopt its original cookie after establishing a committed native signin.
Do not log or serialize the request or response: they can retain the original
phone, password, cookies and synchronizer.

For the optional native consumer proof, build this module's test binary with
`go test -race -c -o /absolute/path/identitytest.test .` and supply it to the
Reference harness through `IDENTITYTEST_REFERENCE_PHONE_PASSWORD_LOGIN_BINARY`.
The existing verified-phone PostgreSQL/HTTPS journey supplies the private
fixture to `TestReferencePhonePasswordLoginLoopback`; the child drives browser
and persistent choices and authenticates each original issued session.
Synthetic HTTPS tests alone do not prove native phone ownership or signin.

## Exercise native phone self-removal

Use `IdentitytestPhoneRemoval` with `PhoneRemovalRequest`. Supply the original
verified loopback HTTPS client and browser jar, native CSRF synchronizer and
fresh proof ID for phone removal. Pass the original number, identifier ID,
identifier and verification versions, reason and request key. The helper
makes one request. It does not issue a proof, normalize the number, retry, or
follow redirects. Inspect and close the original unread response. A committed
pending receipt does not mean downstream cleanup finished. Do not log the
request or response.

To exercise the genuine native backend, build the test binary and supply it
to the existing Reference phone-removal HTTPS test through
`IDENTITYTEST_REFERENCE_PHONE_REMOVAL_BINARY`. Reference checks the original
pending receipt against replay and native recovery and confirms that the
removed phone no longer authorizes its previous sessions.

## Transfer an original browser session to a distinct target

`IdentitytestSessionTransfer` takes a `SessionTransferRequest` with the original
adopted source `Session`, stored `CSRF` synchronizer and distinct original
`GenerateKey` and `ConsumeKey` values. Supply explicit source and target
`SessionTransferEndpoint` values. Each `Base` is its verified, disposable
`https://127.0.0.1:port` listener; each `Origin` is its configured canonical HTTPS
DNS authority. The source session fixture remains bound to the source listener.
The two origins must have different hostnames and the two listeners must differ.
The helper changes only HTTP Host and Origin, never the socket URL or TLS identity.

The dialog opens one native target flow, generates one response-only proof using
the original source cookie and synchronizer, then consumes that unchanged proof
with only the target's original flow cookie. It does not consult or update either
client's cookie jar, forward the source session to the target, return a proof in
a URL, retry automatically or follow redirects. An unacknowledged, malformed or
cookie-changing intermediate response stops the dialog before the next write.
The server owns authorization, original-key outcomes, binding, freshness and
one-use child delivery; the helper does not implement any of those decisions.

The final native consumption response is returned unread, including a delivered
child bearer, denial, redirect or uncertain outcome. A nil error means only HTTP
completion. Read and promptly close the body, interpret the native result and
never log or serialize the response: it may retain target credentials. The
eight-second bound includes all three requests and final response reads; earlier
caller/client deadlines win. Cleanup closes the returned body, cancels remaining
IO and closes only cloned idle connections. It neither revokes the source nor
creates an ordinary target session cookie. Do not mutate inputs or client
configuration during the dialog or response read.

## Adopt a real browser session

After verifying that the response represents a fresh, committed sign-in, pass
that same response and the selected native `session.CookiePolicy` to
`NewSessionFixture`. The caller still owns the response body and transport.

```go
fixture, err := identitytest.NewSessionFixture(t, signInResponse, cookiePolicy)
if err != nil {
    t.Fatal("could not adopt the original session")
}
result, err := identitytest.IdentitytestCookies(ctx, identitytest.IdentitytestCookiesRequest{
    Session: fixture,
})
if err != nil {
    t.Fatal("could not build the session jar")
}
client := *verifiedTLSClient
client.Jar = result.Jar
```

Use the copied client for the authenticated public request. A new call gets an
independent jar for the exact HTTPS origin, including its port. The helper
preserves the original cookie policy and expiry, does not expose credentials in
diagnostic formatting, and invalidates the fixture and its jars at test cleanup.
For a native session read, call `IdentitytestSessionGet` with the verified TLS
client, exact origin and adopted session fixture. It sends a bodyless request
using only the original cookie and returns the native response unread. Assert
authentication and any selected enrichment on that response; a successful HTTP
request does not itself establish that the session is active.

Fixture cleanup does not sign out on the server. Pass the copied client, exact
HTTPS origin, original response's `X-CSRF-Token` and cookie policy to
`IdentitytestSessionSignout`. It confirms the committed native signout and
exact deletion cookie. If it returns an error, the server may already have
committed; do not retry automatically. This profile does not cover bearer,
federated or multiple active account signout.

## Read linked accounts

`IdentitytestAccountList` requests the current user's native linked-account
inventory over verified HTTPS loopback. Pass the original adopted session
for an authenticated request, or nil to make an explicit anonymous request.
The helper sends no selector or alternate credentials; the native response
is yours to read and close. It does not expose provider tokens.

`IdentitytestAccountProviderInfo` takes the exact linked-account ID and reads
only the native provider metadata and token **version**, not provider tokens.
Use the original ordinary session or pass nil to check anonymous denial.
Decide how to interpret the unread response and close its body promptly.

## Read a native audit investigation

`IdentitytestAuditGet` takes the exact native audit record ID.
`IdentitytestAuditList` takes an inclusive UTC recorded-time range, a native
page limit and the opaque continuation returned by the prior page. Use the
ordinary session adopted from the real Reference sign-in; the helpers do not
grant investigation authority or access storage. A nil list session selects
an explicit anonymous check.

Both helpers require a verified HTTPS loopback client accepting HTTP/1.1.
They send a single bodyless request and leave the native response unread.
Check the native status and close the response body; do not log its request.

## Capture an actual verification email

Adopt the private, task-owned file mailbox already used by the Reference
baseline. The helper only reads that mailbox; it does not create another
sender/store or remove mail at cleanup.

```go
capture, err := identitytest.NewVerificationMailCapture(t, mailboxDirectory)
if err != nil {
    t.Fatal("could not adopt the fixture mailbox")
}
verification, err := capture.Wait(ctx, identitytest.VerificationMailRequest{
    Recipient: address,
    CallbackURL: referenceOrigin + "/email/confirm",
})
if err != nil {
    t.Fatal("verification delivery was not captured")
}
token, err := verification.Token()
if err != nil {
    t.Fatal("captured verification is no longer current")
}
// Submit token to the normal public verification-confirm endpoint.
```

`CallbackURL` is the canonical HTTPS origin and verification-link path, not
the post-confirmation redirect supplied at signup. The exact host, port and
path must match; only one canonical `token` query parameter is accepted.
Recipients are byte-exact. Wrong-recipient and expired deliveries are ignored,
as is recognized baseline sign-in code mail. Multiple current verification links
for the selected recipient fail closed rather than choosing one by directory
order. Malformed files or unsafe custody also fail.

Waits stop at the earlier caller deadline or five seconds. Each scan retains
the existing mailbox limits of 1024 entries and 8192 bytes per private regular
file. Non-JSON pending files are ignored but count toward the entry bound.
The mailbox directory must be private and not a symlink; its opened identity
is pinned. Only the selected task-owned Reference runtime may publish into it.
Concurrent waits for distinct recipients do not share credentials. Test cleanup
closes the capture, cancels waits and invalidates captured results without
changing caller-owned mail or server verification state. The delivered expiry
is never renewed. Formatting is redacted, but the explicit `Token` return is a
credential and must not be logged. This helper does not cover reset mail.

## Capture an actual sign-in code

Use the same capture and private Reference mailbox for the native baseline's
email OTP sign-in profile:

```go
captured, err := capture.WaitOTP(ctx, identitytest.OTPMailRequest{
    Recipient: address,
    VerificationCallbackURL: referenceOrigin + "/email/confirm",
})
if err != nil {
    t.Fatal("sign-in code delivery was not captured")
}
code, err := captured.Code()
if err != nil {
    t.Fatal("captured sign-in code is no longer current")
}
// Submit code to the normal public email OTP sign-in endpoint.
```

This is the finite profile pinned in the Reference baseline's
`cmd/identity-baseline/graph.go`: native `PurposeSignin`, six ASCII decimal
digits (including leading zeroes), a five-minute native lifetime, subject
`Verification`, and a `text/plain` body containing only the rendered code.
The capture does not offer a custom numeric-mail profile. It reads the exact
delivered expiry and never renews it.

`VerificationCallbackURL` identifies the canonical registration-link endpoint
for coexistence, not an OTP callback or post-sign-in redirect. An empty-subject
message containing exactly that valid verification link is ignored by
`WaitOTP`; recognized sign-in code mail is ignored by `Wait`. Malformed or
unexpected current exact-recipient mail still fails closed, and two live code
deliveries are ambiguous even when their codes match. Zero live code candidates
wait until the earlier caller deadline or the shared five-second bound.

Use `capture.GetOTP(ctx, request)` for a single scan with the same rules.
It returns `found=false` without error when no current code is present;
uncertain, conflicting or unavailable reads return an error. The email OTP
sign-in driver uses this lookup before sending and waits only for the new
delivery.

The same filesystem limits, test-only adoption, cleanup, concurrency and
cancellation rules apply to both credential types. `Code` is the only OTP
credential accessor; its return value must not be logged. Formatting capture
requests and results is redacted. The existing mailbox records recipient,
subject, body and expiry, not a purpose, challenge or command identity. Capture
therefore proves only current rendered fixture delivery, not server acceptance,
purpose binding, challenge selection or one-time use. Submit the code through
the public endpoint to prove those outcomes.

## Read an in-memory OTP capture

`OTPCapture.IdentitytestOtpGet` returns the single captured OTP for an exact
recipient (optionally one registered purpose), or `Found: false`.
`IdentitytestDeliveryCapture` returns the single captured message for an exact
instance, recipient and purpose, including its capture time. Both read the
same capture that `IdentitytestOtpClear` clears, and fail closed on ambiguous
matches or a body that is not a bare code. A selector naming another capture's
instance returns `ForbiddenError`. This is an intentional variance from the v1
error list, kept consistent with `IdentitytestOtpClear`.

## Confirm an original primary-email change by OTP

Use `IdentitytestEmailOTPChange` only after the existing native fresh-password
email-change request has committed a genuine original change and candidate.
Supply `EmailOTPChangeRequest` with the original isolated browser `Client`,
exact verified loopback `Origin`, native `CSRF` synchronizer, original session
`FlowID`, committed `OriginCommandID`, exact pending `AddressID` and original
stable `SendKey`. The browser jar must retain the original ordinary session and
signed device cookie. The helper does not create a candidate or obtain proof.

The helper sends one `/v1/otp/email-change-request`. Only its bounded documented
202 receipt with `accepted:true`, `changed:false`, a canonical command and
`commitOutcome:"committed"` permits the synchronous private `Capture` callback.
Capture receives that exact Send command and must return its original delivered
code, honor the supplied context and neither log nor retain the transferred
bytes. The helper clears those bytes even on failure. Send acceptance is not
delivery or replacement; native confirmation retains expiry and code binding.

The helper submits `/v1/otp/email-change-confirm` once without an idempotency
key. Inspect and promptly close its original unread response, including denial,
redirect or uncertainty. A nil error means only HTTP completion. Never log the
response: its request retains code and browser custody. There are no retries,
redirects, replacement cookies, recovery requests or renewed lifetimes. Both
requests and final reads share the usual eight-second maximum; earlier caller
or client deadlines win. Test cleanup closes the body and cloned connections
without changing the original jar.

For the optional genuine Reference consumer proof, build this module's test
binary with `go test -race -c -o /absolute/path/identitytest.test .` and set
`IDENTITYTEST_REFERENCE_EMAIL_OTP_CHANGE_BINARY` to that path. From Reference,
run `go test -race -tags=integration -run '^TestReferencePostgresEmailOTPChangeToolkit$' .`
with its existing disposable PostgreSQL integration setup. The private child
`TestReferenceEmailOTPChangeLoopback` requires
`IDENTITYTEST_REFERENCE_EMAIL_OTP_CHANGE_STDIN=1`. Its first bounded JSON stdin
frame carries `Origin`, public `Certificate`, original `SessionCookie` and
`DeviceCookie` Set-Cookie strings, `CSRF`, `FlowID`, `OriginCommandID`, `AddressID`
and `SendKey`. After `IDENTITYTEST_EMAIL_OTP_CHANGE_CAPTURE <command>` on stdout,
the parent delivers exactly one private `{ "Code": "..." }` frame and closes
stdin. Credentials never belong in environment variables or process arguments.
The parent owns actual native delivery, primary-replacement and old-session
invalidation assertions; a synthetic transport test does not prove those effects.

## Drive a real email OTP sign-in

For a verified fixture recipient and an isolated browser jar, use the public
driver for the complete selected Reference dialog:

```go
response, err := identitytest.IdentitytestEmailOTPLogin(t, ctx, identitytest.EmailOTPLoginRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Recipient: address,
    SendKey: uniqueSendKey, Capture: capture,
})
if err != nil {
    t.Fatal("email OTP sign-in dialog failed")
}
defer response.Body.Close()
// Assert the native sign-in outcome and adopt the original HTTPS response.
```

Use a fresh recipient with no other OTP dialog or pending delivery. The private
mailbox does not attest which command sent a code; the native sign-in endpoint
verifies it against the original browser flow and original Send command. The
driver uses the same loopback TLS and original-jar constraints as password
sign-in, never follows redirects or retries, and returns the final response
untouched. A nil error does not mean the server accepted the code. Do not log
the response request because its body may contain the code.

## Generate synthetic user data

Use `NewUserFixtureData(t, UserFixtureOptions{})` to generate a synthetic
display name and fresh `example.invalid` email address. Supply `Name` and
`EmailLocalPart` explicitly for reproducible values; the caller owns the
uniqueness of explicit addresses. This helper returns data only, creates no
account, and leaves persisted-record cleanup with the disposable fixture owner.

`IdentitytestUserSave` saves the current test subject's display name through the
fixture's existing native `*identity.ProfileService`. Supply the original
command ID, caller context, schema and observed aggregate version. The native
result and error are returned unchanged; this helper does not grant authority,
modify other fields, choose a new version, retry or own cleanup.

## Create a verified disposable user

Run the selected Reference baseline's real signup and email confirmation over
verified loopback HTTPS:

```go
verified, err := identitytest.IdentitytestVerifiedUser(t, ctx, identitytest.VerifiedUserRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Recipient: address,
    Password: disposablePassword, SignupKey: uniqueSignupKey, Capture: capture,
})
if err != nil {
    t.Fatal("fixture account was not verified")
}
// Use verified.UserID as the expected subject of a separate real sign-in.
```

Use a fresh dedicated recipient, an isolated browser jar and the same private
mailbox as Reference. There must be no pending signup for that recipient. The
result is a verified subject identifier, not a session or authorization proof.
The helper does not retry, follow redirects, or bypass verification. Keep the
fixture database and mailbox disposable; the helper does not delete the user.

## Drive a real password reset

For a verified fixture user and the isolated HTTPS browser that already holds
the native device cookie, use `IdentitytestPasswordReset` with the same private
mailbox and a disposable replacement password:

```go
response, err := identitytest.IdentitytestPasswordReset(t, ctx, identitytest.PasswordResetRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Recipient: address,
    NewPassword: replacementPassword, RequestKey: uniqueRequestKey,
    RequestCommandID: requestID, CompleteCommandID: completionID, Capture: capture,
})
if err != nil {
    t.Fatal("password reset dialog did not reach completion")
}
defer response.Body.Close()
// Assert the native completion outcome. A nil error does not mean it committed.
```

Generate distinct canonical command IDs for the request and completion. Only
the reset request sends `Idempotency-Key`; completion uses its original command
ID and the emailed proof. Do not start a second reset for the same recipient
or leave pending deliveries for it: the mailbox does not attest which command
sent a link. The server verifies the proof, and the caller owns the untouched
completion response. Do not log its request or any fixture passwords.

## Drive a real password change

Use the isolated HTTPS browser that holds the native authenticated session and
device cookies, and take the synchronizer from that sign-in response:

```go
response, err := identitytest.IdentitytestPasswordChange(t, ctx, identitytest.PasswordChangeRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin,
    CurrentPassword: disposablePassword, NewPassword: replacementPassword,
    Synchronizer: originalSynchronizer, RequestKey: uniqueChangeKey,
})
if err != nil {
    t.Fatal("password change did not reach completion")
}
defer response.Body.Close()
// Assert the native change outcome before checking revocation or sign-in.
```

The helper verifies the current password for the baseline's exact change
target. It sends a replacement only after committed verification, using the
original session, synchronizer and change key. Keep the final native response
and do not log its request. A nil error does not mean the change committed.

## Create an organization as a test user

Use the isolated Reference runtime with organization creation selected and
a current disposable native session bearer. Cookie custody is not required
and is never used by this helper:

```go
data, err := identitytest.NewOrganizationFixtureData(t, identitytest.OrganizationFixtureOptions{
    Name: "Test organization",
})
if err != nil {
    t.Fatal("could not construct synthetic organization data")
}
response, err := identitytest.IdentitytestOrganizationCreate(t, ctx, identitytest.OrganizationCreateRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Bearer: fixtureBearer,
    Name: data.Name, Slug: data.Slug, RequestKey: uniqueCreateKey,
})
if err != nil {
    t.Fatal("organization create did not return a response")
}
defer response.Body.Close()
// Assert the native commit outcome before using the organization ID.
```

The helper sends one request, does not mint a bearer, and does not retry an
unknown outcome. Keep the exact key and inputs if the test intentionally
exercises a replay. Do not log the response request or its bearer.

`NewOrganizationFixtureData` supplies a valid default name and fresh slug.
It needs no shared fixture state and may be used in parallel tests. Supply
an exact `Slug` when a reproducible value is required; you then own its
uniqueness. This data-only helper creates no server records and owns no
external resources. Keep server cleanup with the existing disposable fixture.

## Update an organization at a known version

Select organization update on the same disposable HTTPS runtime. Use the ID
and current version returned by the real create or read operation:

```go
response, err := identitytest.IdentitytestOrganizationUpdate(t, ctx, identitytest.OrganizationUpdateRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Bearer: fixtureBearer,
    OrganizationID: organizationID, OrganizationVersion: currentVersion,
    Name: "Updated test organization", Slug: replacementSlug, RequestKey: uniqueUpdateKey,
})
if err != nil {
    t.Fatal("organization update did not return a response")
}
defer response.Body.Close()
// Assert the native commit outcome and read the updated organization.
```

The helper does not look up or advance the expected version. It returns the
original response, including a version conflict. An intentional retry uses the
same key, expected version, name and slug. Do not log the response request.

For the catalog's organization-save fixture operation, call
`IdentitytestOrganizationSave` with the same explicit
`OrganizationUpdateRequest`. It uses this existing public update owner rather
than an upsert or direct storage mutation. See [organization fixture lifecycle](ORGANIZATION_FIXTURES.md)
for usage, cleanup ownership and the separate organization-delete prerequisite.

For the optional Reference proof of organization create, update, save and
member add/remove, build this module's test binary with
`go test -c -o /absolute/path/identitytest.test .` and set
`IDENTITYTEST_REFERENCE_ORGANIZATION_CREATE_BINARY` to that path. From the
Reference module, run
`go test -tags=integration -run '^TestReferencePostgresOrganizationCreateToolkit$' .`
with its disposable local PostgreSQL and Valkey integration setup. It invokes
`TestReferenceOrganizationCreateLoopback` in the external binary and requires
that test's final `identitytest organization create and membership verified`
line.

## Select or clear the active organization for one session

Read the current selection with `IdentitytestOrganizationActiveGet` using the
verified HTTP/1.1 fixture client without an HTTP/2 opt-in. To
change it, pass `NewOrganizationActiveSelection(id)` or
`ClearOrganizationActiveSelection()` to `IdentitytestOrganizationActiveSet`
with the original bearer and a caller-owned request key. Use the same key
and intent only for an intentional retry. These calls affect the selected
session, not membership or other sessions; read and close each native
response to verify the result.

## Select or clear the active team for one browser session

Select the native active-team profile and its HTTPS operation on the disposable
Reference graph. Supply the original verified loopback client and browser jar,
exact Origin, stored-session synchronizer and original request key:

```go
selection, err := identitytest.NewOrganizationActiveTeamSelection(teamID)
if err != nil {
    t.Fatal("invalid canonical team ID")
}
response, err := identitytest.IdentitytestOrganizationActiveTeamSet(t, ctx, identitytest.OrganizationActiveTeamSetRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, CSRF: originalCSRF,
    RequestKey: originalKey, Selection: selection,
})
if err != nil {
    t.Fatal("active team did not return a response")
}
defer response.Body.Close()
// Read the native {"teamID": canonicalID} or {"teamID": null} result.
```

Use `ClearOrganizationActiveTeamSelection()` for explicit JSON null; a zero
selection is invalid. Keys use this endpoint's unchanged 1..256-byte HTTP-token
grammar. An intentional retry preserves the original key, team-or-null intent,
browser and synchronizer; there is no implicit retry or redirect. The response
stays unread, including denials and uncertain outcomes. A matching-key response
reports the current preference, not necessarily the original requested team.
The preference grants no membership or authority and affects no other session.
Do not log the request or response: they retain browser credentials and the key.

## Add a member to a fixture organization

Select member admission on the disposable Reference graph. Use two already
verified fixture users: the caller holds the organization's current authority,
and the second user is the exact target.

```go
response, err := identitytest.IdentitytestOrganizationMemberAdd(t, ctx, identitytest.OrganizationMemberAddRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Bearer: ownerBearer,
    OrganizationID: organizationID, OrganizationVersion: currentVersion,
    UserID: fixtureMemberID, Role: "member", MemberVersion: 0, RequestKey: uniqueAddKey,
})
if err != nil {
    t.Fatal("member add did not return a response")
}
defer response.Body.Close()
// Assert the native commit, then read the organization as the new member.
```

Use zero membership version for a new membership, or the exact retained
version for a supported readmission. The helper does not discover a user,
send an invitation, infer versions, or retry. Keep an intentional retry's
key and input unchanged. Do not log the response request.

## Remove a member from a fixture organization

Select member removal on the disposable Reference graph. Read the actual
organization and target membership through the public API first, then retain
their two positive, incrementable versions and the original owner session:

```go
response, err := identitytest.IdentitytestOrganizationMemberRemove(t, ctx, identitytest.OrganizationMemberRemoveRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Bearer: ownerBearer,
    OrganizationID: organizationID, UserID: fixtureMemberID,
    OrganizationVersion: currentOrganizationVersion, MemberVersion: currentMemberVersion,
})
if err != nil {
    t.Fatal("member removal did not return a response")
}
defer response.Body.Close()
// Assert the native commit, then check the removed member's ordinary read is denied.
```

Removal is naturally repeatable, not keyed. There is deliberately no
`RequestKey` or `Idempotency-Key`; an intentional retry preserves all four
original fields. The server verifies current authority and can recover the
original durable receipt, never infer success from an absent membership.
The helper sends only once, returns the original response unread, and does
not discover or advance versions. It retains the bearer-only helpers' verified
TLS, bounded IO, cleanup and redaction. Do not log the response request.

## Accept a delivered invitation as its recipient

Select invitation listing and acceptance on the disposable Reference graph.
`IdentitytestOrganizationInvitationListMine` uses the invited account's
existing native bearer, even before it has any organization membership. Pass
`Limit` only to select a page size; pass an opaque continuation back unchanged
with the same recipient. The inbox gives safe metadata, not an acceptance token.

Privately capture the original token from the fixture's native delivery.
Submit that token with the original acceptance command ID and exact versions:

```go
response, err := identitytest.IdentitytestOrganizationInvitationAccept(t, ctx, identitytest.OrganizationInvitationAcceptRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Bearer: recipientBearer,
    CommandID: acceptanceCommandID, OrganizationID: organizationID, InvitationID: invitationID,
    OrganizationVersion: organizationVersion, InvitationVersion: invitationVersion,
    Token: privatelyCapturedToken,
})
if err != nil {
    t.Fatal("invitation acceptance did not return a response")
}
defer response.Body.Close()
// Assert the native receipt and then read the recipient's membership.
```

Both helpers return the original response unread. Acceptance uses no cookies
or `Idempotency-Key` and does not retry, fetch, or mint proof. Keep the original
command for native recovery after uncertain IO. Do not log the response request.

## Issue a personal API key as a test user

Select personal API-key creation on the disposable Reference HTTPS runtime
and use its current native session bearer. Cookie custody is never used.

```go
response, err := identitytest.IdentitytestAPIKeyCreate(t, ctx, identitytest.APIKeyCreateRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Bearer: fixtureBearer,
    Name: "Test automation", Permissions: []string{"invoice.read"},
    ExpiresAt: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond),
    RequestKey: uniqueCreateKey,
})
if err != nil {
    t.Fatal("API-key create did not return a response")
}
defer response.Body.Close()
// Assert the native commit and consume the first response as secret material.
```

The helper neither reads nor replays the response. Never log the body or
request; the first successful result can contain the only copy of the secret.
An intentional replay must use the exact original key, expiry and permissions.
The Reference integration can exercise the external client against its real
disposable native fixture by building this module with `go test -c -race`,
setting `IDENTITYTEST_REFERENCE_APIKEY_BINARY` to that binary's absolute path,
and selecting `TestReferencePostgresAPIKeyHTTPS/fresh` under the Reference
PostgreSQL integration harness. Authentication remains owned by Reference;
the test-only child gets one fixture bearer through a private input pipe.

With Reference API-key verification selected separately, pass the original
modern API key (not the session bearer) to `IdentitytestAPIKeyVerify`:

```go
response, err := identitytest.IdentitytestAPIKeyVerify(t, ctx, identitytest.APIKeyVerifyRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Bearer: fixtureAPIKey,
    RequiredPermissions: []string{"invoice.read"},
})
if err != nil {
    t.Fatal("API-key verification did not return a response")
}
defer response.Body.Close()
// Assert the native status and principal. Do not log response.Request.
```

The helper does not interpret acceptance or denial, follow a redirect, or
replace a verification attempt after uncertain I/O.

To revoke a personal key, use `IdentitytestAPIKeyGet` with the original owner
bearer and key ID. Read the current version from the native response, then pass
that exact version and an original request key to `IdentitytestAPIKeyRevoke`.
Read again to observe the retained `revoked` metadata. Both helpers return
the original HTTP responses unread; neither logs, issues, or verifies a raw API
key. An intentional revoke retry uses the same key ID, version, and request key.
Enable `IDENTITYTEST_REFERENCE_APIKEY_REVOCATION=1` alongside the existing
external binary selection to exercise this journey in the same fixture.

Use `IdentitytestAPIKeyList` with the original owner bearer and a limit of 1–200
to read one personal metadata page. Pass the server's `nextCursor` unchanged
in the next `APIKeyListRequest`; omit it on the first request. The helper
returns the original response unread and does not fetch another page,
authorize application requests or verify raw keys. Set
`IDENTITYTEST_REFERENCE_APIKEY_PAGING=1` with the external test binary to
exercise bounded pages of real active and revoked metadata in Reference.

Use `IdentitytestAPIKeyUpdate` to replace the label and permission set of a
personal key at its exact observed version. An explicitly empty permissions
slice removes every permission; nil is invalid. Supply the original owner
bearer and one caller-owned request key. Use the same key and payload for an
intentional retry. The response is unread, and the helper never issues new
secret material. Set `IDENTITYTEST_REFERENCE_APIKEY_UPDATE=1` with the external
test binary to exercise the exact-version update and original retry in Reference.

Use `IdentitytestAPIKeyRotate` with the original owner bearer, key ID,
observed version, and one caller-owned request key. Like create, its first
committed response can carry the only copy of the successor secret. Close
the unread response promptly after asserting it; never log the body or
request. An intentional retry uses the exact same inputs and does not reveal
the secret again. Set `IDENTITYTEST_REFERENCE_APIKEY_ROTATION=1` with the
external test binary to exercise the native predecessor, successor, and retry.

To inspect an organization-owned key, use `IdentitytestOrganizationAPIKeyGet`
with the original session bearer, organization ID and key ID. Use
`IdentitytestOrganizationAPIKeyList` to read one page for the explicit
organization; pass the original server cursor unchanged for a later page.
Read and close each original response, including denials. The native server
checks current membership independently; a key can belong to the organization
after its creator loses access. The helpers do not issue or verify secrets.

## List a test user's session devices

Select self-device inventory on the disposable Reference HTTPS runtime and
adopt the original password sign-in response into a `SessionFixture`.

```go
page, err := identitytest.IdentitytestSessionDeviceInventory(t, ctx, identitytest.SessionDeviceInventoryRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Session: &signedIn,
    Limit: 10,
})
if err != nil {
    t.Fatal("could not read the native self-device inventory")
}
// Assert page.Sessions; send page.NextCursor unchanged for the next page.
```

Keep `IncludeInactive` unchanged when paging. A nil session tests native
anonymous denial; do not treat a denial as an empty page. To run the external
consumer, build this module with `go test -c -race`, set
`IDENTITYTEST_REFERENCE_SESSION_DEVICES_BINARY` to the binary's absolute path,
and select `TestReferencePostgresSelfSessionList` in the Reference PostgreSQL
integration harness. The fixture obtains real browser sessions over HTTPS; the
Reference test does not import this module.

## Read one passkey inventory page

Select passkey inventory on a disposable Reference HTTPS runtime and adopt
the original session from the required passkey sign-in.
`IdentitytestPasskeyList` accepts an optional native `After` reference ID
and a `Limit` of 1–100; zero omits the limit.
Read and close the original response, including denials. Use only a reference
ID returned by the native inventory, not the authenticator's credential ID.

For rename, use `IdentitytestPasskeyUpdateOptions` and then
`IdentitytestPasskeyUpdateComplete`. `Origin` is the physical
verified loopback endpoint used to adopt the session. `ReferenceOrigin` is
the exact configured DNS relying-party origin. It changes HTTP routing only,
not the TLS peer or cookie custody. Pass the original reference and version,
then complete using the returned ceremony ID and a caller-produced fresh
assertion. Options and completion use distinct request keys. Read and close
each original native response; the helpers do not retry or interpret it.

For removal, use `IdentitytestPasskeyDeleteOptions` and then
`IdentitytestPasskeyDeleteComplete` under the same original session and relying
party. Pass the original reference and version with the completed assertion.
`IdentitytestPasskeyDeleteRecover` submits an explicit recovery for the native
command; the server still checks current authority, so a session revoked by
the deletion cannot use it to recover the result. None of the helpers changes
the adopted session or silently retries a response.

## Reveal and confirm a pending TOTP enrollment

Use `IdentitytestMFATOTPURI` with `MFATOTPURIRequest` after the native enable
workflow has created a genuine pending enrollment. Supply the original adopted
ordinary `Session`, native `CSRF`, a distinct original `CommandID` and the
native `EnrollmentID`, together with the verified loopback TLS `Client` and
exact `Origin`. The native server owns one-time disclosure; the helper returns
the response unread and does not parse, retain separately or log its URI.

The caller's disposable authenticator may consume the successful URI and pass
its original six- or eight-digit observation to `IdentitytestMFATOTPConfirm`
in `MFATOTPConfirmRequest.Code`. Supply a separate confirmation `CommandID`,
the pending `FactorID`, and the same original session and synchronizer. This
helper selects only `X-MFA-Variant: enrollment`; it creates no code, factor,
proof or session. Native comparison, authorization, replay and atomic activation
remain server decisions. Confirmation does not promote the ordinary session.

Both helpers send one request without retries, redirects, body replay or use of
the caller's cookie jar. A nil error means HTTP completion, not a commit.
Inspect and promptly close each response, including denials and uncertain
outcomes; never log or serialize it. Earlier caller/client deadlines win over
the shared eight-second bound. Test cleanup closes responses and cloned idle
connections and cancels IO without changing the caller's client or native state.
An intentional retry must preserve original intent; URI retry does not repeat
the secret. See the [native Reference consumer walkthrough](../reference/identitytest_totp_enrollment.md).

## Read the current user's MFA inventory

Select MFA listing on a disposable Reference HTTPS runtime. Pass the original
adopted ordinary session in `MFAListRequest.Session`, or use `nil` to observe
the native anonymous denial. `IdentitytestMFAList` sends no query or mutation
headers. Read and close the native response; a completed request does not by
itself establish authorization.

## Replace recovery codes

Use `IdentitytestMFARecoveryStepUp` with the original session, synchronizer
and active TOTP factor for the recovery-code replacement action. Pass the
verified original proof ID and a distinct command ID to
`IdentitytestMFARecoveryRegenerate`. The native server owns proof freshness,
replacement and session effects. Read the native reveal-once response only
in the caller's private test fixture, and do not log it or retry implicitly.

## Read an administrator session inventory page

Select the native administrator session inventory on the disposable Reference
HTTPS runtime. Adopt the administrator's original successful MFA sign-in
response into a `SessionFixture`, then call `IdentitytestAdminSessionInventory`
with that fixture, the verified HTTPS client and exact origin, an explicit
`TargetSubjectID`, and `Limit` from 1 to 100. Pass the original opaque `Cursor`
unchanged when requesting the next page. The helper does not follow it or
interpret the response; promptly close the native response body after checking
the outcome. The native endpoint still owns authentication, target permission,
and quota. Passing a nil `Session` exercises only anonymous denial.

To run the external proof, build this module with `go test -c -race`, set
`IDENTITYTEST_REFERENCE_ADMIN_SESSION_INVENTORY_BINARY` to the binary's
absolute path, and select `TestReferencePostgresAdminSessionListHTTPS` in the
Reference PostgreSQL integration harness. The child completes a real pending
MFA challenge and checks native paging and denials over verified HTTPS.

## Drive a real magic-link sign-in

Use a fresh verified recipient in an isolated Reference fixture with magic-link
request and consume enabled. Adopt its private mailbox with
`NewVerificationMailCapture`. Supply the exact configured delivery endpoint
and callback URL, two distinct command IDs, and a request key:

```go
response, err := identitytest.IdentitytestMagicLinkLogin(t, ctx, identitytest.MagicLinkLoginRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Recipient: address,
    CallbackURL: referenceOrigin + "/magic/complete",
    DeliveryEndpointURL: referenceOrigin + "/magic", RequestKey: requestKey,
    RequestCommandID: issueCommand, ConsumeCommandID: consumeCommand,
    Capture: mailbox,
})
if err != nil {
    t.Fatal("magic-link dialog failed")
}
defer response.Body.Close()
// Assert the native result before adopting the original session cookie.
```

The helper selects existing-account sign-in and the plain Reference fragment
link template. It rejects a pre-existing or ambiguous live delivery, does
not visit the link or follow redirects, and does not retry or consume another
flow. Native authorization retains ownership of account and browser binding.

To run the native external proof, build this module with `go test -c -race`,
set `IDENTITYTEST_REFERENCE_MAGICLINK_BINARY` to the binary's absolute path,
and select `TestReferencePostgresMagicLinkToolkit` in the Reference PostgreSQL
integration harness.

## Run the external Reference consumer

The focused package tests run without a server. To also run the external
consumer, start an isolated loopback [Reference baseline](../reference/README.md)
with a disposable database and captured mail, then supply its actual origin,
trust certificate, and private mailbox directory:

```sh
GOWORK=off \
IDENTITYTEST_REFERENCE_ORIGIN=https://127.0.0.1:8443 \
IDENTITYTEST_REFERENCE_TRUST_PEM=/path/to/fixture-trust.pem \
IDENTITYTEST_REFERENCE_MAIL=/path/to/fixture/mail \
go test -race -count=1 -run '^TestReferenceCookieConsumerLoopback$' .
```

With `IDENTITYTEST_REFERENCE_EMAIL_OTP` unset, this keeps the default password
sign-in journey through `IdentitytestLogin`. The test provisions its own synthetic account through public
signup and delivered verification, uses the original sign-in response to
authenticate the exact expected principal and session, verifies no cookie
reaches a second HTTPS origin, and signs out through the native endpoint.
An unconfigured run skips this test. The loopback server and its data belong
to the caller.

The Reference integration suite can also provide the disposable HTTPS graph.
Build the `identitytest` test binary with `go test -c -race`, set
`IDENTITYTEST_REFERENCE_COOKIE_BINARY` to its absolute path, and run
`TestBaselineRunnableHTTPSConsumerAndShutdown` in `reference/cmd/identity-baseline`
using the Reference PostgreSQL integration harness. Only the public trust
certificate, origin and test mailbox are shared with the external consumer.

For the email OTP journey, use a **fresh dedicated database**, not a database
already migrated for the default password-only graph. Initialize the private
fixture as before, without `--email-otp`, then select `--email-otp` on **both**
migration and serving. For the built `identity-baseline` command:

```sh
identity-baseline init --directory /path/to/fixture --local-capture
identity-baseline migrate --directory /path/to/fixture --dsn-file /path/to/private-dsn \
  --origin https://127.0.0.1:8443 --local-capture --email-otp
identity-baseline serve --directory /path/to/fixture --dsn-file /path/to/private-dsn \
  --origin https://127.0.0.1:8443 --local-capture --email-otp
```

While that isolated server runs, select exactly `IDENTITYTEST_REFERENCE_EMAIL_OTP=1`:

```sh
GOWORK=off \
IDENTITYTEST_REFERENCE_EMAIL_OTP=1 \
IDENTITYTEST_REFERENCE_ORIGIN=https://127.0.0.1:8443 \
IDENTITYTEST_REFERENCE_TRUST_PEM=/path/to/fixture-trust.pem \
IDENTITYTEST_REFERENCE_MAIL=/path/to/fixture/mail \
go test -race -count=1 -run '^TestReferenceCookieConsumerLoopback$' .
```

Other selection values fail rather than falling back to password. This branch
keeps public signup and verification, then requests native preauth with `method`
omitted, submits a keyed OTP Send using the original browser cookies and origin,
and captures the genuinely delivered code with `WaitOTP`. It submits that code
with the original flow and Send command ID to `/v1/otp/signin`. The same adoption
assertion validates the exact selected route and untouched TLS response before
reading the exact expected session and principal and completing native logout.
Without the configured real fixture, focused driver/profile unit tests prove
selection and route validation only, not this external journey.

For password reset, enable `--password-reset` on both `identity-baseline migrate`
and `serve` with a disposable database. Run the same external test with
`IDENTITYTEST_REFERENCE_PASSWORD_RESET=1` and `IDENTITYTEST_REFERENCE_EMAIL_OTP`
unset. It checks that reset revokes two existing sessions, rejects the old
password, and permits sign-in, session read and logout with the replacement.

For password change, enable `--password-change` on both `identity-baseline
migrate` and `serve`. Set `IDENTITYTEST_REFERENCE_PASSWORD_CHANGE=1` for the
external test, with reset and email OTP selections unset. The test checks
wrong-password verification denial and the required credential and session
effects after a committed change.

## Request user anonymization

`IdentitytestUserAnonymization` sends one request to the selected Reference
route. Supply the verified loopback client and its isolated jar containing the
original administrator session and signed device cookie, the original CSRF
synchronizer, target, reason and request key. Use a password pointer for initial
admission; omit the password and reuse the exact key, target and reason for an
intentional replay. Close the returned response body. The caller must assert
the native pending receipt; a response does not imply the account was erased.
