# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- Add `IdentitytestOrganizationDelete`, which deletes one isolated
  organization fixture through a borrowed `OrganizationFixtureDeleter` and
  returns the repeat-safe `OrganizationDeleteCompleted` or
  `OrganizationDeleteAbsent` outcome. A deleter answer without a valid
  outcome is refused.
- Add `IdentitytestUserDelete`, which submits one administrative deletion of a
  disposable user through the fixture's native `AdminUserDelete` owner and
  returns its pending-admission result or typed error unchanged. It adds no
  retry, recovery, cascade drain, SQL or authority; requests redact and refuse
  serialization. Requires the root module with `AdminUserDeleteRequest`.
  Reviewed deviation: it takes the native keyed request instead of the v1
  key-forbidden test identity ID; repeat is exact same-request replay.

- Add `OTPCapture.IdentitytestOtpGet` and `IdentitytestDeliveryCapture`,
  reading the same instance-scoped capture that `IdentitytestOtpClear`
  clears. Absence is an explicit result; ambiguous matches, non-code bodies
  and wrong-instance selectors fail closed. `CapturedOTP` gains `Purpose` and
  `ExpiresAt` and now refuses JSON and text serialization.

- Breaking: `PasswordChangeRequest` requires `SessionDisposition`
  (`preserve`, `revoke-other` or `revoke-all`), sent unchanged as the change
  body's `sessionDisposition`; non-canonical values deny before any request.

- Create ordinary disposable users through the existing public creation
  service, preserving original typed requests, native outcomes and the test's
  cleanup ownership without adding credentials or authority.

- Save explicit disposable organization metadata through the existing public
  version-fenced update operation, preserving original request custody,
  unchanged native outcomes and the test's existing cleanup ownership.

- Allocate isolated test-owned Valkey namespaces with explicit bounded cleanup
  registration through the consumer's existing resource owner.

- Add an explicitly selected canonical username lookup conformance helper
  using the public username policy and a consumer-owned disposable fixture,
  without adding directory, enrollment or authorization behavior.

- Construct test-owned public OAuth client metadata using the native client
  projection, inert reserved-domain URLs, isolated generated identifiers and
  exact bounded overrides, without registering clients or creating authority.

- Add a test-owned deterministic clock fixture using the existing manual
  clock primitive, with independent lifetime and cleanup.

- Add a disposable profile-write conformance helper for a name-only update,
  exact replay, and stale-version refusal with unchanged primary state.

- Add an opt-in directory/profile aggregate conformance profile with a
  separate consumer-owned disposable factory. Check consistent structural
  versions and exact name/image projections without changing the existing
  directory-only factory API.

- Add explicitly selected numeric-ID and lowercase UUIDv4 directory
  conformance profiles. Preserve exact user ID representation and bytewise
  page order in independent consumer-owned disposable fixtures.

- Add an explicitly selected directory store conformance profile using a
  consumer-owned disposable factory, isolated synthetic data, exact structural
  reads and ordered continuation checks. Leave resource cleanup with the
  individual owning test.

- Save a disposable test user's display name through the native self-profile
  service while preserving its existing authorization, exact command key and
  version, and native commit result.

- Add a test-owned synthetic user data factory with independently generated
  test-domain addresses and explicit reproducible overrides.

- Construct synthetic organization names and independently generated slugs for
  parallel test fixtures, with exact explicit overrides and no server-side
  effects or cleanup ownership change.

- Clear selected OTP messages from a test-owned native capture without touching
  other messages, queue state or authentication challenges.

- Provide test-owned authorization headers, browser-cookie records and request
  cookie headers from original native credentials, without issuing authority.
  Preserve closed secure host-only profiles and clear owned results at cleanup.

- Drive pending TOTP URI disclosure and enrollment confirmation over verified
  loopback HTTPS using original cookie, CSRF and command custody. Preserve
  native one-time delivery, denials and explicit same-input recovery.

- Drive two-account active selection over verified Reference HTTPS using the
  original container and account slots. Leave the native response and any
  exact-request retry with the caller.

- Drive confidential Basic device authorization and original polling from a
  separate verified-loopback HTTPS consumer. Preserve native status, browser
  approval, caller-selected timing and single-use device-code semantics.

- Drive managed confidential OAuth client secret rotation over verified
  loopback HTTPS with the original browser, CSRF, key and exact version/overlap.
  Preserve the unread native response and one-time successor custody; provide
  a separate private-input Reference consumer for explicit same-input recovery.

- Drive opt-in public OAuth client registration from a separate test consumer
  over verified loopback HTTPS using the original operator-provisioned token.
  Leave the native response and cleanup with the owning test.

- Drive a selected OAuth client metadata read from an original ordinary
  session in verified loopback HTTPS tests, without supplying management
  authority or adopting response cookies.

- Issue and poll public OAuth device requests from a separate test
  consumer. Leave poll timing and native response handling to the caller.

- Drive preview OAuth preauthentication and same-browser handoff at the
  selected preview origin. The trusted launch remains a separate step.

- Start service-provider SAML logout with the original browser and retry
  key. Preserve its cookies and leave the native response for the caller.

- Drive managed SCIM connection rotation, mapping updates, and deletion
  with the original administrator browser. Keep native retry semantics
  and leave credential-bearing responses unread.

- Drive a privacy export request with the original browser and retry key.
  Borrow the password only for the request and leave the response unread.

- Drive keyless self-session revocation with the original browser and
  stored synchronizer. Send the exact target session and version and
  return the native response unread.

- Drive privacy export cancellation with the original browser session and
  exact job version. Return the native response unread without treating
  cancellation as completed object erasure.

- Drive selected organization team and custom role creation, update and
  deletion with the original bearer. Preserve caller-owned retry keys,
  exact versions and unread native responses.

- Drive approved impersonation start and stop with the original browser
  jar that supports the native separate cookies. Preserve the parent and
  child synchronizers, caller-owned retries and unread native responses.

- Drive one managed SCIM connection dry-run over verified Reference HTTPS
  using the original browser session and request key. Return the native
  response unread and keep explicit retries caller-owned.

- Set or explicitly clear one browser session's active team over verified
  Reference HTTPS with the original cookie jar, synchronizer and request key.
  Preserve the native current-selection response unread and keep retries
  caller-owned.

- Add verified loopback clients for phone signup, password reset and
  replacement, verification recovery, and keyed SSO break-glass issuance.
  Preserve original request custody and caller-owned response handling.

- Verify a modern API key against the selected local HTTPS endpoint. Return
  the native response unread, without cookies or a replacement attempt.

- Drive a single named SCIM token withdrawal using the original browser
  session and stored synchronizer. Leave identical retries to the caller
  and return the native response unread.

- Drive a single own-team page from the original completed-MFA browser
  session, retaining the native team cursor and response without bearer
  fallback or automatic pagination.

- Drive discoverable passkey login without an identifier and verify the
  original resulting session. The session-get helper can use the configured
  Reference Host while retaining the verified local TLS endpoint and cookie.

- Set a first password over Reference HTTPS using the original OAuth browser,
  issued proof and request key. Keep retries caller-owned and return the
  native response unread.

- Drive the selected SSO credential rotation route with the original browser,
  request key and encrypted credential reference. Return native responses
  unread and leave any explicit retry with the caller.

- Drive browser SSO provider deletion admission without a request key. Keep
  the original browser and return the native pending receipt or error unread.

- Drive the private native OAuth session-access HTTPS flow with the original
  browser cookie, synchronizer and request keys. Return native responses
  unread, without fallback authentication or implicit retries.

- Set a first password over Reference HTTPS using one original keyed Email
  OTP request and one private delivered-code capture. Keep explicit retries
  caller-owned and return the native response unread.

- Consume a genuine committed fresh-password primary-email change using one
  original keyed OTP Send and one private delivered-code capture. Preserve
  browser custody and the unread confirmation response without retries,
  redirects, replacement cookies or renewed validity.

- Drive native phone self-removal with the original session, fresh proof and
  keyed request. Return the native response unread for caller assertions.

- Drive the native verified-phone OTP sign-in dialog over Reference HTTPS.
  Preserve the caller's original browser, keyed send, remember choice and
  unread response while borrowing one bounded private SMS capture.

- Add an identified single-factor passkey HTTPS signin driver using the native
  original preauth, keyed options and caller-supplied assertion for the exact
  challenge/RP. Preserve the browser jar and unread final response without
  authenticator implementation, retries, redirects or authentication fallback.

- Add a test-only verified-phone/password HTTPS login driver for the native
  target-bound preauth and phone signin routes. Preserve the caller's remember
  choice and original unread response without retries or authentication fallback.

- Add a separate native completed-MFA organization self-list consumer using
  only the original adopted ordinary cookie, explicit limit and unchanged
  opaque cursor. Preserve the unread server response and current server policy
  without bearer fallback, retries, redirects or automatic pagination.

- Drive the native target pre-auth, source transfer-generation and target
  consumption dialog with explicit verified local TLS endpoints. Keep source
  and target cookie custody separate, transfer the original proof transiently
  and return the native child-consumption response unread without retries.

- Consume an already-ready privacy export over verified Reference HTTPS with
  one original capability issuance and one original download. Keep the opaque
  capability transient, preserve the original cookie and unread native download
  response, and reject unacknowledged issuance without retries or redirects.

- Drive the native username rename, SCIM User Get and workload token exchange
  over verified Reference HTTPS with their original credentials and bindings.
  Return native responses unread, without redirects or automatic retries.

- Add a typed native organization member-list caller. Preserve the original
  bearer, optional page size, native user-ID cursor and unread response.
- Add a typed current-user team inventory caller with the original bearer,
  exact organization and unchanged native team cursor.

- Add a typed exact-ID organization reader using the original bearer.
  Keep the native organization and membership response unread and unchanged.

- Add a typed current-user organization list client preserving the original
  bearer, exact opaque cursor and unread native response for each page.

- Add typed helpers for reading and updating the saved locale through the
  original password session on Reference HTTPS. Preserve the native response
  and original command so callers can distinguish conflicts from exact replay.

- Read the selected linked account's safe provider metadata over Reference
  HTTPS using the original ordinary session; no provider credentials are read.

- Read the current user's linked-account inventory over verified Reference
  HTTPS after native sign-in, preserving the unread response or denial.

- Read one exact audit record or one bounded native investigation page over
  verified Reference HTTPS using the original ordinary session. Leave the
  permission-filtered response, denial and continuation in caller custody.

- Read and change one session's active organization using the original bearer
  over verified Reference HTTPS. Clearing is explicit; replies remain unread.

- Drive native passkey removal and explicit recovery requests using the
  original session and caller-produced fresh verification assertion.

- Read one organization-owned key or one page of key metadata over verified
  Reference HTTPS using the original caller's bearer and explicit organization.

- Drive native passkey rename phases using an adopted session,
  the configured relying-party origin and a verified local TLS listener.
  Leave assertion production and native response handling to the caller.

- Submit the selected TOTP step-up and recovery-code replacement requests
  using original session custody, without generating credentials or reading
  reveal-once responses.

- Read one native passkey inventory page over verified Reference HTTPS using
  an adopted session. Preserve the native keyset selection and unread response.

- Read the current user's MFA inventory over verified Reference HTTPS using
  an adopted session. Leave the native factor metadata and denial unread.

- Submit keyed native administrator ban and exact-version unban operations
  using the adopted ordinary administrator session and current synchronizer.
  Leave the response and any pending cascade in the caller's custody.

- Revoke a target's session set through the native administrator route with
  its original administrator session and synchronizer. Leave the confirmed
  count and session-only version unread, including on an intentional repeat.

- Revoke one explicit target session through the native administrator route
  using the adopted ordinary administrator cookie and current synchronizer.
  Leave the response unread and the server's admission and retry policy intact.

- Request one native administrator session page for an explicit subject using
  an adopted original session, without interpreting the response or expanding
  the server's authorization.

- Read the native session over verified Reference HTTPS using its adopted
  original cookie. Return the response unread, including any selected display
  enrichment, without changing browser cookies.

- Submit the native self-email removal command over verified Reference HTTPS
  using its original reauthentication proof, two address versions and request
  key. Return the native response unread; a pending receipt is not erasure.

- Read or list the authenticated user's email addresses over verified
  Reference HTTPS. Preserve native cursor and response ownership without
  sending an administrative selector or alternate credentials.

- Refresh an ordinary cookie session over verified Reference HTTPS with the
  original session fixture, current synchronizer and observed version. Leave
  both successor cookies and the commit outcome in the caller's custody.

- Set or clear the ordinary cookie session's device label over verified
  Reference HTTPS. For an explicit retry, preserve the original command
  input and key and use the current synchronizer. Responses remain unread.

- Sign out an ordinary native cookie session over verified Reference HTTPS
  with its original jar and synchronizer. Confirm the committed response and
  exact deletion cookie without replaying an uncertain POST.

- Submit keyed user anonymization through the existing verified loopback
  HTTPS route, using original administrator cookie/device and synchronizer
  custody. Read the original pending receipt on explicit key-only replay.

- Rotate a personal API key at the exact observed version over verified
  Reference HTTPS. Leave the reveal-once response unread.

- Update the exact observed version of a personal API key's metadata, including
  explicit permission removal, over verified Reference HTTPS.

- Page personal API-key metadata over verified Reference HTTPS using the
  original owner bearer and the server's opaque continuation cursor.

- Read personal API-key metadata and revoke the exact observed version over
  Reference HTTPS using the current owner bearer and original request key.

- Read the invited recipient's public inbox and submit the original native
  acceptance command with its privately captured invitation token.

- Drive existing-account magic-link sign-in over public HTTPS using the
  original browser flow and the link from a private Reference mailbox.
  Return the original native consume response unread.

- Preserve an optional password sign-in remember choice across preauth and
  sign-in. Omission keeps the native default and existing request shape.

- Read and page the native self-device inventory with an adopted ordinary
  HTTPS browser session, retaining the current-device indicator and optional
  inactive-device filter without borrowing the caller's cookie jar.

- Drive public organization member removal with both original exact versions
  and native keyless replay; return the original response unread.

- Read a private fixture's current email sign-in code or explicit absence
  with one mailbox scan. The public email OTP driver uses this check before
  sending and still waits for the actual delivery afterward.

- Drive public organization member admission with exact versions and a
  caller-owned request key; return the original native response.

- Drive public organization metadata updates at an exact version using the
  original request key and unconsumed native response.

- Drive public personal API-key issuance with an existing disposable session
  bearer. Keep the native reveal-once response unread for the test caller.

- Drive public organization creation with an existing disposable session bearer
  and original request key. Return the native response without using cookies.

- Drive real password verification and keyed replacement with the original
  authenticated browser and synchronizer. Return the native change response
  so consumers can assert commitment and predecessor revocation.

- Drive real email-confirmed password reset using the original fixture browser,
  private captured delivery, and exact request and completion commands. Return
  the untouched native response so consumers can assert commitment and revocation.

- Create a verified fixture user through the actual Reference HTTPS signup and
  captured email confirmation, without creating a session or returning credentials.

- Drive public email OTP sign-in using an isolated verified HTTPS browser,
  real private mailbox delivery and the original Send command. Return the
  untouched native response for regular cookie adoption.

- Drive public password sign-in in a verified loopback HTTPS fixture with the
  original cookie jar and no redirects. Return the original response for
  ordinary session adoption and keep the password out of diagnostics.

- Add reusable capture of a current verification email from a private Reference
  test mailbox. Match the exact recipient and HTTPS confirmation endpoint, and
  reject ambiguous delivery without exposing a credential.
- Add test-only adoption of a genuine ordinary HTTPS session response into an
  isolated, exact-origin cookie jar. Cover the public Reference signup,
  verification, sign-in, session read and logout journey with an external client.
