# Changelog

## Unreleased

- Guest sign-in, upgrade and deletion never claim a result they did not
  deliver. After operation middleware commits the response early (an
  explicit flush still commits, so its writer's flush error propagates),
  a later fresh result has its cookie and synchronizer withdrawn and its
  body demoted to `unavailable`, with `commitOutcome` kept. The owner's
  hook only demotes the body, so an issued guest session holds a token
  nobody received; it is unusable and expires on its own.

- Fix: guest sign-in and upgrade delivery judge the database-stamped
  session and its cookie at `Session.DeadlineInstant`, so a session stamped
  up to `identity.MaximumStampLead` ahead of this host is delivered instead
  of failing with 503. Requires the session release with
  `Session.LifetimeAcross`.

- Explicitly select name-only `keep_source` upgrade admission with
  `NewUpgradeHandlerWithDisplayNameTransfer` or its upgrade-only canonical
  feature. Closed wire metadata mirrors the selected decision. The default
  handler/feature remain KeepTarget-only; native owners retain all authority.

- Accept bounded explicit target-preserving collision plans for display name,
  email, phone and username during the existing opt-in password upgrade.
  Duplicate/unsupported decisions deny before native reads; no credentials or
  resources transfer. Publish the exact closed wire schema.

- Add explicit `NewFeatureWithSigninCaptcha` selection for the existing
  anonymous signin route and configured native owner. The selected closed
  JSON/OpenAPI requires a bounded write-only provider response with borrowed
  byte cleanup and no ordinary fallback. Original browser custody, shared
  rates, keyed recovery and cookie/session delivery remain unchanged; ordinary
  signin, deletion and upgrade do not select CAPTCHA.

- Use authentication v3 original target-proof lookup for selected anonymous
  upgrade. Stable v2 bearer custody, opt-in routes and wire input, original
  authority deadlines, proof failure mapping and recovery remain unchanged.

- Preserve native upgrade's exact original delivery deadline through final
  response commitment. All optional, implicit and informational writer paths
  retain the same owned-cookie, synchronizer and cache policy.

- Add explicitly selected cookie-only anonymous signin, self-deletion and
  existing-password upgrade handlers with closed JSON/OpenAPI, shared native
  admission, required Idempotency-Key and original signed browser custody.
  Both guest and permanent synchronizers are required for upgrade. Native
  owners retain all proof, transaction, replay and lifecycle authority. Only
  fresh acknowledged commits deliver credentials; historical replies contain
  metadata only. Resource transfer and other upgrade factors are unsupported.
