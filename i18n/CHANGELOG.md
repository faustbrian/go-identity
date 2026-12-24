# Changelog

## Unreleased

- `ReadUserAnonymizePreferenceCompletion` wraps
  `ErrUserAnonymizeCompletionPending` while no acknowledgement is recorded,
  keeping `ErrPreferenceAnonymizationCheckpointAbsent` in the chain.

- Locale deletion now returns a recorded acknowledgement even when a hold
  was placed after it; a hold blocks only a first erasure.

- Locale anonymization now returns a recorded acknowledgement even when a
  hold was placed after it; a hold blocks only a first erasure.

- The PostgreSQL preference command checks the accepted session's
  acceptance window on the accepting service's clock and judges the session
  across clocks on database time, instead of revalidating the Get result on
  database time. Requires the session release with `GetResult.Validate`.

- Add the storage-neutral preference lifecycle contributor with exact typed export and erase-all binding through the existing native owners.

- Add the opt-in native M37 locale deletion consumer. Erase retained locale
  payloads in bounded original-generation transactions and retain one signed
  applied or proved-absence checkpoint without settling the identity.

- Resolve ordinary public catalog messages with the existing supported-locale
  precedence and bounded fallback chain, without fabricating a domain error.
  Keep exact typed parameters, one-snapshot rendering and exclusion denials;
  existing error identity and exact-locale rendering remain unchanged.

- Opt in to reading a saved language from an original OAuth session.
  Keep the original account authority and deadline, including for absence.

- Distinguish an acceptable requested locale from the configured default.
  Keep the existing matching response unchanged for callers that opt out.

- Opt in to saving a language with an original native OAuth session and
  its synchronizer. Keep the same linked provider, factor authority and
  admission deadline at Apply and commit, including recovery of prior writes.

- Opt into reading a saved language with a current native trusted-device
  password session. Reuse its original authority and deadline without
  changing preference writes or other session profiles.

- Opt in to durable language writes from an original completed password/TOTP
  session. Require its original confirmed factor at Apply and final commit
  without renewing proof, admission or session lifetime.

- Opt in to durable locale writes with an original single-factor magic-link
  session. Require its original verified email and synchronizer without
  renewing authentication, and retain the existing command and recovery model.

- Opt in to reading a saved locale with the original native magic-link
  session and current verified-email authority; no writer is selected.

- Opt in to durable locale writes using an identified UV passkey session.
  Fence the original RP, credential, session/CSRF and known-empty MFA generation
  through the native owners in the existing mutation and recovery engine.
  Password/OTP defaults remain unchanged; no new assertion or lifetime is issued.

- Opt in to durable locale writes using a native email or phone OTP session.
  Keep the original verified identifier and session deadline, and use the
  existing original-command receipt for replay and recovery.

- Let callers opt in to reading stored locale preferences with native OTP
  or passkey sessions through the read-only adapters. Preserve current
  disclosure checks and original session deadlines.

- Add a native read-only locale preference owner for verified-password and
  completed password/MFA sessions. Keep bearer custody request-scoped and the
  original authorization deadline through lookup, including explicit absence;
  the password-only preference writer and lifecycle APIs are unchanged.

- Let the identity owner read the original authenticated locale anonymization
  acknowledgement inside its existing PostgreSQL transaction without taking
  ownership of that transaction or emitting another acknowledgement.

- Opt into native PostgreSQL locale anonymization for an exact admitted
  generation. Erase retained locale payloads in bounded batches while keeping
  ordinary command history. The final mutation commits the sole signed locale
  acknowledgement; holds and partial work cannot acknowledge completion.

- Validate the PostgreSQL locale-preference deployment once and bind each
  request's original credentials to its own handle. Existing direct store
  construction and persisted preference behavior are unchanged.

- Reproduce the original locale journal fragment through the authenticated
  privacy-export worker lease without reading a newer locale as a fallback.

- Capture the locale journal's V1 position in the original native privacy
  Work. Preserve existing checkpoint bytes and reconstruct earlier locale
  fragments from their exact retained updates.

- Add an opt-in authenticated PostgreSQL locale-preference profile using the
  existing kernel Work/journal, native password session/CSRF and current policy.
  Require explicit exact-notice acceptance, canonical supported locales and CAS;
  retain historical same-command results, update checkpoints and lifecycle fences.
  Exact export/deletion acknowledgements and HTTP composition remain pending.

- Bind locale composition to the current public identity kernel contracts;
  locale precedence and stored preference semantics are unchanged.

- Align owned capability dependencies with the v2 issuer-scoped contracts.

- Add canonical catalog/resolver constructors, configured fallback chains and
  bounded preference policy with tenant/version/notice validation and explicit
  unknown-write outcomes. No fallback is persisted by reads or resolution.

- Add typed error-preserving locale resolution with explicit/session/cookie/
  header/default precedence, single-snapshot rendering, bounded custom matching
  and registry/schema admission that constrains later catalog publication.

- Add bounded canonical locale negotiation with weighted basic language ranges,
  exact aliases, progressive region/extension fallback and explicit exclusions.
  Matching does not persist preferences or render localized errors.

- Add construction/sealing for typed error-to-message registration with exact
  copied parameter schemas, bounded wrapper traversal and redacted fail-closed
  resolution. Values retain their declared final-output context without escaping;
  unknown errors are not classified by message text.

- Add immutable versioned catalogs with compatible translated schemas,
  bounded literal/value/plural/select rendering and atomic expected-version
  replacement. Results retain typed contexts and value boundaries; previews
  are not context-escaped transport output.
