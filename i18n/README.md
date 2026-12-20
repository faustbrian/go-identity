# Identity localization

Go 1.27 transport-neutral locale negotiation. This experimental module currently
implements matching, typed error registration, catalog rendering and original-error
resolution with locale precedence, configured fallbacks and preference policy.
The opt-in `i18n/postgres` package adds authenticated durable preferences,
native export/anonymization and the [M37 locale deletion consumer](deletion-preferences.md).
These finite profiles do not certify complete identity lifecycle settlement.

The storage-neutral [preference lifecycle port](preference-lifecycle.md) binds
typed export, anonymization and deletion commands to those existing owners.

```go
locale, err := (i18n.DefaultMatcher{}).Match(i18n.MatchInput{
    Requested: []string{"fi-FI", "en;q=0.8"},
    Supported: []i18n.Locale{"en", "fi"},
    Default: "en",
})
```

## API and adoption

- `CanonicalLocale` validates bounded strict BCP 47 tags against the pinned
  `golang.org/x/text/language` tables. It does not accept underscores or whitespace.
- `DefaultMatcher.Match` implements the `Matcher` interface. Inputs are immutable
  during a call; the matcher keeps no state and is safe for concurrent calls.
- `ParseAcceptLanguage` accepts a caller-extracted header, bounded to 4096 bytes
  and 32 basic ranges. It strips SP/HTAB separators, preserves ordering/weights,
  and returns no partial list on error. HTTP extraction remains transport-owned.
- `MatchInput` permits 32 requested entries (64 bytes each), 256 supported tags,
  and 256 sorted explicit aliases. Defaults and alias targets must be supported
  canonical tags; aliases must be acyclic. Configuration order is intentional.

Matching is exact progressive lookup, not linguistic similarity. Regional and
extension/private-use suffixes fall back by removing trailing subtags and their
singletons. Quality weights use integer thousandths; equal weights preserve
request order. Duplicate canonical requested ranges fail instead of guessing
conflicting weights. Explicit zero weights exclude prefix matches; a more
specific positive range can override a broader exclusion. Wildcards defer to
remaining concrete preferences; absent matches select the eligible default,
then the first eligible configured locale.
If all are excluded, `NoAcceptableLocaleError` is returned, never an excluded
locale. Unsupported preferences do not add catalog keys and must not be stored
as accepted; preference mutation must validate the supported resolved locale.

The matching algorithm is based on [RFC 4647 lookup](https://www.rfc-editor.org/rfc/rfc4647.html#section-3.4)
and [HTTP language preferences](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.4).
Extended wildcard ranges and malformed list elements are rejected. Empty list
elements are ignored, with a 31-comma bound even for empty elements, following
[HTTP recipient list parsing](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.2).
Tag structure and duplicate variants/singletons are checked before upstream
canonicalization; repeated private-use subtags remain valid. Full pinned official-fixture/interoperability,
coverage, mutation and release evidence remain pending.

## Security and privacy

Language input is personal data, not authentication or a demographic signal.
The pure matcher/resolver persists no preferences, cookies, headers, audit records
or telemetry. The separately selected native preference adapter stores locale
personal data and required mutation metadata as described below.
Errors and `MatchInput` formatting redact raw inputs. A canonical tag or a
match does not prove consent, tenant ownership or preference-write authority.
Consumers must not log raw preference/header input or use it as an unbounded
telemetry label. HTTP consent/cookie integrity and durable preference deletion
will retain their separate owners; matching alone cannot acknowledge either.

No rendered strings or escaping are provided by this matcher. Final delivery
and HTTP context owners must perform context-specific escaping exactly once.

## Typed error registration

Construct `NewErrorRegistry()`, register each domain-owned `ErrorIdentity` once
using `Register(identity, messageID, ParameterSchema)`, then call
`SealErrorRegistry(registry)` before `Resolve(error)`. Zero/nil registries and
unsealed resolution fail closed. Sealing is idempotent, shared across copies,
and irreversible; registration after sealing or duplicate ownership is an error.
At most 10000 identities can be registered. Registration is synchronized, but
the caller must not mutate a schema during its call; schemas are copied.

`LocalizableError` exposes only `ErrorIdentity()` and `SafeParameters()`. Registry
lookup never calls `Error()` or custom `As()` and never guesses identity from
text. Wrapped/joined errors are visited depth-first, left-to-right, bounded to
32 nodes. The first typed owner controls resolution; unknown/invalid typed
wrappers cannot bypass into an inner translation. Cycles, excessive wrapper
fan-out and callback panics fail closed without leaking diagnostics. Callback
implementations must themselves obey a bounded-work contract; the registry
does not start goroutines or claim it can cancel arbitrary caller code.

Schemas declare at most 32 uniquely named string/bool/int64/time scalars and
their final plain-text, URL, header, JSON or HTML contexts. Strings are UTF-8 and
at most 4096 bytes; only the selected scalar arm may be populated. List/float/
arbitrary-object values are rejected. Missing, extra, duplicate, wrong-kind or
wrong-context values return zero/false, never a partial translation. Returned
values are copied in schema order, not escaped or rendered. Empty string,
false and integer zero remain present values; time must be nonzero.

The owning package must register only public-safe values. Schema validation
does not detect secrets hidden in an otherwise valid string. `SafeParameter`
formatting is redacted even for public-safe personal data. Unknown errors
remain untranslated; the original typed error is neither altered nor replaced.
Registry resolution returns message identity and parameters, not a localized
error wrapper. The resolver below adds rendering and preserves the causal chain.

See the compiled `ExampleErrorRegistry_Resolve` for an external-package example.

## Catalog authoring and publication

### Ordinary public messages

`CatalogStore.ResolveMessage(ctx, MessageResolveInput)` selects and renders a
public message directly, without wrapping it in an error or registering a fake
machine identity. Pass its exact `MessageID`, typed `Parameters`, and the same
bounded locale sources used for error resolution. Selection is explicit
preference, authenticated session preference, trusted cookie, `Accept-Language`,
then the configured default. Unsupported preferences fall through; malformed
sources fail even when a higher-priority source would win. All-excluded locales,
missing messages and invalid parameters return typed errors and no partial text.

Only configured catalog locales containing that message can be selected.
`Default` must be a canonical configured locale. Optional `Fallbacks` declares
up to 16 distinct canonical configured locales, including `Default`; if Default
has no translation, the first available translation in that chain supplies the
fallback. With no chain, Default must have the message. This chain orders
fallbacks, not an allowlist for explicit preferences: use a catalog store with
only the deployment's allowed locales. Header exclusions still apply to implicit
fallbacks and cannot override a higher-priority supported preference.

Each call negotiates and renders from one immutable snapshot. The existing
`RenderedMessage` retains the raw typed parameters and output-context parts;
its `Message` is an unescaped preview, not trusted HTML. The final transport or
delivery renderer must escape for its actual output context exactly once.
Selection does not authenticate sources, persist a fallback, send a message or
change error semantics. `Render` remains exact-locale only. See the executable
`ExampleCatalogStore_ResolveMessage` for selection, fallback, denial and final
HTML text-node escaping.

### Catalog construction

`NewCatalogStore([]Catalog)` validates and freezes a snapshot of 1..256 canonical
locales, all with one positive version. Each locale has 1..10000 unique messages;
the whole snapshot permits at most 10000 messages and 8 MiB template source.
Templates are UTF-8, 1..8192 bytes and at most 256 compiled parts. Message IDs
have `MessageID` syntax; schemas have `ParameterSchema` bounds. Placeholder
sets, kinds and contexts for the same ID must agree across translations;
declaration order may differ. Every declared placeholder must be used.

The restricted Go-template action grammar is:

```text
{{value "name" "plain-text"}}
{{plural "count" "=0" "none" "one" "attempt" "other" "attempts"}}
{{select "mode" "fast" "Fast" "other" "Standard"}}
```

All arguments must be constant quoted strings. `value` requires an exact
declared name and context (`plain-text`, `url`, `header`, `json` or `html`).
`plural` requires int64, with exact canonical `=integer` choices and/or CLDR
`zero`, `one`, `two`, `few`, `many`, `other` categories. Exact choices precede
categories; cardinal categories use pinned upstream x/text rules, including
full-width signed integers without float conversion. `select` requires string
or bool (bool keys are `true`/`false`). Choices are literal text, not recursively
parsed templates. Each choice operation permits at most 16 unique keys and must
include `other`. This is a documented restricted language, not ICU MessageFormat
or unrestricted Go-template execution. Pipelines, dot/method/variable access,
control-flow nodes, template calls and associated/root-redefined templates are
unsupported; no template is executed. The standard-library parser produces
an AST that is compiled only into closed scalar operations.

`Render(ctx, locale, messageID, []Parameter)` performs exact lookup without
fallback and returns one snapshot's `RenderedMessage`. Missing pairs and invalid
parameters are classified errors; cancellation and empty/oversized output return
no partial result. Output is bounded to 8192 bytes. Strings remain unescaped,
integers use decimal, booleans use `true`/`false`, and times use UTC RFC3339Nano.
`Parts` retain literal/value boundaries and each value's declared context;
`Parameters` retain exact typed values. The `Message` string is an unescaped
preview, **not** safe HTML, a header, URL or serialized JSON. Final-output owners
must validate actual placement and escape per context exactly once; declaration
matching here does not infer final transport syntax or authorize unsafe placement.

`Replace(expectedVersion, completeCatalogs)` compiles before atomically publishing
a strictly greater version. Concurrent publishers at one expected version have
at most one winner. Failed compilation/CAS leaves the previous snapshot intact;
no automatic retry or merging occurs. `Locales()` returns a copied list and
version. Do not copy stores or mutate construction/render inputs during calls.
Readers see one complete old/new snapshot, never a mixed version. Removed locale
or message pairs become absent unless resolver admission constrains their removal.
See compiled `ExampleCatalogStore_Render` for adoption. Update catalogs with
unchanged schemas or an explicit coordinated registry/schema migration, advance
the version, and exercise every translation and final-output adapter before
publication. Formatting rendered results/parts/parameters redacts personal data.

## Typed error resolution

`NewConfiguredResolver(ResolverConfig{Registry: registry, Catalogs: catalogs})` admits
registered message/schema pairs and seals the registry on success. Every
registered message needs at least one translation; every present translation
must match its typed schema. A failed constructor leaves an unsealed registry
open. Admitted catalog updates must retain those schemas and at least one
translation per message; configured alias targets cannot be removed. This
shares the existing catalog publication lock, not a second update mechanism.

`Resolve(ctx, ResolveInput{Explicit: "fi-FI", Default: "en", Error: original})`
selects explicit preference, authenticated stored session preference, trusted
cookie, header, then default. Unsupported preferences fall through. Regional
preferences progressively match available translations; a higher supported
preference overrides lower header exclusions. All input syntax is validated,
even lower-priority sources. The default must be canonical and have this message;
absence fails rather than translating an unrelated message or guessing English.
Translation availability is evaluated from the same immutable snapshot used
to render, even if a callback publishes a replacement during selection.

Transport owners authenticate stored/cookie preferences and extract the header.
This API does not infer trust, persist fallback locales, inspect error strings,
call custom `As`, or replace the originating typed error. `LocalizedError`
retains `Cause`, stable `Code`, `MessageID`, original typed parameter values,
selected `Locale`, preview `Message`, typed `Parts`, and `CatalogVersion`.
`errors.Is`/`errors.As` follow its original causal chain. Diagnostic `Error()`
and formatting are constant/redacted; use the explicit `Message` field for
public rendering and final-owner escaping. Failures return no partial localized
result and a `ResolutionError` unwrapping both the classified reason and original
error, including cancellation. Unknown/malformed owners are never guessed.

An optional `Matcher` receives copied bounded inputs. It must be bounded,
concurrent-safe and honor `MatchInput` negotiation semantics, including zero
weights. Exact configured aliases resolve before upstream full-tag
canonicalization; progressive parents are then derived from that canonical
identity, never from raw grandfathered spellings or parent-only aliases.
Matcher inputs have aliases already resolved. Preference calls contain
positive progressive parents plus `*;q=0`
to suppress automatic fallback; `NoAcceptableLocaleError` advances to the next
source. Header/default calls preserve original weights on normalized ranges. The resolver
rejects unavailable output keys and redacts callback errors/panics; cancellation
is checked before/after calls. It cannot interrupt arbitrary caller code and
does not create a goroutine to conceal that limitation.

### Adapting an existing identity operation

The compiled `ExampleDefaultResolver_Resolve_identityValidation` in
[identity_consumer_test.go](identity_consumer_test.go) consumes the public
`identity.User.Validate` operation and its real `identity.InvalidInputError`.
An application-owned adapter registers `example.user.invalid` and the separate
`user.invalid` message ID for the exact known `user_id` failure. It keeps the
original error in `Unwrap`, so localization retains `errors.Is`/`errors.As` and
the original typed field; it never classifies by diagnostic text. The example's
machine identity is the application's explicit mapping, not a new kernel code.
Unadapted errors, matching diagnostic strings and unrecognized field values do
not acquire a translation or become public interpolation data.

The example passes competing locale-source inputs, selects Finnish through
regional lookup, and renders a deliberately bracketed safe
field label through `html/template` only at the final HTML text boundary. The
original typed parameter stays `<user ID>`; the final output contains
`&lt;user ID&gt;`, not double-escaped entities. This proves an external-package,
transport-neutral consumer path, not HTTP cookie authentication, durable
preference storage, lifecycle export/deletion or reference-server integration.
Transport/session owners must establish source trust before passing these inputs.

`NewCatalog(locale, messages)` validates/canonicalizes a locale and copies
bounded messages/schemas into an explicit initial version-1 catalog.
`NewResolver(catalogs, fallbacks, registry, preferences)` implements the specified
constructor and returns `Resolver`, also implementing `PreferenceResolver` for
explicit validated `GetPreference`/`SetPreference` and `LocalizationService`.
Construction performs no IO. The injected durable store is required, including
typed-nil rejection; there is no ignored or fabricated store argument.

Configured fallbacks are 1..16 unique canonical supported tags. Every registered
message needs at least one configured fallback translation. A call's `Default`
must belong to that chain; if its translation is absent, the first available
configured fallback is selected. Header exclusions remain effective, and chain
order controls excluded-default fallback before other supported translations.
`ResolverConfig.Fallbacks` adds the same behavior to shared-store composition;
when omitted, its original per-call default behavior remains unchanged. Admission
pins all fallback locales and each registered message's first initially available
fallback pair; publishing cannot silently remove those pairs. Change those
constraints by constructing a new coordinated composition. Templates may still
be replaced atomically under the existing immutable-schema constraints.

## Preference policy and privacy

`PreferenceKey` binds exact tenant and personal-data subject. Commands bind
canonical accepted locale, expected version (zero=create), positive accepted
notice version and a canonical stable `identity.CommandID`. `NewPreferencePolicy`
copies a fixed 1..256 supported-locale policy and requires a callback timeout
greater than zero and no more than 30 seconds. Canonical `NewResolver` composition
uses its catalog locales and a documented five-second timeout. Policy updates
and catalog migrations must explicitly reconcile stored preferences; reads and
resolution never store a negotiated fallback or raw header/cookie contents.

The policy validates structural inputs and exact returned tenant/subject/locale/
version/notice projections. It does **not** grant authorization, prove consent,
normalize canonical IDs, or substitute for lifecycle fencing. Its caller must
already hold authenticated authorized scope. The durable operation owner must
enforce canonical-ID and accepted-notice authority, optimistic/idempotent
transactions, deleted-subject tombstones and privacy generations. The reference
server must bind those real authorities before exposing preference methods.

`PreferenceStore` exposes exactly two methods. Reads return explicit
`PreferenceNotFoundError` for absence, never inferred defaults. Writes must
atomically persist command identity and its result; identical replays return
the original result and changed same-command input conflicts. The policy invokes
at most one bounded store operation. Panic, unclassified failure or invalid
write projection returns `PreferenceOutcomeUnknownError` with the original
command ID: reconcile that command, never mint a replacement ID or infer rollback
from cancellation. Explicit no-write conflict/denial remains classified. An exact
committed result is retained even when cancellation arrives late. Callback
diagnostics are not exposed. All preference projections format redacted.

Locale is personal data. The notice version must describe purpose and retention;
the durable adapter and reference profile own retention/deletion enforcement.
Session/HTTP caches and integrity-protected cookies are projections, not durable
authority. They expire/invalidate under their respective lifecycle consumers.
Exact-snapshot export and anonymization/deletion acknowledgements remain pending.

## Native durable preference profile

`i18n/postgres.NewPreferenceStore(primaryPool, config, credentials)` implements
the unchanged two-method `PreferenceStore`. Construct it for the current request
and discard it after use: credentials are borrowed bearer/CSRF custody, not shared
configuration. Formatting redacts the store/configuration/credentials and implicit
JSON/text serialization rejects them. The pool and configured policy, clock and
audit/lifecycle participants remain caller-owned; no goroutines are started.

The selected profile requires the real native stateful password session reader,
an exact human self-scope, current revision-matched `identity.i18n.get` or
`identity.i18n.set` policy and resource type `locale_preference`. Command admission
and receipt reads additionally require `identity.i18n.set` for that same current
`identity.user`; the kernel supplies its command-read/recovery attributes.
Every write also
requires the synchronizer token bound to that exact session. The default
constructor rejects anonymous, organization, MFA, passkey and other methods
rather than dropping their additional authority dimensions. HTTP still owns cookie/header
extraction, origin/channel enforcement and response escaping; this is not an
unauthenticated storage endpoint.

### Native email or phone OTP sessions

Use `i18n/postgres.NewOTPPreferenceStoreFactory(primaryPool, config)` to
select single-factor OTP explicitly, then call `ForSession(credentials)`
per request. `NewOTPPreferenceStore(primaryPool, config, credentials)`
binds a single request directly. Set `OTPPreferenceStoreConfig.Session`
to the native OTP profile matching the deployment's session repository,
validation policy, and issuer; use the corresponding CSRF key. Apply the
OTP-capable session history and the same preference schema before enabling
the writer.

The OTP store requires the originally verified identifier to remain current
and rechecks the exact session, synchronizer, and policy for writes. Email
and phone OTP use the same preference CAS, notice, audit, and recovery
contract below. Password and other session methods are not accepted by
this factory; the default factory and the separate read-only adapters
retain their existing profiles.

### Native identified UV passkey sessions

Use `i18n/postgres.NewPasskeyPreferenceStoreFactory(primaryPool, config)` and
bind each request with `ForSession(credentials)`, or use
`NewPasskeyPreferenceStore(primaryPool, config, credentials)` directly.
`PasskeyPreferenceStoreConfig.Session` is the native
`session/postgres.PasskeySessionServiceConfig`; its borrowed `Authority` must
be the owned passkey PostgreSQL authority against the same primary database.
Select the original trusted RP namespace, session validation profile and CSRF
key. Install kernel/session, passkey/RP, MFA and preference histories first.

This profile accepts only an identified UV passkey session with its original
known-empty MFA generation. Apply and final checks retain directory, active
credential, current user policy, complete original session/CSRF, RP/mapping and
known-empty factor fences in the existing protected Work. Locale updates do not
require a new assertion, issue cookies, extend session lifetime, renew authority
or change authentication evidence. Missing or withdrawn authority denies both
new writes and historical retries; no password, OTP, MFA or organization fallback
exists. Original notice, CAS, privacy, audit, checkpoint and command recovery
semantics are shared. The default and OTP writers and read-only adapters retain
their existing selections. This native adapter does not compose HTTP endpoints.

### Durable magic-link locale preference

Select `i18n/postgres.NewMagicLinkPreferenceStoreFactory` with the native
single-factor magic-link profile and the existing preference configuration.
Apply the selected magic-link session and preference histories. Bind each
request with `ForSession`, using the original cookie credential and stored
synchronizer. The native writer checks the exact verified email, current
policy and original session deadline in the existing protected command; it
does not issue or renew a session. Notice, compare-and-set, audit and recovery
retain the original preference contract. This opt-in does not mount HTTP.

### Read-only magic-link locale selection

Compose `i18n/postgres.NewMagicLinkPreferenceReader(primaryPool, config)` with
the native magic-link session configuration and current locale-read policy.
`Read` borrows the original cookie credential for the exact tenant and subject.
It checks current verified-email authority and the original issued session
window, not the historical link's expiry. No saved locale returns not-found,
not a persisted fallback. No writer or HTTP route is enabled.

### Durable password/TOTP locale preference

Select `i18n/postgres.NewPasswordMFAPreferenceStoreFactory` with the original
completed password/TOTP browser-session profile and the existing preference
configuration. Install the selected session/password/MFA and preference
histories. Bind each request with `ForSession` using the original cookie and
synchronizer. The native writer checks the original confirmed factor and
generation as well as password, directory, policy and session authority in
Apply and final checks. Updates and replay do not consume a factor attempt,
renew authority, or select password-only, recovery-code or other sessions.
This opt-in does not mount HTTP.

### Read-only password/MFA locale selection

`i18n/postgres.NewPasswordMFAPreferenceReader(primaryPool, config)` selects the
native verified-password and completed password/MFA owners from the same exact
password profile. Its only operation is
`Read(ctx, bearer, PreferenceKey) (Preference, error)`: pass the current request's
bearer without retaining it in deployment configuration. It does not implement
`PreferenceStore`, accept CSRF, mutate preferences, acknowledge lifecycle work,
or change the password-only writer's accepted sessions.

Configure `Session`, `Authorization`, `Clock`, a positive `PolicyVersion`, and
`MaximumDuration` between 1ms and 5s. Install the selected session/password/MFA
histories and preference schema before enabling reads. Each invocation checks
native current session and factor authority, exact tenant/subject scope and the
revision-matched `identity.i18n.get` policy before the existing primary lookup.
The original session observation's exclusive deadline must still hold when
returning a preference or its explicit `PreferenceNotFoundError`; no absence,
cached locale, or lower-priority source becomes authentication authority.
The reader validates canonical positive stored projections without negotiating
or persisting a fallback. Trusted-device, passkey, organization and other
profiles remain unselected; failed MFA authority never falls back to password.

### Preference mutation and recovery

Configure `Supported` and `CurrentNoticeVersion` explicitly. A user must submit
that positive notice version for each new mutation after actually agreeing
to the presented notice; omission, an older version, a session, or a presented
token never supplies acceptance. This records explicit authenticated acceptance
for this locale operation, not general consent or legal evidence. Changing notice
or supported-locale policy requires separate reconciliation; it is not inferred
from stored preferences. The notice must describe purpose and retention.

Install the existing kernel, session/CSRF, authorization, audit and lifecycle
schemas first. Allocate `PreferenceMigrationSource.Version` in the composition's
single existing migration history and apply it **before enabling** this profile.
Its new `identity_i18n` tables do not scan/backfill or alter existing user data.
The new foreign key briefly locks the user table; a five-second lock timeout
fails the migration instead of waiting indefinitely. Reverting code leaves the
schema and data intact; no destructive down migration or automatic pruning exists.

Writes use only the existing coordinator's reservation, journal, Work and commit.
The native participant checks the original directory, user, policy,
session/family and CSRF authority, plus the profile-specific password
credential or OTP verified identifier. It performs expected-version
CAS, and rechecks before commit. Its locale update, required audit/lifecycle,
checkpoint and original command result commit together. `ExpectedVersion == 0`
is create-only. Canonical unsupported locales are rejected rather than negotiated
and persisted. Reads return explicit absence and never store a fallback.

Keep the same command ID and **all** original input on retry. Exact successful
replay returns its historical locale/version/notice even after newer updates;
altered intent or scope conflicts. A lost commit acknowledgement is unknown and
is reconciled through that same kernel command, not a new identity or a guessed
current preference. Replayed results still require current session/policy access.
There is no automatic retry or regenerated authority.

The `identity/i18n` contributor retains per-subject generation, privacy epoch,
closed fence and monotonic preference-update checkpoint. Each committed update
retains its command/fingerprint/generation and original projection for exact replay.
These are committed effect records, not a second pending-command journal.
The closed fence prevents reads, new writes and historical result disclosure.
Locale payloads and retained results remain personal data: exact export and
anonymization/deletion must erase both under the existing lifecycle cascade and
coordinate kernel retry retention. For a selected native export graph,
`postgres.NewPreferenceExportCutContributor` registers the `identity/i18n`
subject journal. It borrows the exact locked subject from the privacy Work;
registration alone cannot read locale data or run an export. V1 position 1
is the empty journal; later positions are the committed local checkpoint plus
one, with no rewrite of existing history. The primary export worker can
reproduce the selected fragment through `ReadJournal` while its lease is
current. The contributor uses the exact retained update or fails, never the
current locale. The destructive cascade remains pending.

An exact **committed** retry is historical disclosure, not another acceptance or
write. The native store reads the kernel's immutable original scope/receipt and
compares every original `PreferenceCommand` field against the committed update.
Current authentication, CSRF, self-scope, policy and lifecycle fences still apply;
an authorized new session or policy/notice/catalog revision does not replace the
original result. Changed intent conflicts. A live original reservation remains
unknown and cannot be replaced or executed under a retry's new admission. Only
the kernel's existing recovery owner can reconcile it. Its generic observation
deliberately hides original native input, so an indistinguishable changed live
body/session also remains unknown; once committed, the exact original fields
authoritatively distinguish replay from conflicting intent.

For public resolution, pass this request-scoped store to `NewResolver`, obtain
the authenticated preference through `PreferenceResolver.GetPreference`, and pass
its locale as `ResolveInput.Session`. Explicit preference still takes precedence;
cookie/header/default selection does not silently update durable state.
The resolver's separately configured `PreferencePolicy` remains a fixed catalog
policy: rebuilding it without an old locale still rejects that locale before
calling its store. Use the native store for historical command results; catalog
changes require their own documented preference reconciliation, not silent
changes to accepted/resolved locales.

## FAQ and updates

Why no default English? Composition must explicitly choose a supported default.
The reference profile uses `en` and `fi`, with `en` default; this library does not
silently impose reference-server configuration on every consumer.

Why reject duplicate ranges? Their conflicting weights have ambiguous precedence;
the strict profile rejects ambiguity without changing machine error semantics.

How are alias tables updated? Upgrade the pinned upstream dependency with
canonicalization regressions and adoption review. Custom aliases are explicit
immutable input; they do not change upstream data or persisted accepted tags.
See [CHANGELOG.md](CHANGELOG.md) for release notes.
