package i18n

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ResolveInput contains bounded caller-owned locale sources and the original
// typed error. Session is authenticated stored preference, Cookie is already
// integrity-checked by its transport owner; the resolver does not authenticate
// either. Default must be canonical and supported. Without a configured chain
// it needs this message; with a chain, the next configured translation may apply.
// Preference strings are at most 64 bytes; AcceptLanguage at most 4096 bytes.
type ResolveInput struct {
	Explicit       string
	Session        string
	Cookie         string
	AcceptLanguage string
	Default        string
	Error          error
}

func (ResolveInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("i18n.ResolveInput(redacted)"))
}

// LocalizedError retains the original causal chain and stable machine/message
// identities. Message is an unescaped public preview; Parts preserve the typed
// value boundaries for final transport escaping. Collections are caller-owned.
// Error/Format are diagnostic-safe and do not expose preview or parameter data.
// Do not mutate a result while consumers use it concurrently.
type LocalizedError struct {
	Cause          error
	Code           string
	MessageID      MessageID
	Parameters     []Parameter
	Locale         string
	Message        string
	Parts          []RenderPart
	CatalogVersion uint64
}

func (LocalizedError) Error() string   { return "identity.i18n: localized error" }
func (e LocalizedError) Unwrap() error { return e.Cause }
func (LocalizedError) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("i18n.LocalizedError(redacted)"))
}

// ResolutionError preserves both the original error and a typed failure reason.
// Error never calls either cause's Error method. No partial localized result is
// returned on failure; errors.Is/As can still inspect the original cause.
type ResolutionError struct {
	Cause  error
	Reason error
}

func (ResolutionError) Error() string     { return "identity.i18n: resolution failed" }
func (e ResolutionError) Unwrap() []error { return []error{e.Reason, e.Cause} }
func (ResolutionError) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("i18n.ResolutionError(redacted)"))
}

// UnknownErrorIdentityError means no registered typed owner with exact safe
// parameters was available. Error-string classification is never attempted.
type UnknownErrorIdentityError struct{}

func (UnknownErrorIdentityError) Error() string { return "identity.i18n: unknown typed error" }

// MatcherFailureError classifies a matcher panic, invalid result or callback
// error without exposing untrusted callback diagnostics. Cancellation/deadline
// errors are propagated separately after the bounded callback returns.
type MatcherFailureError struct{}

func (MatcherFailureError) Error() string { return "identity.i18n: matcher failure" }

// Resolver translates typed errors without changing their machine semantics.
type Resolver interface {
	Resolve(context.Context, ResolveInput) (LocalizedError, error)
}

// ResolverConfig binds an owning registry and catalog store. Matcher defaults
// to DefaultMatcher. Custom callbacks must be bounded, concurrent-safe and must
// not retain or mutate inputs after returning; no goroutine is used to hide an
// unbounded callback. Aliases follow MatchInput's sorted bounded declaration.
type ResolverConfig struct {
	Registry *ErrorRegistry
	Catalogs *CatalogStore
	Matcher  Matcher
	Aliases  []LocaleAlias
	// Fallbacks optionally fixes a 1..16 canonical supported fallback chain.
	// If absent, Resolve retains its original per-call Default behavior.
	Fallbacks []Locale
}

// DefaultResolver owns immutable composition; registry construction is sealed
// on successful admission. Concurrent Resolve calls and catalog updates are
// safe. Zero/nil is invalid. It owns no persistence, IO or goroutines.
type DefaultResolver struct {
	registry  *ErrorRegistry
	catalogs  *CatalogStore
	matcher   Matcher
	aliases   []LocaleAlias
	fallbacks []Locale
}

var _ Resolver = (*DefaultResolver)(nil)

// NewConfiguredResolver validates all registered schemas against present translations,
// requiring at least one translation per registered message, then atomically
// installs publication constraints and seals the registry. Failure does not
// seal an unsealed registry or change store constraints. Subsequent Replace
// cannot remove every admitted translation, change its schema, or remove an
// alias target. A configured fallback chain additionally pins each message's
// first available fallback translation and all fallback locales. Missing
// translations in other locales are permitted; changing pinned pairs requires
// constructing a new composition, not mutating the admitted contract.
func NewConfiguredResolver(config ResolverConfig) (*DefaultResolver, error) {
	if config.Registry == nil || config.Registry.state == nil || config.Catalogs == nil || len(config.Aliases) > 256 || len(config.Fallbacks) > 16 {
		return nil, RegistryConflictError{}
	}
	store, state := config.Catalogs, config.Registry.state
	// Lock order is store publication then registry construction; callbacks are
	// never invoked under either lock. Register/Seal never take the store lock.
	store.publishMu.Lock()
	defer store.publishMu.Unlock()
	state.mu.Lock()
	defer state.mu.Unlock()
	snapshot := store.snapshot.Load()
	if snapshot == nil {
		return nil, CatalogConflictError{}
	}
	aliases := slices.Clone(config.Aliases)
	if _, err := (DefaultMatcher{}).Match(MatchInput{Supported: snapshot.locales, Default: snapshot.locales[0], Aliases: aliases}); err != nil {
		return nil, err
	}
	admitted := make(map[MessageID][]ParameterSpec, len(store.admitted)+len(state.entries))
	for id, schema := range store.admitted {
		admitted[id] = schema
	}
	for _, entry := range state.entries {
		schema := orderedSchema(entry.schema)
		if previous, exists := admitted[entry.message]; exists && !slices.Equal(previous, schema) {
			return nil, RegistryConflictError{}
		}
		admitted[entry.message] = schema
	}
	required := make(map[Locale]bool, len(store.requiredLocales)+len(aliases))
	for locale := range store.requiredLocales {
		required[locale] = true
	}
	for _, alias := range aliases {
		required[alias.Locale] = true
	}
	fallbacks := slices.Clone(config.Fallbacks)
	translations := make(map[Locale]map[MessageID]bool, len(store.requiredTranslations))
	for locale, messages := range store.requiredTranslations {
		copy := make(map[MessageID]bool, len(messages))
		for id := range messages {
			copy[id] = true
		}
		translations[locale] = copy
	}
	for i, locale := range fallbacks {
		canonical, err := CanonicalLocale(string(locale))
		if err != nil || canonical != locale || snapshot.messages[locale] == nil || slices.Contains(fallbacks[:i], locale) {
			return nil, InvalidLocaleError{}
		}
		required[locale] = true
	}
	if len(fallbacks) > 0 {
		for _, entry := range state.entries {
			var selected Locale
			for _, locale := range fallbacks {
				if _, exists := snapshot.messages[locale][entry.message]; exists {
					selected = locale
					break
				}
			}
			if selected == "" {
				return nil, MissingMessageError{}
			}
			if translations[selected] == nil {
				translations[selected] = make(map[MessageID]bool)
			}
			translations[selected][entry.message] = true
		}
	}
	if !validAdmission(snapshot, admitted, required, translations) {
		return nil, CatalogConflictError{}
	}
	matcher := config.Matcher
	if matcher == nil {
		matcher = DefaultMatcher{}
	}
	store.admitted, store.requiredLocales = admitted, required
	store.requiredTranslations = translations
	state.sealed = true
	return &DefaultResolver{registry: &ErrorRegistry{state: state}, catalogs: store, matcher: matcher, aliases: aliases, fallbacks: fallbacks}, nil
}

func orderedSchema(schema []ParameterSpec) []ParameterSpec {
	ordered := slices.Clone(schema)
	slices.SortFunc(ordered, func(a, b ParameterSpec) int { return strings.Compare(a.Name, b.Name) })
	return ordered
}

func validAdmission(snapshot *catalogSnapshot, admitted map[MessageID][]ParameterSpec, required map[Locale]bool, translations map[Locale]map[MessageID]bool) bool {
	for locale, messages := range translations {
		for id := range messages {
			if _, exists := snapshot.messages[locale][id]; !exists {
				return false
			}
		}
	}
	for locale := range required {
		if snapshot.messages[locale] == nil {
			return false
		}
	}
	found := make(map[MessageID]bool, len(admitted))
	for _, messages := range snapshot.messages {
		for id, message := range messages {
			if schema, exists := admitted[id]; exists {
				if !slices.Equal(schema, orderedSchema(message.schema)) {
					return false
				}
				found[id] = true
			}
		}
	}
	return len(found) == len(admitted)
}

// Resolve validates all source syntax/bounds, captures one snapshot, then
// chooses explicit > stored > trusted cookie > header > configured default.
// Unsupported preferences fall through; region lookup and aliases are allowed.
// Header exclusions cannot override a higher-priority supported preference.
// A message's available translations form its supported set. Custom matchers
// receive copied inputs; a preference call includes progressive positive parents
// and *;q=0 to suppress fallback, and
// NoAcceptableLocaleError means try the next source. All other callback errors,
// panics or unavailable results fail closed without exposing their diagnostics.
func (r *DefaultResolver) Resolve(ctx context.Context, input ResolveInput) (LocalizedError, error) {
	fail := func(reason error) (LocalizedError, error) {
		return LocalizedError{}, ResolutionError{Cause: input.Error, Reason: reason}
	}
	if ctx == nil || r == nil || r.registry == nil || r.catalogs == nil || input.Error == nil {
		return fail(RegistryConflictError{})
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	sources, err := prepareLocaleSources(localeSources{
		explicit: input.Explicit, session: input.Session, cookie: input.Cookie,
		acceptLanguage: input.AcceptLanguage, defaultLocale: input.Default,
	}, r.aliases, r.fallbacks)
	if err != nil {
		return fail(err)
	}
	snapshot := r.catalogs.snapshot.Load()
	if snapshot == nil {
		return fail(CatalogConflictError{})
	}
	if err := validateLocaleHeader(snapshot, sources, r.aliases); err != nil {
		return fail(err)
	}
	code, id, safe, ok := r.registry.resolveRegistered(input.Error)
	if !ok {
		return fail(UnknownErrorIdentityError{})
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	selected, err := selectMessageLocale(ctx, snapshot, id, sources, r.matcher, r.aliases, r.fallbacks)
	if err != nil {
		return fail(err)
	}
	parameters := make([]Parameter, len(safe))
	for i, value := range safe {
		parameters[i] = Parameter(value)
	}
	rendered, err := renderSnapshot(ctx, snapshot, selected, id, parameters)
	if err != nil {
		return fail(err)
	}
	return LocalizedError{Cause: input.Error, Code: string(code), MessageID: id, Parameters: rendered.Parameters, Locale: string(selected), Message: rendered.Message, Parts: rendered.Parts, CatalogVersion: rendered.Version}, nil
}

type localeSources struct {
	explicit, session, cookie, acceptLanguage, defaultLocale string
}

type preparedLocaleSources struct {
	preferences []string
	header      []string
	fallback    Locale
}

func prepareLocaleSources(input localeSources, aliases []LocaleAlias, fallbacks []Locale) (preparedLocaleSources, error) {
	var sources preparedLocaleSources
	for _, raw := range []string{input.explicit, input.session, input.cookie} {
		if raw == "" {
			continue
		}
		// Configured exact aliases precede upstream canonical aliases, as
		// they do in DefaultMatcher. Keep the validated raw tag for lookup.
		aliased := false
		if basicRange(raw) && raw != "*" {
			for _, alias := range aliases {
				if alias.Alias == strings.ToLower(raw) {
					aliased = true
					break
				}
			}
		}
		if !aliased {
			if _, err := CanonicalLocale(raw); err != nil {
				return preparedLocaleSources{}, err
			}
		}
		sources.preferences = append(sources.preferences, raw)
	}
	fallback, err := CanonicalLocale(input.defaultLocale)
	if err != nil || string(fallback) != input.defaultLocale {
		return preparedLocaleSources{}, InvalidLocaleError{}
	}
	if len(fallbacks) > 0 && !slices.Contains(fallbacks, fallback) {
		return preparedLocaleSources{}, InvalidLocaleError{}
	}
	header, err := ParseAcceptLanguage(input.acceptLanguage)
	if err != nil {
		return preparedLocaleSources{}, err
	}
	sources.header, sources.fallback = header, fallback
	return sources, nil
}

func validateLocaleHeader(snapshot *catalogSnapshot, sources preparedLocaleSources, aliases []LocaleAlias) error {
	// Validate header semantics even when a preference wins, without allowing
	// a lower source's valid exclusions to change that preference's selection.
	if _, err := (DefaultMatcher{}).Match(MatchInput{Requested: sources.header, Supported: snapshot.locales, Default: sources.fallback, Aliases: aliases}); err != nil {
		if _, none := errors.AsType[NoAcceptableLocaleError](err); !none {
			return err
		}
	}
	return nil
}

func selectMessageLocale(ctx context.Context, snapshot *catalogSnapshot, id MessageID, sources preparedLocaleSources, matcher Matcher, aliases []LocaleAlias, fallbacks []Locale) (Locale, error) {
	fallback := sources.fallback
	supported := make([]Locale, 0, len(snapshot.locales))
	if len(fallbacks) > 0 {
		for _, locale := range append([]Locale{fallback}, fallbacks...) {
			if _, exists := snapshot.messages[locale][id]; exists && !slices.Contains(supported, locale) {
				supported = append(supported, locale)
			}
		}
		if len(supported) == 0 {
			return "", MissingMessageError{}
		}
		fallback = supported[0]
	}
	for _, locale := range snapshot.locales {
		if _, exists := snapshot.messages[locale][id]; exists && !slices.Contains(supported, locale) {
			supported = append(supported, locale)
		}
	}
	if _, exists := snapshot.messages[fallback][id]; !exists {
		return "", MissingMessageError{}
	}
	match := func(requested []string) (Locale, error) {
		// Requests are fully alias-resolved before progressive lookup. Do not
		// reapply an exact alias to a parent generated by that lookup.
		return boundedMatch(ctx, matcher, MatchInput{Requested: requested, Supported: supported, Default: fallback})
	}
	var selected Locale
	var err error
	for _, preference := range sources.preferences {
		selected, err = match(preferenceRequests(preference, aliases))
		if err == nil {
			break
		}
		if _, none := errors.AsType[NoAcceptableLocaleError](err); !none {
			return "", err
		}
	}
	if selected == "" {
		normalized := make([]string, len(sources.header))
		for i, request := range sources.header {
			tag, weight, weighted := strings.Cut(request, ";")
			normalized[i] = canonicalRequestTag(tag, aliases)
			if weighted {
				normalized[i] += ";" + weight
			}
		}
		selected, err = match(normalized)
		if err != nil {
			return "", err
		}
	}
	return selected, nil
}

// Explicitly allow canonical progressive parents alongside the no-fallback
// wildcard. Grandfathered tags must canonicalize as a whole before truncation:
// no-bok becomes nb, not a region whose parent is no.
func preferenceRequests(preference string, aliases []LocaleAlias) []string {
	var requested []string
	for tag := canonicalRequestTag(preference, aliases); tag != ""; tag = truncateRange(tag) {
		requested = append(requested, tag)
	}
	return append(requested, "*;q=0")
}

// Matcher's configured exact alias precedence applies to the original full
// range, not to synthetic parents. Header ranges may be structurally valid
// but absent from upstream registered tags; keep those bounded ranges intact.
func canonicalRequestTag(raw string, aliases []LocaleAlias) string {
	key := strings.ToLower(raw)
	for depth := 0; depth < len(aliases); depth++ {
		found := false
		for _, alias := range aliases {
			if alias.Alias == key {
				key, found = strings.ToLower(string(alias.Locale)), true
				break
			}
		}
		if !found {
			break
		}
	}
	if canonical, err := CanonicalLocale(key); err == nil {
		key = strings.ToLower(string(canonical))
	}
	return key
}

func boundedMatch(ctx context.Context, matcher Matcher, input MatchInput) (locale Locale, err error) {
	defer func() {
		if recover() != nil {
			locale, err = "", MatcherFailureError{}
		}
	}()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	supported := slices.Clone(input.Supported)
	input.Supported = slices.Clone(input.Supported)
	input.Requested = slices.Clone(input.Requested)
	input.Aliases = slices.Clone(input.Aliases)
	locale, err = matcher.Match(input)
	if canceled := ctx.Err(); canceled != nil {
		return "", canceled
	}
	if err != nil {
		if none, ok := errors.AsType[NoAcceptableLocaleError](err); ok {
			return "", none
		}
		return "", MatcherFailureError{}
	}
	if !slices.Contains(supported, locale) {
		return "", MatcherFailureError{}
	}
	return locale, nil
}
