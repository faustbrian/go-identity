package oauth

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// QueryCallback is a parsed query success or provider denial, never authenticated
// state, an exchange reservation or identity proof. Copies share terminal secret
// destruction. Its zero value has neither variant. Destroy after bounded native
// processing, including denial and failure; parsing assigns no expiry or TTL.
type QueryCallback struct {
	input            identity.OAuthCallbackInput
	denial           func() *queryDeniedState
	token            func() *queryDeniedState
	idToken          func() *queryDeniedState
	profile          ProviderProfile
	success          bool
	oauth2           *OAuth2UserInfoDetails
	tokenPolicy      OAuth2TokenPolicy
	receivedRedirect string
	protocol         queryCallbackProtocol
}

// Callback is the selected callback contract. It is an alias, not a second
// custody owner. ParseQueryCallback never accepts hybrid or form-post
// responses; ParseFormPostCallback accepts only form-post ones.
type Callback = QueryCallback

// queryDeniedState owns only denial lookup state; it cannot mint callback/code
// custody or confer native authority. mu owns value and busy.
type queryDeniedState struct {
	mu    sync.Mutex
	value []byte
	busy  bool
}

type queryCallbackProtocol uint8

const (
	queryCallbackOIDC queryCallbackProtocol = iota
	queryCallbackDistinctOAuth2
	queryCallbackSharedOAuth2
	queryCallbackFormPost
)

// ParseQueryCallback parses a raw URL query (without '?') under the exact trusted
// transaction-bound ProviderProfile. Profile, issuer and version must come from
// the native transaction/configuration, never callback-selected data. A caller
// may use bounded raw state to locate that transaction, but must authenticate all
// native bindings, lifetime and one-use admission before exchange or mutation.
// No provider I/O, SQL, state authentication or reservation occurs here.
//
// The selected profile requires code/query/S256, nonce/state32 and RFC9207 iss on
// both success and denial. Exactly one nonempty code or error is required. All
// decoded duplicate names and cross-variant token/JARM responses are rejected.
// RFC6749 section4.1.2 extensions are ignored only after bounded form/UTF-8
// validation. Provider error text/URI/code are validated then deliberately
// discarded: Denied distinguishes refusal without disclosing arbitrary text.
//
// Before decoding, raw input is limited to 3*MaxCodeBytes+16KiB, 32 members,
// 64 decoded bytes per name and bounded encoded values. Decoded limits are the
// profile code limit, 43-byte state, 2048-byte issuer/URI, 256-byte error,
// 1024-byte description and 4096-byte ignored extension. Limits reject, never
// truncate. Nil/malformed profiles/contexts deny; cancellation is Unavailable.
func ParseQueryCallback(ctx context.Context, rawQuery string, profile ProviderProfile) (QueryCallback, error) {
	return parseQueryCallback(ctx, rawQuery, profile, nil, "", queryCallbackOIDC, "")
}

// ParseFormPostCallback parses an OAuth 2.0 Form Post Response Mode body, the
// raw application/x-www-form-urlencoded bytes as a string, under the exact
// trusted transaction-bound form_post ProviderProfile. The same bounded form
// decoding, duplicate refusal and exact RFC 9207 issuer comparison as
// ParseQueryCallback apply. Exactly one closed variant is accepted: success
// carries code, id_token, state and iss; error carries error, state and iss
// and permits error_description and error_uri. Cross-variant members are
// refused; other members, such as Apple's first-login user, are bounded and
// discarded, never trusted. The ID token stays unverified custody for
// VerifyFormPostIDToken after native state reservation. Content-Type and the
// HTTP method are transport checks. No IO, authentication or reservation
// happens here.
//
// A profile with ResponseIssuerUnadvertised, for a provider whose metadata
// does not advertise RFC 9207, also accepts either variant without iss. A
// present iss must still match exactly, and a success's front-channel ID
// token must then prove the issuer before its code is exchanged.
func ParseFormPostCallback(ctx context.Context, body string, profile ProviderProfile) (QueryCallback, error) {
	return parseQueryCallback(ctx, body, profile, nil, "", queryCallbackFormPost, "")
}

// ParseSharedOAuth2QueryCallback selects a nonce-free OAuth2 code/query/S256
// transport with RFC9207 issuer identification on both success and denial.
// receivedRedirect must be the exact trusted transport route without a query,
// and profile must come from the native transaction/configuration, never from
// callback-selected issuer, Host or redirect data. The selected profile requires
// same-issuer-origin HTTPS authorization/token endpoints, an explicit
// client_secret_post or client_secret_basic selection,
// no openid scope or signing algorithms, and the existing OAuth2 query bounds.
//
// The same bounded form parser, exact decoded issuer comparison and shared
// secret destruction as ParseQueryCallback apply. This retains only root
// code/state custody or denial lookup state: it authenticates/reserves nothing,
// performs no IO and grants no exchange, identity or policy authority. No
// OAuth2Details or token policy is selected, so existing distinct-route social
// callback requests cannot accept this result. A SharedOAuth2UserInfoProvider
// checks the exact originating profile before exchange. Native enterprise
// composition must independently bind and reserve the transaction first.
func ParseSharedOAuth2QueryCallback(ctx context.Context, rawQuery, receivedRedirect string, profile ProviderProfile) (QueryCallback, error) {
	return parseQueryCallback(ctx, rawQuery, profile, nil, receivedRedirect, queryCallbackSharedOAuth2, "")
}

// ParseOAuth2QueryCallback selects RFC9700 distinct-redirect mix-up defense.
// receivedRedirect is the exact trusted transport route (without query), not
// callback-selected Host, issuer, state or redirect data. Registry construction
// must establish its uniqueness across configured providers. Shared redirects
// and unexpected iss responses are not this profile. Existing OIDC parsing is
// unchanged and continues requiring RFC9207 issuer identification.
func ParseOAuth2QueryCallback(ctx context.Context, rawQuery, receivedRedirect string, profile OAuth2UserInfoProfile) (QueryCallback, error) {
	return ParseOAuth2QueryCallbackWithPolicy(ctx, rawQuery, receivedRedirect, profile, "")
}

// ParseOAuth2QueryCallbackWithPolicy binds the explicit complete token/resource
// policy to the same distinct-route callback custody. The policy and profile
// come from trusted native configuration, never from callback parameters.
// Discord also requires its exact RFC9207 issuer on success and denial; the
// original distinct-route policies continue to reject an issuer parameter.
func ParseOAuth2QueryCallbackWithPolicy(ctx context.Context, rawQuery, receivedRedirect string, profile OAuth2UserInfoProfile, policy OAuth2TokenPolicy) (QueryCallback, error) {
	if profile.ValidateForTokenPolicy(policy) != nil || receivedRedirect != profile.Profile.RedirectURI {
		return QueryCallback{}, failure(InvalidInput, ctx)
	}
	details := profile.Details
	out, err := parseQueryCallback(ctx, rawQuery, profile.Profile, &details, receivedRedirect, queryCallbackDistinctOAuth2, policy)
	if err == nil {
		out.tokenPolicy = policy
	}
	return out, err
}

// OAuth2TokenPolicy returns the parsed immutable selection, not proof or native
// admission. It must match the native authenticated transaction/configuration.
func (q QueryCallback) OAuth2TokenPolicy() OAuth2TokenPolicy { return q.tokenPolicy }

// OAuth2Details returns immutable protocol facts, never proof or credentials.
func (q QueryCallback) OAuth2Details() (OAuth2UserInfoDetails, bool) {
	if q.oauth2 == nil {
		return OAuth2UserInfoDetails{}, false
	}
	return *q.oauth2, true
}

func parseQueryCallback(ctx context.Context, rawQuery string, profile ProviderProfile, details *OAuth2UserInfoDetails, receivedRedirect string, protocol queryCallbackProtocol, policy OAuth2TokenPolicy) (QueryCallback, error) {
	profileValid := false
	switch protocol {
	case queryCallbackOIDC:
		profileValid = details == nil && queryProfileValid(profile)
	case queryCallbackDistinctOAuth2:
		profileValid = details != nil && oauth2QueryProfileValid(profile) && receivedRedirect == profile.RedirectURI
	case queryCallbackSharedOAuth2:
		profileValid = details == nil && sharedOAuth2QueryProfileValid(profile) && receivedRedirect == profile.RedirectURI
	case queryCallbackFormPost:
		profileValid = details == nil && formPostProfileValid(profile)
	}
	if ctx == nil || !profileValid {
		return QueryCallback{}, failure(InvalidInput, ctx)
	}
	if ctx.Err() != nil {
		return QueryCallback{}, failure(Unavailable, ctx)
	}
	profile = queryProfileSnapshot(profile)
	limit := 3*profile.MaxCodeBytes + 16*1024
	if protocol == queryCallbackFormPost {
		limit += profile.MaxTokenBytes
	}
	if len(rawQuery) == 0 || len(rawQuery) > limit || rawQuery[0] == '?' || strings.ContainsAny(rawQuery, "#") || strings.Count(rawQuery, "&") >= 32 {
		return QueryCallback{}, failure(InvalidInput, ctx)
	}
	// Count and size checks precede Split/decoding; at most 32 bounded entries
	// reach allocation. Decode names first so encoded aliases cannot evade checks.
	seen := make(map[string]bool, 32)
	values := make(map[string][]byte, 6)
	defer func() {
		for _, value := range values {
			clear(value)
		}
	}()
	for _, member := range strings.Split(rawQuery, "&") {
		nameRaw, valueRaw, _ := strings.Cut(member, "=")
		name, ok := queryDecode(nameRaw, 64)
		if !ok || !queryName(name) {
			clear(name)
			return QueryCallback{}, failure(InvalidInput, ctx)
		}
		key := string(name)
		clear(name)
		if seen[key] {
			return QueryCallback{}, failure(InvalidInput, ctx)
		}
		seen[key] = true
		limit := 4096
		switch key {
		case "code":
			limit = profile.MaxCodeBytes
		case "state":
			limit = 43
		case "iss", "error_uri":
			limit = 2048
		case "error":
			limit = 256
		case "error_description":
			limit = 1024
		case "id_token":
			if protocol != queryCallbackFormPost {
				return QueryCallback{}, failure(InvalidInput, ctx)
			}
			limit = profile.MaxTokenBytes
		case "access_token", "token_type", "expires_in", "response":
			return QueryCallback{}, failure(InvalidInput, ctx)
		}
		value, ok := queryDecode(valueRaw, limit)
		if !ok {
			return QueryCallback{}, failure(InvalidInput, ctx)
		}
		switch key {
		case "code", "state", "iss", "error", "error_description", "error_uri", "id_token":
			values[key] = value
		default:
			clear(value)
		}
	}
	// RFC9207 section2.4 requires exact decoded string comparison, including
	// error responses. The issuer is not normalized or used to select a provider.
	issuerInvalid := string(values["iss"]) != profile.Issuer
	if protocol == queryCallbackDistinctOAuth2 && policy != OAuth2DiscordOAuthAppPolicy {
		issuerInvalid = seen["iss"]
	}
	// A form_post provider whose metadata does not advertise RFC 9207 may
	// omit iss. A present iss must still match exactly; an absent one is
	// safe only because a success's front-channel ID token must prove the
	// issuer before exchange, and a denial issues nothing.
	if protocol == queryCallbackFormPost && profile.ResponseIssuerUnadvertised && !seen["iss"] {
		issuerInvalid = false
	}
	if issuerInvalid || !canonical32(string(values["state"])) || seen["code"] == seen["error"] {
		return QueryCallback{}, failure(InvalidInput, ctx)
	}
	cancellationCheckpoint(ctx, checkpointCallbackParse)
	if ctx.Err() != nil {
		return QueryCallback{}, failure(Unavailable, ctx)
	}
	// A form-post success carries exactly the front-channel ID token beside its
	// code; a form-post error, like every query response, carries none.
	if protocol == queryCallbackFormPost && seen["id_token"] != seen["code"] {
		return QueryCallback{}, failure(InvalidInput, ctx)
	}
	if seen["code"] {
		if seen["error_description"] || seen["error_uri"] {
			return QueryCallback{}, failure(InvalidInput, ctx)
		}
		input, err := identity.NewOAuthCallbackInput(values["code"], string(values["state"]), identity.OAuthCallbackLimits{MaxCodeBytes: profile.MaxCodeBytes, StateBytes: 32})
		if err != nil {
			return QueryCallback{}, failure(InvalidInput, ctx)
		}
		out := QueryCallback{input: input, profile: profile, success: true, oauth2: details, receivedRedirect: receivedRedirect, protocol: protocol}
		if protocol == queryCallbackFormPost {
			if !compactJWT(values["id_token"]) {
				input.Destroy()
				return QueryCallback{}, failure(InvalidInput, ctx)
			}
			token := make([]byte, len(values["id_token"]))
			copy(token, values["id_token"])
			owner := &queryDeniedState{value: token}
			out.idToken = func() *queryDeniedState { return owner }
		}
		return out, nil
	}
	if !queryErrorText(values["error"]) || seen["error_description"] && !queryErrorText(values["error_description"]) || seen["error_uri"] && !queryErrorURI(values["error_uri"]) {
		return QueryCallback{}, failure(InvalidInput, ctx)
	}
	state := make([]byte, len(values["state"]))
	copy(state, values["state"])
	owner := &queryDeniedState{value: state}
	return QueryCallback{denial: func() *queryDeniedState { return owner }, profile: profile, oauth2: details, receivedRedirect: receivedRedirect, protocol: protocol}, nil
}

// compactJWT accepts only three non-empty unpadded base64url segments; it
// proves nothing about the token.
func compactJWT(token []byte) bool {
	segments := 1
	run := 0
	for _, b := range token {
		switch {
		case b == '.':
			if run == 0 {
				return false
			}
			segments, run = segments+1, 0
		case b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_':
			run++
		default:
			return false
		}
	}
	return segments == 3 && run > 0
}

func (q QueryCallback) validProfile() bool {
	if q.protocol == queryCallbackFormPost {
		return formPostProfileValid(q.profile)
	}
	if q.oauth2 == nil {
		return queryProfileValid(q.profile)
	}
	return q.receivedRedirect == q.profile.RedirectURI && (OAuth2UserInfoProfile{q.profile, *q.oauth2}).ValidateForTokenPolicy(q.tokenPolicy) == nil
}

func queryProfileSnapshot(profile ProviderProfile) ProviderProfile {
	profile.Scopes = slices.Clone(profile.Scopes)
	profile.Algorithms = slices.Clone(profile.Algorithms)
	return profile
}

// ValidateQueryCallback checks the complete supported code/query/S256 profile
// without parsing input, allocating secret custody or performing IO. Transport
// constructors use it to reject unsupported configuration before serving. It
// does not authenticate the provider, a stored transaction or callback state.
// Invalid configuration returns a redacted InvalidInput error.
func (p ProviderProfile) ValidateQueryCallback() error {
	if !queryProfileValid(p) {
		return failure(InvalidInput, nil)
	}
	return nil
}

func queryProfileValid(p ProviderProfile) bool {
	return p.ResponseMode == "query" && !p.ResponseIssuerUnadvertised && oidcProfileValid(p)
}

// formPostProfileValid is the generic OIDC code/S256 profile delivered by the
// OAuth 2.0 Form Post Response Mode. The Google Accounts profile is query-only.
func formPostProfileValid(p ProviderProfile) bool {
	if p.ResponseMode != "form_post" || p.GoogleAccounts {
		return false
	}
	p.ResponseMode = "query"
	return oidcProfileValid(p)
}

// ValidateFormPostCallback checks the complete supported code/form_post/S256
// profile without parsing input or performing IO, as ValidateQueryCallback
// does for the query profile.
func (p ProviderProfile) ValidateFormPostCallback() error {
	if !formPostProfileValid(p) {
		return failure(InvalidInput, nil)
	}
	return nil
}

func oidcProfileValid(p ProviderProfile) bool {
	if p.GoogleAccounts && p.Issuer != googleAccountsIssuer || !validLogout(p.EndSessionEndpoint, p.PostLogoutRedirectURIs) {
		return false
	}
	if !identifier(p.ID) || p.Version == 0 || !httpsURL(p.Issuer) || !httpsURL(p.AuthorizationEndpoint) || !httpsURL(p.TokenEndpoint) || !httpsURL(p.RedirectURI) || !visible(p.ClientID, 1, 1024) || !p.ClientAuthentication.valid() || !validScopes(p.Scopes) || !slices.Contains(p.Scopes, "openid") || len(p.Algorithms) < 1 || len(p.Algorithms) > 2 || p.PKCEMethod != "S256" || !p.NonceRequired || p.StateBytes != 32 || p.NonceBytes != 32 || p.Timeout < time.Second || p.Timeout > 30*time.Second || p.ClockSkew <= 0 || p.ClockSkew > 5*time.Minute || p.MaxResponseBytes < 1024 || p.MaxResponseBytes > 1<<20 || p.MaxTokenBytes < 256 || p.MaxTokenBytes > 16<<10 || p.MaxCodeBytes < 1 || p.MaxCodeBytes > 64<<10 {
		return false
	}
	for i, alg := range p.Algorithms {
		if alg != "ES256" && alg != "RS256" || i > 0 && alg == p.Algorithms[0] {
			return false
		}
	}
	return true
}

// queryDecode checks both encoded and decoded lengths before allocation, then
// applies RFC6749 Appendix B form decoding once. No raw data enters errors.
func queryDecode(raw string, limit int) ([]byte, bool) {
	if len(raw) > 3*limit {
		return nil, false
	}
	length := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x21 || raw[i] > 0x7e {
			return nil, false
		}
		if raw[i] == '%' {
			if i+2 >= len(raw) || queryHex(raw[i+1]) == 0xff || queryHex(raw[i+2]) == 0xff {
				return nil, false
			}
			i += 2
		}
		length++
		if length > limit {
			return nil, false
		}
	}
	value := make([]byte, length)
	for i, j := 0, 0; i < len(raw); i, j = i+1, j+1 {
		switch raw[i] {
		case '%':
			value[j] = queryHex(raw[i+1])<<4 | queryHex(raw[i+2])
			i += 2
		case '+':
			value[j] = ' '
		default:
			value[j] = raw[i]
		}
	}
	if !utf8.Valid(value) {
		clear(value)
		return nil, false
	}
	return value, true
}

// queryHex returns a nibble, or 0xff (outside the valid nibble range).
func queryHex(b byte) byte {
	switch {
	case b >= '0' && b <= '9':
		return b - '0'
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10
	default:
		return 0xff
	}
}

func queryName(name []byte) bool {
	if len(name) == 0 {
		return false
	}
	for _, b := range name {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '.' || b == '_' {
			continue
		}
		return false
	}
	return true
}

func queryErrorText(value []byte) bool {
	if len(value) == 0 {
		return false
	}
	for _, b := range value {
		if b < 0x20 || b > 0x7e || b == '"' || b == '\\' {
			return false
		}
	}
	return true
}

func queryErrorURI(value []byte) bool {
	if !queryErrorText(value) || strings.ContainsRune(string(value), ' ') {
		return false
	}
	raw := string(value)
	u, err := url.Parse(raw)
	if err != nil || strings.Count(raw, "#") > 1 {
		return false
	}
	// net/url intentionally accepts browser-compatible path characters beyond
	// RFC3986. Enforce Appendix A's URI-reference grammar before discarding the
	// URI; brackets belong only to an authority IP literal, not path/query text.
	authorityStart, authorityEnd := -1, -1
	rest := raw
	if u.Scheme != "" {
		rest = raw[len(u.Scheme)+1:]
	}
	if strings.HasPrefix(rest, "//") {
		authorityStart = len(raw) - len(rest) + 2
		authorityEnd = len(raw)
		if end := strings.IndexAny(raw[authorityStart:], "/?#"); end >= 0 {
			authorityEnd = authorityStart + end
		}
		if at := strings.LastIndexByte(raw[authorityStart:authorityEnd], '@'); at >= 0 {
			authorityStart += at + 1
		}
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("-._~:/?#@!$&'()*+,;=", b) >= 0 {
			continue
		}
		if b == '%' {
			if i+2 >= len(value) || queryHex(value[i+1]) == 0xff || queryHex(value[i+2]) == 0xff {
				return false
			}
			i += 2
			continue
		}
		if (b == '[' || b == ']') && i >= authorityStart && i < authorityEnd && strings.HasPrefix(u.Host, "[") {
			continue
		}
		return false
	}
	return true
}

// Input returns the original root code/state custody only for success. The bool
// identifies the parsed variant, not its liveness or native authentication.
func (q QueryCallback) Input() (identity.OAuthCallbackInput, bool) { return q.input, q.success }

// Profile returns a defensive secret-free copy of the exact validated profile
// given to ParseQueryCallback, for success and denial. Zero/invalid callbacks
// return the zero profile; safe metadata survives Destroy. This records parsing
// provenance, not authentication, current configuration or native admission.
// Native consumers must independently match the original flow and current or
// retained configuration, validate lifetime/bindings and reserve actual state.
func (q QueryCallback) Profile() ProviderProfile { return queryProfileSnapshot(q.profile) }

// Denied distinguishes a coherent issuer-bound provider error from malformed
// input. It does not authenticate the provider or native state. Provider-supplied
// text is not exposed. Variant metadata remains readable after Destroy.
func (q QueryCallback) Denied() bool { return q.denial != nil }

// Token identifies the direct-token variant built by NewTokenCallback. It has
// neither code input nor provider denial; the presented ID token travels
// separately and is verified only by the native owner after state consumption.
func (q QueryCallback) Token() bool { return q.token != nil }

// NewTokenCallback builds the direct-token signin variant: the exact 43-byte
// state a token-mode signin-start returned, under the trusted transaction-bound
// generic OIDC profile. Like parsed callbacks it authenticates and reserves
// nothing and performs no IO. The Google Accounts profile has no direct-token
// variant. Destroy after bounded native processing.
func NewTokenCallback(profile ProviderProfile, state string) (QueryCallback, error) {
	if !queryProfileValid(profile) || profile.GoogleAccounts || !canonical32(state) {
		return QueryCallback{}, failure(InvalidInput, nil)
	}
	owner := &queryDeniedState{value: []byte(state)}
	return QueryCallback{token: func() *queryDeniedState { return owner }, profile: queryProfileSnapshot(profile), protocol: queryCallbackOIDC}, nil
}

// UseDeniedState lends one exact private state copy synchronously for native
// transaction lookup/auditing only, never admission or proof. The consumer must
// retain neither bytes nor copies or use them asynchronously. It must enforce
// native expiry, authentication and auditing policy independently. Zero/success,
// destroyed, nil, cancelled, concurrent and reentrant borrows deny. No callback
// runs under a lock; admitted borrows survive Destroy and clear on all exits.
// Panics are suppressed; consumer error classification survives redacted errors.
func (q QueryCallback) UseDeniedState(ctx context.Context, consume func(context.Context, []byte) error) error {
	return useQueryState(ctx, q.denial, consume)
}

// FormPost identifies a callback parsed by ParseFormPostCallback.
func (q QueryCallback) FormPost() bool { return q.protocol == queryCallbackFormPost }

// UseFormPostIDToken lends a form-post success's front-channel ID token with
// the same borrow rules as UseDeniedState. The token is unverified provider
// input: only VerifyFormPostIDToken, after the native owner reserved the
// transaction, may accept it, and only together with this callback's code.
func (q QueryCallback) UseFormPostIDToken(ctx context.Context, consume func(context.Context, []byte) error) error {
	return useQueryState(ctx, q.idToken, consume)
}

// UseTokenState lends the token variant's exact state with the same borrow
// rules as UseDeniedState. It is lookup custody only, never admission or proof.
func (q QueryCallback) UseTokenState(ctx context.Context, consume func(context.Context, []byte) error) error {
	return useQueryState(ctx, q.token, consume)
}

func useQueryState(ctx context.Context, state func() *queryDeniedState, consume func(context.Context, []byte) error) (err error) {
	if ctx == nil || consume == nil || state == nil {
		return failure(InvalidInput, ctx)
	}
	if ctx.Err() != nil {
		return failure(Unavailable, ctx)
	}
	owner := state()
	owner.mu.Lock()
	if owner.busy || len(owner.value) == 0 {
		owner.mu.Unlock()
		return failure(InvalidInput, ctx)
	}
	owner.busy = true
	value := make([]byte, len(owner.value))
	copy(value, owner.value)
	owner.mu.Unlock()
	completed := false
	defer func() {
		clear(value)
		owner.mu.Lock()
		owner.busy = false
		owner.mu.Unlock()
		if !completed {
			_ = recover()
			err = failure(InvalidInput, ctx)
		}
	}()
	cause := consume(ctx, value)
	completed = true
	if cause != nil {
		return queryStateCause(func() error { return cause })
	}
	return nil
}

type queryStateCause func() error

func (queryStateCause) Error() string   { return "oauth: denied state use failed" }
func (c queryStateCause) Unwrap() error { return c() }

// Destroy clears retained success or denial state across aliases. It is
// idempotent and safe during a borrow; no asynchronous work is started or awaited.
func (q QueryCallback) Destroy() {
	q.input.Destroy()
	for _, state := range []func() *queryDeniedState{q.denial, q.token, q.idToken} {
		if state == nil {
			continue
		}
		owner := state()
		owner.mu.Lock()
		clear(owner.value)
		owner.value = nil
		owner.mu.Unlock()
	}
}

// Format redacts all callback diagnostics.
func (QueryCallback) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.QueryCallback(redacted)"))
}

// MarshalJSON refuses accidental callback transport or persistence.
func (QueryCallback) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental callback text/map-key export.
func (QueryCallback) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }
