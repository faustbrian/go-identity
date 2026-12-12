package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// LocalePreferenceGetRequest selects one authoritative saved-locale read.
// Client and Origin use PasswordLoginRequest's canonical verified loopback TLS
// profile, restricted to HTTP/1. Session is the adopted original password-session
// ordinary cookie for that exact origin; nil explicitly selects an anonymous
// native denial probe. The caller's Client.Jar is never used. Do not mutate
// inputs or client configuration concurrently with the request or response.
type LocalePreferenceGetRequest struct {
	Client  *http.Client
	Origin  string
	Session *SessionFixture
}

// Format withholds session custody and client configuration from diagnostics.
func (LocalePreferenceGetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.LocalePreferenceGetRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed session custody.
func (LocalePreferenceGetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "locale_preference_get_serialization"}
}

// MarshalText refuses implicit textual export of borrowed session custody.
func (LocalePreferenceGetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "locale_preference_get_serialization"}
}

// LocalePreferenceSetRequest carries one original saved-locale command using
// LocalePreferenceGetRequest's isolated-cookie profile. CSRF is the caller's
// current native stored-session synchronizer; CommandID is the original canonical
// nonzero native command, never generated or replaced by this helper. Preserve
// CommandID, Locale and both versions across an intentional retry, including an
// unknown outcome; only the caller selects a fresh native proof if required.
//
// Locale is copied exactly, not canonicalized or negotiated. This transport
// validates only the native 1..64-byte ASCII locale envelope; canonical BCP 47,
// supported membership and notice policy remain native-owned. NoticeVersion is
// positive, ExpectedVersion may be zero for first creation but must be
// incrementable. Both versions use exact unsigned decimal JSON strings.
type LocalePreferenceSetRequest struct {
	Client          *http.Client
	Origin          string
	Session         *SessionFixture
	CSRF            string
	CommandID       identity.CommandID
	Locale          string
	NoticeVersion   uint64
	ExpectedVersion uint64
}

// Format withholds proof, command, preference and borrowed session custody.
func (LocalePreferenceSetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.LocalePreferenceSetRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed credentials and intent.
func (LocalePreferenceSetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "locale_preference_set_serialization"}
}

// MarshalText refuses implicit textual export of borrowed credentials and intent.
func (LocalePreferenceSetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "locale_preference_set_serialization"}
}

// IdentitytestLocalePreferenceGet sends one bodyless, query-free
// GET /v1/i18n/preference using only the adopted original ordinary cookie, or
// no credentials when Session is nil. It is unavailable outside tests. It sends
// no Origin, CSRF, command, bearer, tenant or subject override. It never infers
// or persists a negotiated fallback, refreshes a session, adopts response cookies,
// follows redirects or automatically retries.
//
// The original verified HTTPS response is returned unread and untranslated,
// including explicit absence and denial. Nil error means HTTP completed, not
// that the server authenticated or found a preference. The caller interprets
// the native result and promptly closes the body. Never log or serialize the
// response: its Request retains cookie custody.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, purges owned cookie
// copies, cancels remaining IO and closes only cloned idle connections. It never
// modifies the caller's client/jar or signs out the server session. Errors omit
// credentials, URLs, response bodies and private transport details.
func IdentitytestLocalePreferenceGet(owner testing.TB, ctx context.Context, req LocalePreferenceGetRequest) (*http.Response, error) {
	return sendLocalePreference(owner, ctx, req.Client, req.Origin, req.Session, nil)
}

// IdentitytestLocalePreferenceSet sends one query-free PUT /v1/i18n/preference
// with exactly locale, noticeVersion and expectedVersion, the exact HTTPS Origin,
// X-CSRF-Token and original native CommandID in Idempotency-Key. It shares
// IdentitytestLocalePreferenceGet's test-only, isolated original-cookie custody,
// unread-response, bounded IO, cleanup and safe-error semantics. Nil Session
// explicitly selects a credential-free native denial probe, never ambient authority.
//
// The request body is not replayable by net/http despite its key. The helper
// never performs a read-before-write, retries, interprets a replay acknowledgement,
// substitutes current versions, manufactures proof or adopts response cookies.
// Denial, conflict and outcome_unknown remain unchanged native responses; an
// error does not establish rollback. The caller must retain the original command
// and intent and decide whether to reconcile an uncertain result explicitly.
func IdentitytestLocalePreferenceSet(owner testing.TB, ctx context.Context, req LocalePreferenceSetRequest) (*http.Response, error) {
	return sendLocalePreference(owner, ctx, req.Client, req.Origin, req.Session, &req)
}

func sendLocalePreference(owner testing.TB, ctx context.Context, original *http.Client, origin string, fixture *SessionFixture, mutation *LocalePreferenceSetRequest) (*http.Response, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return nil, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "locale_preference"}
	var body []byte
	if mutation != nil {
		var err error
		body, err = localePreferenceSetBody(*mutation)
		if err != nil {
			return nil, err
		}
	}
	endpoint, transport, err := validateVerifiedLoopbackClient(original, origin)
	if err != nil {
		return nil, invalid
	}
	// Match AccountProviderInfo's one-request HTTP/1 transport custody. Reject
	// protocol opt-ins before Clone can initialize caller-owned configuration.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	var jar CookieJar
	if fixture != nil {
		cookies, err := IdentitytestCookies(ctx, IdentitytestCookiesRequest{Session: *fixture})
		if err != nil {
			return nil, err
		}
		jar = cookies.Jar
		owner.Cleanup(jar.state.close)
		if !sameCookieOrigin(endpoint, jar.state.origin) || !isOriginalAccountProviderInfoCookie(jar.state.policy.Name) {
			jar.state.close()
			return nil, invalid
		}
	}
	ctx, cancel, client := newLoginClient(owner, ctx, original, transport)
	client.Jar = nil
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	handedOff := false
	defer func() {
		if !handedOff {
			cancel()
			owned.CloseIdleConnections()
			if jar.state != nil {
				jar.state.close()
			}
		}
	}()
	endpoint.Path = "/v1/i18n/preference"
	method := http.MethodGet
	var reader io.Reader
	if mutation != nil {
		method = http.MethodPut
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), reader)
	if err != nil {
		return nil, invalid
	}
	if jar.state != nil {
		// Select once before IO, as SessionGet does; an original cookie expiring
		// in flight must not invalidate an already completed native response.
		cookies := jar.Cookies(endpoint)
		if len(cookies) != 1 {
			return nil, identity.ConflictError{}
		}
		request.AddCookie(cookies[0])
	}
	if mutation != nil {
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", mutation.CSRF)
		request.Header.Set("Idempotency-Key", string(mutation.CommandID))
	}
	// A key preserves native command reconciliation, not automatic transport
	// replay authority after uncertain IO (http/session/locale_preference.go).
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	handedOff = true
	return response, nil
}

func localePreferenceSetBody(req LocalePreferenceSetRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "locale_preference"}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(string(req.CommandID)); err != nil {
		return nil, invalid
	}
	if !validLocalePreferenceEnvelope(req.Locale) || req.NoticeVersion == 0 || req.ExpectedVersion == ^uint64(0) {
		return nil, invalid
	}
	// Match the native closed JSON and decimal-string versions exactly; the
	// 64-byte ASCII locale envelope keeps this below its 1024-byte body bound.
	return json.Marshal(struct {
		Locale          string `json:"locale"`
		NoticeVersion   uint64 `json:"noticeVersion,string"`
		ExpectedVersion uint64 `json:"expectedVersion,string"`
	}{req.Locale, req.NoticeVersion, req.ExpectedVersion})
}

func validLocalePreferenceEnvelope(locale string) bool {
	// The native HTTP envelope, not i18n canonical/support policy, owns this
	// finite check (http/session/locale_preference.go:localePreferenceSafeLocale).
	if len(locale) == 0 || len(locale) > 64 || locale[0] == '-' || locale[len(locale)-1] == '-' || strings.Contains(locale, "--") {
		return false
	}
	for _, char := range locale {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-') {
			return false
		}
	}
	return true
}
