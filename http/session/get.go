// Package sessionhttp supplies explicitly selected session HTTP integrations.
// Base identity/http does not import this module or any optional session owner.
package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/felixge/httpsnoop"
)

// GetConfig explicitly selects one transport and immutable network policy.
// Sessions and Rate must be valid owner-constructed, concurrency-safe services;
// they remain borrowed and must outlive requests. Share Rate across all routes,
// never construct it per request. Cookie must be valid even in bearer mode.
// Now is a trusted prompt concurrency-safe clock. MaximumDuration is 1ms..30s;
// earlier inbound deadlines win. Construction copies network configuration.
type GetConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Rate            *identityhttp.SafeRateLimiter
	Transport       session.CredentialKind
	Cookie          session.CookiePolicy
	Now             func() time.Time
	MaximumDuration time.Duration
	// ReadOnly optionally selects an ordinary GET projection over the same
	// primary's authenticated custody (for example its bounded encrypted cache).
	// It is borrowed, concurrency-safe and must honor cancellation. Nil uses
	// Sessions. Protected metadata and signout always use Sessions directly.
	// A denial/error never triggers a second reader or transport fallback here.
	ReadOnly SessionGetter
	// CompanionCache explicitly opts ordinary cookie GET into an encrypted
	// companion cookie. It does not replace the original session credential.
	CompanionCache *GetCookieCacheConfig
	// Anonymous optionally selects the distinct guest cookie/read profile for
	// GET only. It never grants verified-user admission or changes signout.
	Anonymous *AnonymousGetConfig
	// Enrichment optionally projects bounded display data after active session
	// and rate admission. It never enriches a guest or changes authority.
	Enrichment *GetEnrichmentConfig
	// Transferred optionally reserves one exact HTTPS target for transfer-only
	// bearer admission. Other hosts retain the original ordinary read profile.
	// Target reads never use its ordinary reader, cache, guest or enrichment.
	Transferred *TransferredGetSelection
	// AccountSet optionally reads only the active original cookie slot when a
	// sealed container is present at the selected HTTPS origin. It uses the
	// primary Sessions owner and never falls back to ReadOnly or another cookie.
	AccountSet *GetAccountSetSelection
}

// SessionGetter is the ordinary-read projection seam, not primary authority.
// Implementations must return original owner-produced GetResult custody with
// unchanged tenant, credential and exclusive validity deadline. They must bound
// work by ctx and outlive the handler; the handler never closes them.
type SessionGetter interface {
	Get(context.Context, session.GetRequest) (session.GetResult, error)
}

// GetResponse is the explicit credential-free read projection. It conveys no
// reusable authentication authority. Without explicit guest selection,
// unauthenticated responses omit all subject/session fields. A recognized guest
// appears only in Anonymous, never the verified Principal/Session fields.
// Sensitive extension/enrichment data is not implicit.
type GetResponse struct {
	Authenticated     bool                   `json:"authenticated"`
	Principal         *Principal             `json:"principal,omitempty"`
	Session           *Session               `json:"session,omitempty"`
	NeedsRefresh      bool                   `json:"needsRefresh"`
	RefreshEligibleAt *time.Time             `json:"refreshEligibleAt,omitempty"`
	Anonymous         *AnonymousResponse     `json:"anonymous,omitempty"`
	Enrichment        *GetEnrichmentResponse `json:"enrichment,omitempty"`
}

// Principal identifies only the admitted owner and exact host-mapped tenant.
// It is response metadata, not an authorization proof.
type Principal struct {
	TenantID identity.TenantID `json:"tenantID"`
	UserID   identity.UserID   `json:"userID"`
}

// Session exposes stable public read metadata, never lookup/CSRF digests,
// authority vectors, credential IDs, historical proofs or bearer material.
type Session struct {
	ID                string    `json:"id"`
	IssuedAt          time.Time `json:"issuedAt"`
	LastActivityAt    time.Time `json:"lastActivityAt"`
	ExpiresAt         time.Time `json:"expiresAt"`
	AbsoluteExpiresAt time.Time `json:"absoluteExpiresAt"`
}

// NewGetHandler constructs only GET /v1/session/get, without registration or IO.
// It validates the request envelope, exact HTTPS tenant host, non-keyed empty
// request and explicitly selected credential channel before owner access.
// Cookie mode rejects Authorization; bearer mode ignores ambient cookies and
// never falls back. All decisions use canonical rate.safe admission. Positive
// owner custody is checked again after rate work, preserving original expiry.
// Success is 200 authenticated metadata or enumeration-safe unauthenticated;
// malformed input is 400, wrong host/realm 421, wrong path 404/method 405,
// rate denial 429 with Retry-After, operational/cancellation failure 503.
// Every response is no-store, nosniff JSON. Only an explicitly selected and
// authenticated companion-cache GET may emit its one owned cookie. No read
// updates activity, rotates credentials, refreshes authority or starts work in
// a goroutine. The server retains body/connection cleanup and bounded writes.
// This handler alone is not full feature/router/OpenAPI or browser qualification.
func NewGetHandler(c GetConfig) (http.Handler, error) {
	return NewGetHandlerWithMiddleware(c, nil)
}

// GetState is an immutable request-local session-read snapshot. Its private
// credential and owner result remain inaccessible to middleware. Zero is
// unauthenticated. Copies never renew the owner's original validity evidence.
// Obtain it only through identityhttp.PipelineValue[GetState] during a trusted
// synchronous after-auth or later hook; it is not an authorization proof.
type GetState struct {
	facts              identityhttp.NetworkFacts
	credential         session.Credential
	companionValue     string
	present            bool
	result             session.GetResult
	principal          Principal
	anonymousSelected  bool
	anonymous          session.AnonymousGetResult
	anonymousPrincipal Principal
	delivery           *readDelivery
	accountSet         *accountSetGetRequest
}

type readDeliveryKey struct{}
type readDelivery struct {
	valid                        func() bool
	committed, refused, rendered bool
	sessionVersion               string
	protectSynchronizer          bool
	synchronizer                 string
	companionCookie              string
	refusal                      []byte
	status                       int
}

const sessionVersionHeader = "X-Session-Version"

func (d *readDelivery) current() (valid bool) {
	// A failing trusted clock must deny delivery, not panic again while the
	// pipeline attempts to render its unavailable response.
	defer func() {
		if recover() != nil {
			valid = false
		}
	}()
	return d.valid == nil || d.valid()
}

// Principal returns detached credential-free metadata from the actual session
// owner. The boolean is false for absent/unknown/inactive credentials. Metadata
// must not be retained or reused as authentication or authorization authority.
func (s GetState) Principal() (Principal, bool) {
	return s.principal, s.result.Authenticated
}

// Format redacts private credential, network and historical owner custody.
func (GetState) Format(s fmt.State, _ rune) { io.WriteString(s, "sessionhttp.GetState(redacted)") }

// MarshalJSON rejects implicit export of the request-local owner snapshot.
func (GetState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText rejects implicit text/map-key export of the owner snapshot.
func (GetState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

type getFailure struct {
	status int
	code   string
	allow  string
	retry  time.Duration
}

func (e getFailure) Error() string { return "sessionhttp: " + e.code }

// NewGetHandlerWithMiddleware preserves NewGetHandler's transport and security
// contract while exposing real typed execution boundaries. Decode acquires
// original network/credential input, Authenticate performs the single owner
// read, Admit applies the single safe-route admission, and Handle rechecks the
// original owner validity after before-handler hooks before serializing.
// Middleware follows identityhttp.NewOperationPipeline's trusted synchronous
// ownership rules. Its typed GetState discloses no credential material; detached
// request headers still contain original credentials and must never be logged
// or retained. Hooks have no readable body. After-handler observes attempts,
// not transaction commits.
// Read response protections also cover hook short circuits: no-store/nosniff
// JSON media type and only an explicitly selected owned companion Set-Cookie.
// Hooks own their bounded JSON denial body.
// Constructor validation performs no owner reads or rate admission.
func NewGetHandlerWithMiddleware(c GetConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	companion, err := newCookieCompanion(c)
	if err != nil {
		return nil, err
	}
	transfer := c.Transferred
	c.Transferred = nil
	if transfer != nil && (len(middleware) != 0 || c.Transport != session.CredentialCookie) {
		return nil, identityhttp.ErrInvalidInput
	}
	if transfer != nil && c.AccountSet != nil && transfer.Origin == c.AccountSet.Origin {
		return nil, identityhttp.ErrInvalidInput
	}
	if c.Anonymous != nil {
		selected := *c.Anonymous
		c.Anonymous = &selected
	}
	decode, err := newSessionReadDecoder(c, "/v1/session/get")
	if err != nil {
		return nil, err
	}
	if companion != nil {
		decode = companion.decode(decode)
	}
	enricher, err := newGetEnricher(c.Enrichment)
	if err != nil {
		return nil, err
	}
	c.Enrichment = nil // The handler only retains the frozen schema and callback.
	reject := func(w http.ResponseWriter, _ *http.Request, err error) {
		failure := getFailure{status: 503, code: "unavailable"}
		if errors.Is(err, identityhttp.ErrInvalidInput) {
			failure = getFailure{status: 400, code: "invalid_request"}
		}
		var specific getFailure
		if errors.As(err, &specific) {
			failure = specific
		}
		if failure.allow != "" {
			w.Header().Set("Allow", failure.allow)
		}
		if failure.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((failure.retry+time.Second-1)/time.Second), 10))
		}
		response(w, failure.status, `{"error":"`+failure.code+`"}`)
	}
	handler, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[GetState]{
		MaximumDuration: c.MaximumDuration,
		Middleware:      middleware,
		Reject:          reject,
		Decode:          decode,
		Authenticate: func(r *http.Request, state GetState) (GetState, error) {
			if state.accountSet != nil {
				return authenticateAccountSetGet(c, r, state)
			}
			reader := SessionGetter(c.Sessions)
			if c.ReadOnly != nil {
				reader = c.ReadOnly
			}
			if companion != nil {
				reader = requestCookieCompanion{companion: companion, value: state.companionValue}
			}
			return authenticateSessionWithReader(c, r, state, reader)
		},
		Admit: func(r *http.Request, state GetState) error {
			user := state.principal.UserID
			if state.anonymous.Recognized {
				user = state.anonymousPrincipal.UserID
			}
			admitted, err := c.Rate.Admit(r.Context(), state.facts, "identity.session.get", user)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return getFailure{status: 429, code: "rate_limited", retry: admitted.RetryAfter}
			}
			if err != nil || !admitted.Allowed || r.Context().Err() != nil || (state.result.Authenticated && !state.validAuthenticatedReadAt(c.Now())) || (state.anonymous.Recognized && state.anonymous.ValidateAt(c.Now()) != nil) {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, state GetState) {
			out := GetResponse{}
			if state.result.Authenticated {
				if !state.validAuthenticatedReadAt(c.Now()) {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				spec, err := state.result.Session.Bindings()
				if err != nil {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				lifetime, err := state.result.Session.LifetimeAcross(c.Now())
				if err != nil {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				eligible := state.result.RefreshEligibleAt.UTC()
				principal := state.principal
				out = GetResponse{Authenticated: true, Principal: &principal, Session: &Session{ID: spec.SessionID, IssuedAt: spec.IssuedAt.UTC(), LastActivityAt: spec.LastActivityAt.UTC(), ExpiresAt: lifetime.ExpiresAt.UTC(), AbsoluteExpiresAt: lifetime.AbsoluteExpiresAt.UTC()}, NeedsRefresh: state.result.NeedsRefresh, RefreshEligibleAt: &eligible}
				if enricher != nil {
					out.Enrichment, err = enricher.project(r.Context(), state.result, c.Now())
					if err != nil || r.Context().Err() != nil || !state.validAuthenticatedReadAt(c.Now()) {
						reject(w, r, identityhttp.ErrUnavailable)
						return
					}
				}
				state.delivery.sessionVersion = strconv.FormatUint(spec.Version, 10)
				if companion != nil {
					state.delivery.companionCookie = companion.put(r.Context(), state.result)
				}
			} else if state.anonymous.Recognized {
				guest, err := anonymousResponse(state.anonymous, state.anonymousPrincipal, c.Now())
				if err != nil {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				out.Anonymous = &guest
			}
			body, err := json.Marshal(out)
			if err != nil || len(body) > maximumSessionGetResponseBytes {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			state.delivery.valid = func() bool {
				return r.Context().Err() == nil && (!state.result.Authenticated || state.validAuthenticatedReadAt(c.Now())) && (!state.anonymous.Recognized || state.anonymous.ValidateAt(c.Now()) == nil)
			}
			response(w, 200, string(body))
		},
	})
	if err != nil {
		return nil, err
	}
	ordinary := &protectedPipeline{pipeline: handler, serve: func(handler http.Handler, w http.ResponseWriter, r *http.Request) {
		delivery := &readDelivery{}
		r = r.WithContext(context.WithValue(r.Context(), readDeliveryKey{}, delivery))
		serveSessionCookiesChecked(handler, w, r, func() []string {
			if delivery.committed && !delivery.refused && delivery.status == http.StatusOK && delivery.companionCookie != "" {
				return []string{delivery.companionCookie}
			}
			return nil
		}, delivery)
	}}
	if transfer != nil {
		return withTransferredTarget(ordinary, c, *transfer)
	}
	return ordinary, nil
}

// Session reads and protected metadata acquire exactly the same original
// transport custody; only the fixed endpoint path and response differ.
func newSessionReadDecoder(c GetConfig, path string) (func(*http.Request) (GetState, error), error) {
	if !c.Sessions.Configured() || !c.Rate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || (c.Transport != session.CredentialCookie && c.Transport != session.CredentialBearer) {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	guestCookie := ""
	if c.Anonymous != nil {
		guest, err := c.Anonymous.Cookie.DeletionAttributes()
		if path != "/v1/session/get" || c.Transport != session.CredentialCookie || !c.Anonymous.Sessions.Configured() || err != nil || guest.Name == cookie.Name {
			return nil, identityhttp.ErrInvalidInput
		}
		guestCookie = guest.Name
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	var accounts *accountSetGetProfile
	if path == "/v1/session/get" && c.AccountSet != nil {
		if c.Transport != session.CredentialCookie {
			return nil, identityhttp.ErrInvalidInput
		}
		accounts, err = newAccountSetGetProfile(*c.AccountSet, decoder)
		if err != nil {
			return nil, err
		}
	}
	return func(r *http.Request) (GetState, error) {
		var state GetState
		if r.URL.Path != path || r.URL.EscapedPath() != path {
			return state, getFailure{status: 404, code: "not_found"}
		}
		if r.Method != http.MethodGet {
			return state, getFailure{status: 405, code: "method_not_allowed", allow: http.MethodGet}
		}
		if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || (r.Body != nil && r.Body != http.NoBody) || len(r.Trailer) != 0 {
			return state, identityhttp.ErrInvalidInput
		}
		facts, err := network.Resolve(r)
		if err != nil {
			var invalid identityhttp.DecodeError
			if errors.As(err, &invalid) {
				return state, getFailure{status: 421, code: "misdirected_request"}
			}
			return state, identityhttp.ErrUnavailable
		}
		if facts.Realm() != identityhttp.RealmTenant {
			return state, getFailure{status: 421, code: "misdirected_request"}
		}
		if facts.Scheme() != "https" {
			return state, identityhttp.ErrInvalidInput
		}
		requirement := identityhttp.HeaderForbidden
		if c.Transport == session.CredentialBearer {
			requirement = identityhttp.HeaderOptional
		}
		bearer, present, err := decoder.Bearer(r, requirement)
		if err != nil {
			return state, identityhttp.ErrInvalidInput
		}
		state.facts = facts
		if accounts != nil && facts.Origin() == accounts.origin {
			state.accountSet, err = accounts.decode(r, facts)
			if err != nil || state.accountSet != nil {
				return state, err
			}
		}
		wire := ""
		if c.Transport == session.CredentialBearer {
			if present {
				wire = bearer.Token()
			}
		} else {
			cookieBearer, found, cookieErr := decoder.CookieBearer(r, cookie.Name, identityhttp.HeaderOptional)
			err = cookieErr
			if err != nil {
				return state, identityhttp.ErrInvalidInput
			}
			if found {
				wire = cookieBearer.Token()
			}
			if guestCookie != "" {
				guest, guestFound, err := decoder.CookieBearer(r, guestCookie, identityhttp.HeaderOptional)
				if err != nil {
					return state, identityhttp.ErrInvalidInput
				}
				// A present permanent cookie fixes the identity channel before
				// authority IO. Inactive or unavailable permanent authority must
				// not silently change the subject to an ambient guest.
				if !found && guestFound {
					wire = guest.Token()
					state.anonymousSelected = true
				}
			}
		}
		if wire != "" {
			token, parseErr := session.ParseToken(wire)
			if parseErr != nil {
				return state, identityhttp.ErrInvalidInput
			}
			state.credential, _ = session.NewCredential(c.Transport, token)
			state.present = true
		}
		return state, nil
	}, nil
}

func authenticateSession(c GetConfig, r *http.Request, state GetState) (GetState, error) {
	// Protected consumers deliberately retain primary admission even when a
	// shared GetConfig selects an ordinary-read cache.
	return authenticateSessionWithReader(c, r, state, c.Sessions)
}

// guestSessionGetter is the guest read authenticateGuest needs. The
// configured *session.AnonymousSessionService is the only production one; a
// test supplies another to reach the tenant check below.
type guestSessionGetter interface {
	Get(context.Context, session.GetRequest) (session.AnonymousGetResult, error)
}

// authenticateGuest reads the selected guest session and admits it only for
// the request tenant, whatever the guest reader returned.
func authenticateGuest(r *http.Request, state GetState, guests guestSessionGetter, now func() time.Time) (GetState, error) {
	var err error
	state.anonymous, err = guests.Get(r.Context(), session.GetRequest{TenantID: state.facts.TenantID(), Credential: state.credential})
	if err != nil {
		return state, identityhttp.ErrUnavailable
	}
	if state.anonymous.Recognized {
		if state.anonymous.ValidateAt(now()) != nil {
			return state, identityhttp.ErrUnavailable
		}
		spec, err := state.anonymous.Session.Bindings()
		if err != nil || spec.TenantID != state.facts.TenantID() {
			return state, identityhttp.ErrUnavailable
		}
		state.anonymousPrincipal = Principal{TenantID: spec.TenantID, UserID: spec.UserID}
	}
	return state, nil
}

func authenticateSessionWithReader(c GetConfig, r *http.Request, state GetState, reader SessionGetter) (GetState, error) {
	state.delivery, _ = r.Context().Value(readDeliveryKey{}).(*readDelivery)
	if state.anonymousSelected {
		if c.Anonymous == nil || !state.present {
			return state, identityhttp.ErrUnavailable
		}
		return authenticateGuest(r, state, c.Anonymous.Sessions, c.Now)
	}
	if state.present {
		var err error
		state.result, err = reader.Get(r.Context(), session.GetRequest{TenantID: state.facts.TenantID(), Credential: state.credential})
		if err != nil {
			return state, identityhttp.ErrUnavailable
		}
	}
	if state.result.Authenticated {
		if state.result.ValidateAt(c.Now()) != nil {
			return state, identityhttp.ErrUnavailable
		}
		spec, err := state.result.Session.Bindings()
		if err != nil || spec.TenantID != state.facts.TenantID() {
			return state, identityhttp.ErrUnavailable
		}
		state.principal = Principal{TenantID: spec.TenantID, UserID: spec.UserID}
	}
	return state, nil
}

// allowedCookie is private request-local owner output, never a request header or
// hook-supplied value. GET supplies empty; logout permits only its owned exact
// deletion tuple after confirmed successful completion.
func serveSessionResponse(handler http.Handler, w http.ResponseWriter, r *http.Request, allowedCookie func() string) {
	serveSessionCookies(handler, w, r, func() []string { return []string{allowedCookie()} })
}

// Only owner-produced request-local tuples enter this response guard. Hooks
// cannot add or replace either cookie of an explicitly selected flow profile.
func serveSessionCookies(handler http.Handler, w http.ResponseWriter, r *http.Request, allowedCookies func() []string) {
	serveSessionCookiesChecked(handler, w, r, allowedCookies, nil)
}

func serveSessionCookiesChecked(handler http.Handler, w http.ResponseWriter, r *http.Request, allowedCookies func() []string, delivery *readDelivery) {
	protect := func() {
		// Header maps permit noncanonical keys. Remove every spelling before
		// establishing the single reviewed policy at the actual commit edge.
		for name := range w.Header() {
			if strings.EqualFold(name, "Content-Type") || strings.EqualFold(name, "Cache-Control") || strings.EqualFold(name, "X-Content-Type-Options") || strings.EqualFold(name, "Set-Cookie") || strings.EqualFold(name, sessionVersionHeader) || strings.EqualFold(name, "Location") ||
				delivery != nil && delivery.protectSynchronizer && strings.EqualFold(name, "X-CSRF-Token") {
				delete(w.Header(), name)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if delivery != nil && delivery.committed && !delivery.refused && delivery.sessionVersion != "" {
			w.Header().Set(sessionVersionHeader, delivery.sessionVersion)
		}
		if delivery != nil && delivery.protectSynchronizer && delivery.committed && !delivery.refused && delivery.status == http.StatusOK && delivery.synchronizer != "" {
			w.Header().Set("X-CSRF-Token", delivery.synchronizer)
		}
		for _, cookie := range allowedCookies() {
			if cookie != "" {
				w.Header().Add("Set-Cookie", cookie)
			}
		}
	}
	commit := func(status int) int {
		if delivery != nil && !delivery.committed && status >= 200 {
			// Middleware may rewrite the status without replacing the owned
			// identity body. Its original custody applies to every final status.
			if !delivery.current() {
				delivery.refused = true
				status = http.StatusServiceUnavailable
				w.Header().Del("Content-Length")
			}
			delivery.committed = true
			delivery.status = status
			if status != http.StatusOK {
				delivery.sessionVersion = ""
			}
		}
		protect()
		return status
	}
	protect()
	// Preserve the underlying writer's optional interfaces, including flush
	// and ReaderFrom commit paths, without transferring response ownership.
	writer := httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(status int) { next(commit(status)) }
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(body []byte) (int, error) {
				if delivery != nil && !delivery.committed {
					w.WriteHeader(commit(http.StatusOK))
				}
				protect()
				if delivery != nil && delivery.refused {
					if !delivery.rendered {
						delivery.rendered = true
						fallback := delivery.refusal
						if len(fallback) == 0 {
							fallback = []byte("{\"error\":\"unavailable\"}\n")
						}
						if _, err := next(fallback); err != nil {
							return 0, err
						}
					}
					return len(body), nil
				}
				return next(body)
			}
		},
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc {
			return func() {
				if delivery != nil && !delivery.committed {
					w.WriteHeader(commit(http.StatusOK))
				}
				protect()
				next()
			}
		},
		FlushError: func(next httpsnoop.FlushErrorFunc) httpsnoop.FlushErrorFunc {
			return func() error {
				if delivery != nil && !delivery.committed {
					w.WriteHeader(commit(http.StatusOK))
				}
				protect()
				return next()
			}
		},
		ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(body io.Reader) (int64, error) {
				if delivery != nil && !delivery.committed {
					w.WriteHeader(commit(http.StatusOK))
				}
				protect()
				if delivery != nil && delivery.refused {
					return 0, session.ErrUnavailable
				}
				return next(body)
			}
		},
	})
	defer protect()
	handler.ServeHTTP(writer, r)
}

func response(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	w.Write([]byte(body + "\n"))
}
