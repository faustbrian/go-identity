package identityhttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/felixge/httpsnoop"
)

// TransportPolicy selects shared transport enforcement for NewRouter. Network
// is a complete copied host/proxy/input-limit policy; unknown hosts never select
// a tenant. HandlerTimeout is 1ms..30s and cannot extend an inbound deadline.
// Document supplies public static title/version, not runtime host information.
// CORS is opt-in per exact selected method/path (at most 1024 policies); empty
// disables cross-origin grants. All origins and bounds are validated/copied.
//
// Canonical routes are root-mounted exactly as declared, including probes and
// protocol endpoints. There is no prefix rewrite, redirect or implicit metadata
// endpoint. Feature factories remain the single owners of their cookie policy,
// credential acquisition, authorization, rate admission and transactional CSRF.
// Share their actual network policy with Network; a router admission alone is
// not a credential, session, rate decision or proof of feature enforcement.
type TransportPolicy struct {
	Network        NetworkConfig
	CORS           []CORSRoutePolicy
	HandlerTimeout time.Duration
	Document       DocumentConfig
	// PublicMetadata explicitly selects public GET /openapi.json from this
	// router's exact snapshot, including the metadata operation itself. Nil
	// leaves it disabled. The borrowed configured rate.safe owner must be
	// shared with other safe routes and outlive requests. Network and timeout
	// use this router's policy; cookies grant no authority and Authorization
	// is rejected. Like other opaque handlers, metadata rejects nonempty
	// operation middleware rather than inventing authentication phases.
	//
	// To publish the same selected snapshot as a reference server, set
	// config.HTTP.PublicMetadata = sharedSafeLimiter before NewServer.
	// Do not mount a separately generated document beside the selected router.
	PublicMetadata *SafeRateLimiter
}

// NewRouter validates and freezes exact selected routing, shared transport
// policy, feature-owned middleware phases and matching OpenAPI 3.1.1. Obtain
// operations from NewOperationDescriptors, which validates selected feature
// dependencies; this constructor revalidates every descriptor and collision.
// Empty selection exposes nothing unless PublicMetadata is explicitly selected.
// Invalid policy/wire/metadata or unsupported
// middleware binding returns no handler/document. No request, authentication,
// readiness, store or network work occurs during construction. Trusted wrapper
// factories may run once per operation only after static validation/document
// validation; their own frozen-pipeline conflicts may still reject construction.
//
// Runtime order is bounded envelope/network/HTTPS -> route-specific CORS ->
// exact dispatch -> real feature Decode/authentication/admission/domain phases.
// Preflight never enters feature handlers or hooks. Middleware is appended via
// OperationMiddlewareBinder, never wrapped around fictitious auth boundaries;
// nonempty middleware with an opaque handler is rejected. The selected owner
// must actually enforce its advertised authentication, rate and CSRF controls:
// metadata/arbitrary caller handlers are not evidence of those decisions.
//
// Responses retain no-store, nosniff and no-referrer through supported write,
// flush and ReaderFrom paths. Only the successful canonical OIDC logout
// confirmation document can preserve the owner's strict-origin policy. CORS
// retains its separate grant/Vary custody;
// cookie emission remains with the feature serializer. Trusted code must not
// unwrap/hijack writers or retain request/writer state. Panics before commitment
// yield redacted 503; after commitment they abort with http.ErrAbortHandler.
// Requests are cloned, raw bodies are bounded but not pre-read or closed, and
// context deadlines never extend upstream bounds. Server raw read/write and
// connection deadlines remain required: use NewHTTPServer. Arbitrary callbacks
// ignoring cancellation cannot be forcibly terminated; no detached work is
// started. Before any response commitment, a canceled owner may synchronously
// return one explicit 503 outcome of at most 16KiB; only content type, retry and
// CORS headers survive, never credentials or trailers. Other canceled writes
// deny; already committed responses abort. This preserves known command status
// without retrying work or asserting that a disconnected client received it.
// Returned snapshots are concurrent-safe when borrowed handlers are.
func NewRouter(policy TransportPolicy, operations []OperationDescriptor, middleware []MiddlewareDescriptor) (http.Handler, OpenAPIDocument, error) {
	return newRouter(policy, operations, middleware, nil)
}

// OAuthPreviewRelayPath is the fixed browser landing and completion path for
// the OAuth proxy's preview deployment, not the provider's callback path.
const OAuthPreviewRelayPath = "/oauth2/preview/complete"

// NewRouterWithOAuthPreview explicitly mounts the trusted OAuth browser relay
// at OAuthPreviewRelayPath inside the normal transport envelope. The relay
// must own exact GET/POST, same-origin and native completion enforcement. It
// receives neither CORS grants nor operation middleware and is not an OpenAPI
// operation. A selected operation cannot claim the reserved path.
func NewRouterWithOAuthPreview(policy TransportPolicy, operations []OperationDescriptor, preview http.Handler) (http.Handler, OpenAPIDocument, error) {
	if preview == nil {
		return nil, OpenAPIDocument{}, ErrInvalidInput
	}
	return newRouter(policy, operations, nil, preview)
}

func newRouter(policy TransportPolicy, operations []OperationDescriptor, middleware []MiddlewareDescriptor, preview http.Handler) (http.Handler, OpenAPIDocument, error) {
	if policy.HandlerTimeout < time.Millisecond || policy.HandlerTimeout > 30*time.Second || len(operations) > 1024 || !validMiddleware(middleware) {
		return nil, OpenAPIDocument{}, ErrInvalidInput
	}
	var metadataDocument OpenAPIDocument
	if policy.PublicMetadata != nil {
		if len(operations) == 1024 {
			return nil, OpenAPIDocument{}, ErrInvalidInput
		}
		op, err := newMetadataOperation(MetadataConfig{Public: true, Network: policy.Network,
			Rate: policy.PublicMetadata, MaximumDuration: policy.HandlerTimeout}, &metadataDocument)
		if err != nil {
			return nil, OpenAPIDocument{}, err
		}
		operations = append(slices.Clone(operations), op)
	}
	network, err := NewNetworkResolver(policy.Network)
	if err != nil {
		return nil, OpenAPIDocument{}, err
	}
	catalog := readCatalog()
	components, wireBytes := 0, 0
	for _, op := range operations {
		if len(op.Record.Owners) == 0 || !validOperation(op.Record.HandlerOwner, op, catalog) || !validWireBounds(op.Wire) {
			return nil, OpenAPIDocument{}, ErrInvalidInput
		}
		components += len(op.Schemas)
		wireBytes += wireSize(op.Wire)
		if components > 4096 || wireBytes > 16<<20 {
			return nil, OpenAPIDocument{}, ErrInvalidInput
		}
		if len(middleware) != 0 {
			if _, ok := op.Handler.(OperationMiddlewareBinder); !ok {
				return nil, OpenAPIDocument{}, ErrInvalidInput
			}
		}
	}
	if !uniqueOperations(operations) || !requiredRoutesSelected(operations) || len(policy.CORS) > 1024 {
		return nil, OpenAPIDocument{}, ErrInvalidInput
	}
	selected := make(map[string]OperationRecord, len(operations))
	scimRoutes := make(map[string]bool, 4)
	scimResourceMethods := make(map[string]map[string]bool, 4)
	var exactSCIMResourcePaths map[string]struct{}
	for _, op := range operations {
		if prefix := scimResourceOperationPrefix(op); prefix != "" {
			if scimResourceMethods[prefix] == nil {
				scimResourceMethods[prefix] = make(map[string]bool)
			}
			scimResourceMethods[prefix][op.Route.Method] = true
		}
		for _, path := range dispatchPaths(op) {
			if preview != nil && path == OAuthPreviewRelayPath {
				return nil, OpenAPIDocument{}, ErrInvalidInput
			}
			if _, id := scimResourcePath(path); id != "" {
				if exactSCIMResourcePaths == nil {
					exactSCIMResourcePaths = make(map[string]struct{})
				}
				exactSCIMResourcePaths[path] = struct{}{}
			}
			key := op.Route.Method + " " + path
			selected[key] = op.Record
			switch op.Record.OperationID {
			case "identity.scim.bulk", "identity.scim.service-provider-config", "identity.scim.search",
				"identity.scim.schemas-list", "identity.scim.resource-types-list",
				"identity.scim.user-list", "identity.scim.user-create", "identity.scim.user-search",
				"identity.scim.group-list", "identity.scim.group-create", "identity.scim.group-search":
				scimRoutes[key] = true
			}
		}
	}
	selectedNavigation := make(map[string]struct{})
	for _, route := range policy.CORS {
		key := route.Method + " " + route.Path
		operation, exists := selected[key]
		want := navigationProfileFor(operation)
		if !exists || (want != 0 || isNavigationProfile(route.Credentials)) && want != route.Credentials {
			return nil, OpenAPIDocument{}, ErrInvalidInput
		}
		if want != 0 {
			selectedNavigation[key] = struct{}{}
		}
	}
	for key, operation := range selected {
		mode := navigationProfileFor(operation)
		if mode == CORSSAMLIDPPostNavigation || mode == CORSSAMLLogoutPostNavigation || mode == CORSOneTapRedirectNavigation || mode == CORSOIDCLogoutPostNavigation || mode == CORSOAuthFormPostNavigation {
			if _, ok := selectedNavigation[key]; !ok {
				return nil, OpenAPIDocument{}, ErrInvalidInput
			}
		}
	}
	ops := cloneOperations(operations)
	slices.SortFunc(ops, func(a, b OperationDescriptor) int { return strings.Compare(a.Record.OperationID, b.Record.OperationID) })
	// Validate CORS before callback construction, retaining one policy owner.
	cors, err := NewCORSHandler(CORSConfig{Network: network, Routes: policy.CORS}, http.NotFoundHandler())
	if err != nil {
		return nil, OpenAPIDocument{}, err
	}
	_, document, err := documentedOperations(context.Background(), policy.Document, ops)
	if err != nil {
		return nil, OpenAPIDocument{}, err
	}
	metadataDocument = document
	for i := range ops {
		ops[i].Handler, err = WithOperationMiddleware(ops[i].Handler, middleware)
		if err != nil {
			return nil, OpenAPIDocument{}, err
		}
	}
	dispatch, err := selectedHandler(ops)
	if err != nil {
		return nil, OpenAPIDocument{}, err
	}
	cors.(*corsHandler).next = dispatch
	next := cors
	if preview != nil {
		next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == OAuthPreviewRelayPath {
				preview.ServeHTTP(w, r)
				return
			}
			cors.ServeHTTP(w, r)
		})
	}
	document.operations = cloneOperations(ops)
	logoutLanding := selected[http.MethodGet+" "+oidcLogoutFormPath]
	return &routerHandler{network: network, next: next, timeout: policy.HandlerTimeout, scimRoutes: scimRoutes,
		scimResourceMethods: scimResourceMethods, exactSCIMResourcePaths: exactSCIMResourcePaths,
		oidcLogoutLanding: logoutLanding.OperationID == oidcLogoutLandingOperation}, document, nil
}

const oneTapRedirectCallbackPath = "/v1/oauth/onetap-callback"
const oneTapCallbackOperation = "identity.oauth.onetap-callback"
const oidcLogoutFormPath = "/oauth2/end-session"

// oauthFormPostCallbackPath and oauthFormPostCallbackOperation name the
// OAuth 2.0 Form Post Response Mode callback.
const (
	oauthFormPostCallbackPath      = "/v1/oauth/callback/form-post"
	oauthFormPostCallbackOperation = "identity.oauth.callback-form-post"
)
const oidcLogoutFormOperation = "identity.oauth-server.end-session-form"
const oidcLogoutLandingOperation = "identity.oauth-server.end-session"

func navigationProfileFor(operation OperationRecord) CORSCredentialMode {
	switch operation.OperationID {
	case "identity.sso.saml-acs":
		return CORSSAMLPostNavigation
	case "identity.sso.saml-idp-init":
		return CORSSAMLIDPPostNavigation
	case "identity.sso.saml-slo":
		return CORSSAMLLogoutPostNavigation
	case oneTapCallbackOperation:
		if operation.CSRFOrigin.Mode == CSRFBoundOrigin {
			return CORSOneTapRedirectNavigation
		}
	case oidcLogoutFormOperation:
		if operation.CSRFOrigin.Mode == CSRFBoundOrigin {
			return CORSOIDCLogoutPostNavigation
		}
	case oauthFormPostCallbackOperation:
		if operation.CSRFOrigin.Mode == CSRFBoundOrigin {
			return CORSOAuthFormPostNavigation
		}
	}
	return 0
}

func validMiddleware(middleware []MiddlewareDescriptor) bool {
	if len(middleware) > 64 {
		return false
	}
	names, orders := map[string]bool{}, map[[2]uint32]bool{}
	for _, descriptor := range middleware {
		m := descriptor.Middleware
		name, order := string(descriptor.Owner)+"\x00"+m.Name, [2]uint32{uint32(m.Phase), m.Order}
		if !moduleID(descriptor.Owner) || !identifier(m.Name, 128) || m.Phase < MiddlewareBeforeAuth || m.Phase > MiddlewareAfterHandler || m.Order < 1 || m.Order > 10000 || m.Handler == nil || names[name] || orders[order] {
			return false
		}
		names[name], orders[order] = true, true
	}
	return true
}

type routerHandler struct {
	network                *NetworkResolver
	next                   http.Handler
	timeout                time.Duration
	scimRoutes             map[string]bool
	scimResourceMethods    map[string]map[string]bool
	exactSCIMResourcePaths map[string]struct{}
	oidcLogoutLanding      bool
}

func (h *routerHandler) hasSCIMEnvelope(r *http.Request) bool {
	if r.URL.RawPath != "" {
		return false
	}
	path := r.URL.Path
	if h.scimRoutes[r.Method+" "+path] {
		return true
	}
	// Exact paths take precedence over the permitted SCIM templates, as
	// they do at dispatch. Static routes cannot inherit its wider envelope.
	if _, exact := h.exactSCIMResourcePaths[path]; exact {
		return false
	}
	prefix, _ := scimResourcePath(path)
	return h.scimResourceMethods[prefix][r.Method]
}

func (h *routerHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	routerHeaders(w.Header())
	if r == nil || r.URL == nil {
		routerDeny(w, r, http.StatusBadRequest, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	selectedSCIM := h.hasSCIMEnvelope(r)
	if selectedSCIM {
		ctx = context.WithValue(ctx, scimEnvelopeKey{}, true)
	}
	owned := r.Clone(ctx)
	facts, err := h.network.resolve(owned)
	if err != nil {
		status, code := http.StatusBadRequest, "invalid_request"
		if errors.Is(err, ErrUnavailable) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			status, code = http.StatusServiceUnavailable, "unavailable"
		}
		routerDeny(w, r, status, code)
		return
	}
	if facts.Realm() == 0 {
		routerDeny(w, r, http.StatusMisdirectedRequest, "misdirected_request")
		return
	}
	if facts.Scheme() != "https" {
		routerDeny(w, r, http.StatusForbidden, "https_required")
		return
	}
	if !validPath(owned.URL.Path) || owned.URL.RawPath != "" {
		routerDeny(w, r, http.StatusNotFound, "not_found")
		return
	}
	scimSearch := false
	if selectedSCIM && owned.Method == http.MethodPost {
		switch owned.URL.Path {
		case "/scim/v2/.search", "/scim/v2/Users/.search", "/scim/v2/Groups/.search":
			scimSearch = true
		}
	}
	var body *routerBody
	if owned.Body != nil && owned.Body != http.NoBody {
		maximum := int64(h.network.decoder.limits.MaximumBodyBytes)
		if selectedSCIM && owned.Method == http.MethodPost && owned.URL.Path == "/scim/v2/Bulk" {
			maximum = scimBulkStreamBytes
		}
		body = &routerBody{ReadCloser: http.MaxBytesReader(w, owned.Body, maximum), ctx: ctx}
		if scimSearch || owned.Method == http.MethodPost && sessionMutationRejectsTrailers(owned.URL.Path) {
			// net/http may populate trailers only when the original body reaches
			// EOF. Request.Clone does not preserve that late assignment.
			body.trailers = &r.Trailer
		}
		owned.Body = body
	}
	owned.GetBody = nil
	committed := false
	invalidEnvelopeSent := false
	canceledFailure := false
	canceledBytes := 0
	canceledOverflow := false
	denyBodyOverflow := func() {
		create := owned.Method == http.MethodPost && (owned.URL.Path == "/scim/v2/Users" || owned.URL.Path == "/scim/v2/Groups")
		prefix, _ := scimResourcePath(owned.URL.Path)
		update := prefix != "" && (owned.Method == http.MethodPut || owned.Method == http.MethodPatch)
		if selectedSCIM && ctx.Err() == nil && (create || scimSearch || update) {
			routerSCIMBodyTooLarge(w)
			return
		}
		routerDeny(w, r, http.StatusBadRequest, "invalid_request")
	}
	selectedLogoutLanding := h.oidcLogoutLanding && owned.Method == http.MethodGet && owned.URL.Path == oidcLogoutFormPath
	before := func(status int) error {
		keepLogoutReferrer := !committed && selectedLogoutLanding && status == http.StatusOK && logoutLandingReferrer(w.Header())
		routerHeaders(w.Header())
		if keepLogoutReferrer {
			// Fetch serializes the Origin of a no-referrer document's form POST
			// as null. The issuer confirmation requires the exact HTTPS origin.
			w.Header().Set("Referrer-Policy", "strict-origin")
		}
		if ctx.Err() != nil {
			routerCanceledHeaders(w.Header())
		}
		if body != nil && body.exceeded {
			if !committed {
				denyBodyOverflow()
				committed = true
				invalidEnvelopeSent = true
			}
			return DecodeError{}
		}
		if err := ctx.Err(); err != nil {
			if !canceledFailure || canceledOverflow {
				return err
			}
		}
		return nil
	}
	var writer http.ResponseWriter
	writer = httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(status int) {
				if ctx.Err() != nil && !committed && status == http.StatusServiceUnavailable {
					canceledFailure = true
				}
				if canceledFailure && status != http.StatusServiceUnavailable {
					return
				}
				if before(status) == nil {
					if status >= 200 {
						committed = true
					}
					next(status)
				}
			}
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(p []byte) (int, error) {
				if err := before(0); err != nil {
					return 0, err
				}
				if canceledFailure {
					if len(p) > 16384-canceledBytes {
						canceledOverflow = true
						return 0, ErrUnavailable
					}
					canceledBytes += len(p)
				}
				committed = true
				return next(p)
			}
		},
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc {
			return func() {
				if before(0) == nil {
					committed = true
					next()
				}
			}
		},
		FlushError: func(next httpsnoop.FlushErrorFunc) httpsnoop.FlushErrorFunc {
			return func() error {
				if err := before(0); err != nil {
					return err
				}
				committed = true
				return next()
			}
		},
		ReadFrom: func(_ httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(source io.Reader) (int64, error) {
				if err := before(0); err != nil {
					return 0, err
				}
				// An arbitrary source may mutate headers while ReadFrom reads it.
				// Commit through the same Write guard after each source callback,
				// not the underlying writer's unguarded fast path.
				return io.Copy(struct{ io.Writer }{writer}, source)
			}
		},
	})
	defer func() {
		if p := recover(); p != nil {
			if p == http.ErrAbortHandler || committed {
				panic(http.ErrAbortHandler)
			}
			if ctx.Err() != nil {
				routerCanceledHeaders(w.Header())
			}
			routerDeny(w, r, http.StatusServiceUnavailable, "unavailable")
		}
	}()
	h.next.ServeHTTP(writer, owned)
	routerHeaders(w.Header())
	if ctx.Err() != nil {
		routerCanceledHeaders(w.Header())
	}
	if body != nil && body.exceeded && !invalidEnvelopeSent {
		if committed {
			panic(http.ErrAbortHandler)
		}
		denyBodyOverflow()
		return
	}
	if ctx.Err() != nil {
		if canceledFailure && committed && !canceledOverflow {
			return
		}
		if committed {
			panic(http.ErrAbortHandler)
		}
		routerDeny(w, r, http.StatusServiceUnavailable, "unavailable")
	}
}

func sessionMutationRejectsTrailers(path string) bool {
	switch path {
	case "/v1/session/update", "/v1/session/bearer-issue", "/v1/session/bearer-authorize", "/v1/session/last-method-durable-opt-in", "/v1/session/last-method-durable-clear", "/v1/session/last-method-durable-withdraw",
		"/v1/privacy-export/request", "/v1/privacy-export/cancel", "/v1/audit/export", "/v1/account/refresh-token", "/v1/account/unlink", "/v1/oauth-server/session-token-prepare", "/v1/user/anonymize":
		return true
	default:
		return false
	}
}

// On cancellation, headers retained by a failed or late callback cannot become
// credential delivery through either the owned outcome or generic fallback.
// Preserve only transport-owned grants and non-credential failure metadata.
func routerCanceledHeaders(header http.Header) {
	for name := range header {
		switch strings.ToLower(name) {
		case "content-type", "retry-after", "access-control-allow-origin", "access-control-allow-credentials", "access-control-expose-headers", "vary":
		default:
			delete(header, name)
		}
	}
	routerHeaders(header)
}

// Body reads remain synchronous and feature-owned. Detect an unknown-length
// overflow even when a trusted handler neglects its read error; never permit a
// later successful response for the rejected envelope. The server owns Close.
type routerBody struct {
	io.ReadCloser
	ctx             context.Context
	exceeded        bool
	trailers        *http.Header
	trailerRejected bool
}

func (b *routerBody) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	if b.trailerRejected {
		return 0, DecodeError{}
	}
	n, err := b.ReadCloser.Read(p)
	var limit *http.MaxBytesError
	if errors.As(err, &limit) {
		b.exceeded = true
	}
	if err == io.EOF && b.trailers != nil && len(*b.trailers) != 0 {
		b.trailerRejected = true
		return n, DecodeError{}
	}
	return n, err
}

func routerHeaders(header http.Header) {
	for name := range header {
		if strings.EqualFold(name, "Cache-Control") || strings.EqualFold(name, "X-Content-Type-Options") || strings.EqualFold(name, "Referrer-Policy") {
			delete(header, name)
		}
	}
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
}

func logoutLandingReferrer(header http.Header) bool {
	var contentType, referrer []string
	for name, values := range header {
		switch {
		case strings.EqualFold(name, "Content-Type"):
			contentType = append(contentType, values...)
		case strings.EqualFold(name, "Referrer-Policy"):
			referrer = append(referrer, values...)
		}
	}
	return len(contentType) == 1 && contentType[0] == "text/html; charset=utf-8" &&
		len(referrer) == 1 && referrer[0] == "strict-origin"
}

func routerDeny(w http.ResponseWriter, r *http.Request, status int, code string) {
	routerErrorHeaders(w.Header())
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if r == nil || r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "{\"error\":\""+code+"\"}\n")
	}
}

func routerErrorHeaders(header http.Header) {
	routerHeaders(header)
	for name := range header {
		if strings.EqualFold(name, "Location") || strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "Content-Encoding") || strings.EqualFold(name, "Set-Cookie") {
			delete(header, name)
		}
	}
}

// The hard cap prevents the feature from writing its own response at overflow.
// Emit the fixed SCIM error without allowing feature output or widening the cap.
func routerSCIMBodyTooLarge(w http.ResponseWriter) {
	header := w.Header()
	routerErrorHeaders(header)
	for name := range header {
		if strings.EqualFold(name, "Content-Type") || strings.EqualFold(name, "ETag") {
			delete(header, name)
		}
	}
	header.Set("Content-Type", "application/scim+json")
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	_, _ = io.WriteString(w, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"413"}`+"\n")
}
