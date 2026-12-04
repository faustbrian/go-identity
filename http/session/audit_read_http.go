package sessionhttp

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

func validAuditReadCookieName(name string) bool {
	return len(name) > len("__Host-") && len(name) <= 128 && strings.HasPrefix(name, "__Host-") &&
		name != accountSetBrowserCookieName && !strings.HasPrefix(name, "__Host-identity-account-slot-") &&
		name != "__Host-identity_impersonation" && name != "__Host-identity_impersonation_csrf" &&
		(&http.Cookie{Name: name, Value: "x", Path: "/", Secure: true}).Valid() == nil
}

func validAuditReadEnvelope(r *http.Request, cookieName string) bool {
	// net/http owns the empty HTTP/2 stream framing; reading it here could
	// turn a bodyless read into unbounded IO (audit_get.go).
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		r.ProtoMajor != 2 && r.Body != nil && r.Body != http.NoBody {
		return false
	}
	for name := range r.Header {
		switch auditRetentionPolicyChannel(name) {
		case "csrftoken", "xcsrftoken", "idempotencykey", "xidempotencykey":
			return false
		}
	}
	for _, cookie := range r.Cookies() {
		name := auditRetentionPolicyChannel(cookie.Name)
		if name == "csrftoken" || name == "xcsrftoken" || name == "idempotencykey" || name == "xidempotencykey" ||
			name == auditRetentionPolicyChannel(cookieName) && cookie.Name != cookieName {
			return false
		}
	}
	return true
}

func resolveAuditReadCredential(r *http.Request, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, cookieName string) (identityhttp.NetworkFacts, authentication.BearerCredential, error) {
	var empty identityhttp.NetworkFacts
	var noBearer authentication.BearerCredential
	facts, err := network.Resolve(r)
	if err != nil {
		if _, malformed := errors.AsType[identityhttp.DecodeError](err); malformed {
			err = adminStatusMisdirected{}
		}
		return empty, noBearer, err
	}
	if facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || facts.TenantID() == "" {
		return empty, noBearer, adminStatusMisdirected{}
	}
	bearer, present, err := decoder.CookieBearer(r, cookieName, identityhttp.HeaderOptional)
	if err != nil {
		return empty, noBearer, err
	}
	if !present {
		return empty, noBearer, identity.ForbiddenError{}
	}
	return facts, bearer, nil
}

// auditReadAdmission belongs to one request and its synchronous native call.
// The native operation owns authentication and authorization; this gate owns
// the single allowed quota attempt and the deadline for disclosing its result.
type auditReadAdmission struct {
	ctx       context.Context
	facts     identityhttp.NetworkFacts
	rate      func(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
	attempted bool
	finished  bool
	until     time.Time
	retry     time.Duration
	err       error
}

func (a *auditReadAdmission) admit(bounded context.Context, actor identity.UserID) error {
	fail := func() error {
		a.attempted, a.retry, a.err = true, 0, identity.UnavailableError{}
		return a.err
	}
	if a.attempted || a.finished || bounded == nil || bounded.Err() != nil || a.ctx.Err() != nil || !adminStatusID(string(actor)) {
		return fail()
	}
	outerDeadline, _ := a.ctx.Deadline()
	deadline, hasDeadline := bounded.Deadline()
	if !hasDeadline || deadline.After(outerDeadline) {
		return fail()
	}
	a.attempted, a.until = true, deadline
	a.retry, a.err = a.rate(bounded, a.facts, actor)
	if bounded.Err() != nil || a.ctx.Err() != nil {
		return fail()
	}
	if errors.Is(a.err, identityhttp.ErrRateLimited) && a.retry >= time.Second && a.retry <= time.Minute && a.retry%time.Second == 0 {
		return a.err
	}
	if a.err != nil || a.retry != 0 {
		return fail()
	}
	return nil
}

func (a *auditReadAdmission) completed(w http.ResponseWriter, nativeErr error) bool {
	a.finished = true
	if a.ctx.Err() != nil {
		writeAuditGetError(w, 503, "unavailable")
		return false
	}
	if a.err != nil {
		if errors.Is(a.err, identityhttp.ErrRateLimited) {
			w.Header().Set("Retry-After", strconv.FormatInt(int64(a.retry/time.Second), 10))
			writeAuditGetError(w, 429, "rate_limited")
		} else {
			writeAuditGetError(w, 503, "unavailable")
		}
		return false
	}
	if nativeErr != nil {
		status, code := adminStatusError(nativeErr)
		writeAuditGetError(w, status, code)
		return false
	}
	return true
}

func (a *auditReadAdmission) disclosable() bool {
	// The native owner may cancel its child after successful completion.
	// Retain the actual admission deadline, not that child context.
	return a.attempted && !a.until.IsZero() && a.ctx.Err() == nil && time.Now().Before(a.until)
}
