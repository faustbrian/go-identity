package anonymoushttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	identityhttp "github.com/faustbrian/go-identity/http"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
	"github.com/faustbrian/go-identity/session"
)

// deletionSourceOwner is the deletion double with a programmable source.
type deletionSourceOwner struct {
	*deletionOwner
	user      identity.UserID
	sourceErr error
	onSource  func()
}

func (s *deletionSourceOwner) DeletionRateSource(ctx context.Context, r anonymous.DeletionRequest) (identity.UserID, error) {
	if _, ok := ctx.Deadline(); !ok || r.Validate() != nil {
		panic("unbounded/invalid guest possession")
	}
	s.reads++
	if s.onSource != nil {
		s.onSource()
	}
	return s.user, s.sourceErr
}

type deletionReply struct {
	status int
	out    anonymoushttp.DeletionResponse
	header http.Header
}

func serveDeletionCoverage(t *testing.T, c anonymoushttp.DeletionConfig, r *http.Request) deletionReply {
	t.Helper()
	h, err := anonymoushttp.NewDeletionHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out anonymoushttp.DeletionResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("non-JSON deletion response", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("deletion response lost its protection", w.Code)
	}
	if !out.Deleted && w.Header().Get("Set-Cookie") != "" {
		t.Fatal("a refused deletion cleared the guest cookie", w.Code)
	}
	return deletionReply{w.Code, out, w.Header()}
}

func TestDeletionConstructorRefusesIncompleteConfiguration(t *testing.T) {
	c, _, _, _ := deletionFixture(t)
	flow, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	var typedNil *deletionOwner
	for name, edit := range map[string]func(*anonymoushttp.DeletionConfig){
		"nil service":        func(c *anonymoushttp.DeletionConfig) { c.Service = nil },
		"typed nil service":  func(c *anonymoushttp.DeletionConfig) { c.Service = typedNil },
		"no rate":            func(c *anonymoushttp.DeletionConfig) { c.Rate = nil },
		"no clock":           func(c *anonymoushttp.DeletionConfig) { c.Now = nil },
		"no duration":        func(c *anonymoushttp.DeletionConfig) { c.MaximumDuration = 0 },
		"long duration":      func(c *anonymoushttp.DeletionConfig) { c.MaximumDuration = 31 * time.Second },
		"no cookie":          func(c *anonymoushttp.DeletionConfig) { c.Cookie = session.CookiePolicy{} },
		"cookie is the flow": func(c *anonymoushttp.DeletionConfig) { c.Cookie = flow },
		"cookie is a device": func(c *anonymoushttp.DeletionConfig) { c.Cookie = c.Device.Cookie },
		"device":             func(c *anonymoushttp.DeletionConfig) { c.Device = session.BrowserDeviceConfig{} },
		"network":            func(c *anonymoushttp.DeletionConfig) { c.Network.TenantHosts = nil },
		"origin":             func(c *anonymoushttp.DeletionConfig) { c.Origin = "" },
	} {
		bad := c
		edit(&bad)
		if h, err := anonymoushttp.NewDeletionHandler(bad); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("incomplete deletion configuration was accepted", name, err)
		}
	}
}

func TestDeletionDecodeRefusesMalformedRequests(t *testing.T) {
	type row struct {
		name   string
		edit   func(*http.Request) *http.Request
		status int
		code   string
	}
	body := func(text string) func(*http.Request) *http.Request {
		return func(r *http.Request) *http.Request {
			next := replaceBody(r, text)
			next.URL.Path = r.URL.Path
			return next
		}
	}
	cookie := func(name, value string) func(*http.Request) *http.Request {
		return func(r *http.Request) *http.Request {
			cookies := r.Cookies()
			r.Header.Del("Cookie")
			for _, c := range cookies {
				if c.Name == name {
					if value == "" {
						continue
					}
					c.Value = value
				}
				r.AddCookie(c)
			}
			return r
		}
	}
	rows := []row{
		{"path", func(r *http.Request) *http.Request { r.URL.Path = "/v1/anonymous/other"; return r }, 404, "not_found"},
		{"method", func(r *http.Request) *http.Request { r.Method = http.MethodGet; return r }, 405, "method_not_allowed"},
		{"query", func(r *http.Request) *http.Request { r.URL.RawQuery = "user=selected"; return r }, 400, "invalid_request"},
		{"foreign host", func(r *http.Request) *http.Request { r.Host = "other.example"; return r }, 421, "misdirected_request"},
		{"plain http", func(r *http.Request) *http.Request { r.TLS = nil; return r }, 400, "invalid_request"},
		{"guest cookie not a token", cookie("__Host-identity_guest", strings.Repeat("A", 22)), 400, "invalid_request"},
		{"missing device", cookie("__Host-identity_device", ""), 400, "invalid_request"},
		{"forged device", cookie("__Host-identity_device", strings.Repeat("A", 114)), 403, "denied"},
		{"one field", body(`{"expectedVersion":1}`), 400, "invalid_request"},
		{"other field", body(`{"expectedVersion":1,"other":"x"}`), 400, "invalid_request"},
		{"null version", body(`{"expectedVersion":null,"reason":"self-request"}`), 400, "invalid_request"},
		{"null reason", body(`{"expectedVersion":1,"reason":null}`), 400, "invalid_request"},
		{"mistyped version", body(`{"expectedVersion":"1","reason":"self-request"}`), 400, "invalid_request"},
		{"mistyped reason", body(`{"expectedVersion":1,"reason":1}`), 400, "invalid_request"},
	}
	for _, row := range rows {
		c, owner, _, request := deletionFixture(t)
		got := serveDeletionCoverage(t, c, row.edit(request()))
		if got.status != row.status || got.out.Error != row.code || got.out.CommitOutcome != "none" || got.out.CommandID != "" || got.out.Deleted || owner.reads != 0 || owner.calls != 0 {
			t.Fatal("malformed deletion was not refused exactly", row.name, got.status, got.out)
		}
		if row.status == 405 && got.header.Get("Allow") != http.MethodPost {
			t.Fatal("method refusal lost Allow")
		}
	}
}

func TestDeletionRefusesAnUnprovenSource(t *testing.T) {
	for _, row := range []struct {
		name   string
		user   identity.UserID
		err    error
		status int
		code   string
	}{
		{"denied", "", identity.ForbiddenError{}, 403, "denied"},
		{"outage", "", errors.New("source outage"), 503, "unavailable"},
		{"invisible user", "guest user", nil, 503, "unavailable"},
		{"long user", identity.UserID(strings.Repeat("u", 129)), nil, 503, "unavailable"},
	} {
		c, base, _, request := deletionFixture(t)
		owner := &deletionSourceOwner{deletionOwner: base, user: row.user, sourceErr: row.err}
		c.Service = owner
		got := serveDeletionCoverage(t, c, request())
		if got.status != row.status || got.out.Error != row.code || got.out.CommitOutcome != "none" || base.reads != 1 || base.calls != 0 {
			t.Fatal("an unproven deletion source was not refused exactly", row.name, got.status, got.out)
		}
	}
}

func TestDeletionRefusesADeviceExpiringBeforeTheNativeCall(t *testing.T) {
	// skip 0: the Admit check sees the expiry; skip 1: Admit sees the live
	// device and the Handle check sees the expiry.
	for _, skip := range []int32{0, 1} {
		c, base, _, request := deletionFixture(t)
		clock := &steppedClock{base: c.Now(), jump: 2 * time.Hour, skip: skip}
		c.Now = clock.now
		owner := &deletionSourceOwner{deletionOwner: base, user: "guest-user", onSource: func() { clock.armed.Store(true) }}
		c.Service = owner
		got := serveDeletionCoverage(t, c, request())
		if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "none" || base.reads != 1 || base.calls != 0 {
			t.Fatal("an expired device reached the native deletion", skip, got.status, got.out)
		}
	}
}

func TestDeletionRefusesAForeignRecovery(t *testing.T) {
	for name, bend := range map[string]func(*identity.RecoveryQuery){
		"malformed command": func(q *identity.RecoveryQuery) { q.CommandID = "not-a-command" },
		"tenant":            func(q *identity.RecoveryQuery) { q.TenantID = "tenant-b" },
		"user":              func(q *identity.RecoveryQuery) { q.UserID = "other-user" },
		"actor":             func(q *identity.RecoveryQuery) { q.ActorID = "other-user" },
		"actor kind":        func(q *identity.RecoveryQuery) { q.ActorKind = authorization.SubjectServiceAccount },
		"operation":         func(q *identity.RecoveryQuery) { q.OperationID = "identity.anonymous.signin" },
		"record":            func(q *identity.RecoveryQuery) { q.RecordID = "other-user" },
		"flow":              func(q *identity.RecoveryQuery) { q.AnonymousFlowID = "AQEBAQEBAQEBAQEBAQEBAQ" },
		"link mode":         func(q *identity.RecoveryQuery) { q.LinkMode = 1 },
	} {
		c, owner, _, request := deletionFixture(t)
		bend(&owner.result.Recovery)
		got := serveDeletionCoverage(t, c, request())
		if got.status != 503 || got.out.Error != "unavailable" || got.out.CommandID != "" || got.out.Recovery != nil || got.out.Deleted || owner.calls != 1 {
			t.Fatal("a foreign deletion recovery was projected", name, got.status, got.out)
		}
	}
}

func TestDeletionReportsOwnerOutcomes(t *testing.T) {
	type row struct {
		name    string
		outcome identity.CommitOutcome
		err     error
		status  int
		code    string
		word    string
		retry   string
	}
	for _, row := range []row{
		{"denied with error", identity.CommitOutcomeNotCommitted, identity.ForbiddenError{}, 403, "denied", "not_committed", ""},
		{"conflict with error", identity.CommitOutcomeConflict, identity.ConflictError{}, 409, "conflict", "conflict", ""},
		{"busy with error", identity.CommitOutcomeInProgress, identity.InProgressError{RetryAfter: 1500 * time.Millisecond}, 409, "in_progress", "in_progress", "2"},
		{"unknown with error", identity.CommitOutcomeUnknown, identity.UnknownCommitError{}, 503, "unavailable", "unknown", ""},
		{"denied without error", identity.CommitOutcomeNotCommitted, nil, 403, "denied", "not_committed", ""},
		{"conflict without error", identity.CommitOutcomeConflict, nil, 409, "conflict", "conflict", ""},
		{"busy without error", identity.CommitOutcomeInProgress, nil, 409, "in_progress", "in_progress", "3"},
		{"unknown without error", identity.CommitOutcomeUnknown, nil, 503, "unavailable", "unknown", ""},
		{"no outcome with error", 0, identity.UnavailableError{}, 503, "unavailable", "none", ""},
	} {
		c, owner, _, request := deletionFixture(t)
		owner.result.Outcome, owner.result.RetryAfter, owner.err = row.outcome, 2500*time.Millisecond, row.err
		got := serveDeletionCoverage(t, c, request())
		if got.status != row.status || got.out.Error != row.code || got.out.CommitOutcome != row.word || got.out.CommandID != owner.result.Recovery.CommandID || got.out.Deleted || got.header.Get("Retry-After") != row.retry || owner.calls != 1 {
			t.Fatal("a deletion owner outcome was not reported exactly", row.name, got.status, got.out, got.header.Get("Retry-After"))
		}
	}
	// A commit without a recovery names no command and clears nothing.
	c, owner, _, request := deletionFixture(t)
	owner.result.Recovery = identity.RecoveryQuery{}
	got := serveDeletionCoverage(t, c, request())
	if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "committed" || got.out.CommandID != "" || got.out.Deleted {
		t.Fatal("a deletion commit without a recovery was admitted", got.status, got.out)
	}
}

func TestDeletionRevokesAClearArmedAfterAnEarlyCommit(t *testing.T) {
	c, owner, _, request := deletionFixture(t)
	early := identityhttp.MiddlewareDescriptor{Owner: "identity/anonymous", Middleware: identityhttp.Middleware{Name: "early", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			next.ServeHTTP(w, r)
		})
	}}}
	h, err := anonymoushttp.NewDeletionHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := h.(interface {
		WithOperationMiddleware([]identityhttp.MiddlewareDescriptor) (http.Handler, error)
	}).WithOperationMiddleware([]identityhttp.MiddlewareDescriptor{early})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	bound.ServeHTTP(w, request())
	var out anonymoushttp.DeletionResponse
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Deleted || out.Error != "unavailable" || w.Header().Get("Set-Cookie") != "" || owner.calls != 1 {
		t.Fatal("a clear armed after an early commit was delivered", w.Code, w.Body.String())
	}
}
