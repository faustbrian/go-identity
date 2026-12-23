package session_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// Get reads the application clock, but the stored session may have been
// stamped on the database clock or another host's clock. A reading clock
// that trails the stamps within identity.MaximumStampLead must still
// authenticate; beyond it, or past expiry, Get must not.
func TestSessionGetJudgesStampsThroughTheBoundedLead(t *testing.T) {
	for _, tc := range []struct {
		name          string
		clock         func(spec session.SessionSpec, idle time.Duration) time.Time
		authenticated bool
	}{
		{"clock trails the stamp by 100ms", func(s session.SessionSpec, _ time.Duration) time.Time { return s.IssuedAt.Add(-100 * time.Millisecond) }, true},
		{"clock trails by 2s", func(s session.SessionSpec, _ time.Duration) time.Time { return s.IssuedAt.Add(-2 * time.Second) }, true},
		{"clock trails by the maximum lead", func(s session.SessionSpec, _ time.Duration) time.Time {
			return s.IssuedAt.Add(-identity.MaximumStampLead)
		}, true},
		{"clock trails beyond the maximum lead", func(s session.SessionSpec, _ time.Duration) time.Time {
			return s.IssuedAt.Add(-identity.MaximumStampLead - time.Nanosecond)
		}, false},
		{"clock leads the stamp", func(s session.SessionSpec, _ time.Duration) time.Time { return s.IssuedAt.Add(time.Second) }, true},
		{"clock at idle expiry", func(s session.SessionSpec, idle time.Duration) time.Time { return s.LastActivityAt.Add(idle) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, request, clock, observed, _, _ := validationFixture(t)
			spec, err := observed.Session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			policy, err := spec.Remember.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			clock.now = tc.clock(spec, policy.IdleTTL)
			observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
			result, err := service.Get(context.Background(), request)
			if err != nil {
				t.Fatal("unexpected dependency failure", err)
			}
			if result.Authenticated != tc.authenticated {
				t.Fatalf("authenticated=%v, want %v", result.Authenticated, tc.authenticated)
			}
			if !tc.authenticated {
				return
			}
			// Callers revalidate the result; its session must still be judged
			// across clocks there.
			if err := result.ValidateAt(clock.now); err != nil {
				t.Fatal("admitted result failed revalidation at the Get clock", err)
			}
		})
	}
}

// DeadlineInstant judges at the latest of now and the session's stamps, and
// refuses a stamp beyond the bounded lead.
func TestSessionDeadlineInstantBoundsTheStampLead(t *testing.T) {
	spec := sessionSpec(t)
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	if at, err := record.DeadlineInstant(spec.IssuedAt.Add(-time.Second)); err != nil || !at.Equal(spec.IssuedAt) {
		t.Fatal("a stamp within the lead was not the judging instant", at, err)
	}
	if at, err := record.DeadlineInstant(spec.IssuedAt.Add(time.Minute)); err != nil || !at.Equal(spec.IssuedAt.Add(time.Minute)) {
		t.Fatal("a reading after every stamp was not the judging instant", at, err)
	}
	if _, err := record.DeadlineInstant(spec.IssuedAt.Add(-identity.MaximumStampLead - time.Nanosecond)); !errors.Is(err, identity.ErrStampAhead) {
		t.Fatal("a stamp beyond the lead was admitted", err)
	}
	if _, err := (session.Session{}).DeadlineInstant(spec.IssuedAt); !errors.Is(err, session.ErrInvalidSession) {
		t.Fatal("a zero session was judged", err)
	}
}

// A transferred child and its source were stamped on the primary's clocks,
// which may lead the reading host. Within identity.MaximumStampLead the pair
// is still valid; beyond it, or at the source's expiry, it is not.
func TestValidateTransferredSessionJudgesStampsThroughTheBoundedLead(t *testing.T) {
	input := sessionSpec(t)
	source, err := session.NewSession(input)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := session.NewDigestKey(2, make([]byte, 32))
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	target, _ := session.NewSessionTransferTarget("https://target.example", input.Audience, session.TransferResponseOnly)
	digest, err := token.DigestForTransfer(key, string(input.TenantID), target)
	if err != nil {
		t.Fatal(err)
	}
	plan := session.TransferredSessionPlan{Target: target, SessionID: "session-child", AuthorityScopeKey: "session:tenant-a:session-child", Lookup: digest}
	child, err := session.PlanTransferredSession(source, plan, input.LastActivityAt.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	life, err := source.Lifetime(input.LastActivityAt)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		now   time.Time
		valid bool
	}{
		{"reader trails the stamps by 100ms", input.LastActivityAt.Add(-100 * time.Millisecond), true},
		{"reader trails by the maximum lead", input.LastActivityAt.Add(-identity.MaximumStampLead), true},
		{"reader trails beyond the maximum lead", input.LastActivityAt.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"reader at the source's expiry", life.ExpiresAt, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := session.ValidateTransferredSession(source, child, target, tc.now)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, want %v: %v", err == nil, tc.valid, err)
			}
		})
	}
}

// LifetimeAcross is Lifetime at the session's judging instant.
func TestSessionLifetimeAcrossJudgesAtTheDeadlineInstant(t *testing.T) {
	spec := sessionSpec(t)
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	behind := spec.IssuedAt.Add(-time.Second)
	if _, err := record.Lifetime(behind); err == nil {
		t.Fatal("exact Lifetime admitted a reading before the stamp")
	}
	across, err := record.LifetimeAcross(behind)
	exact, exactErr := record.Lifetime(spec.IssuedAt)
	if err != nil || exactErr != nil || across != exact {
		t.Fatal("LifetimeAcross differs from Lifetime at the judging instant", err, exactErr)
	}
	if _, err := record.LifetimeAcross(spec.IssuedAt.Add(-identity.MaximumStampLead - time.Nanosecond)); !errors.Is(err, identity.ErrStampAhead) {
		t.Fatal("LifetimeAcross admitted a stamp beyond the lead", err)
	}
}

// The observation window belongs to the reading clock and the session's
// expiry to its judging instant. A window that ends after the reading but
// before the judging instant still admits.
func TestSessionGetJudgesTheObservationWindowOnTheReading(t *testing.T) {
	service, request, clock, observed, _, _ := validationFixture(t)
	spec, _ := observed.Session.Bindings()
	clock.now = spec.IssuedAt.Add(-2 * time.Second)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(time.Second)
	result, err := service.Get(context.Background(), request)
	if err != nil || !result.Authenticated {
		t.Fatal("observation window still open on the reading was judged at the judging instant", err)
	}
	if err := result.ValidateAt(clock.now); err != nil {
		t.Fatal("admitted result failed revalidation", err)
	}
}

// A transferred child and its source, stamped on the primary's clocks, are
// still admitted when the target host trails those stamps.
func TestTransferredSessionGetJudgesStampsThroughTheBoundedLead(t *testing.T) {
	service, request, clock, source, config, _ := validationFixture(t)
	target, err := session.NewSessionTransferTarget("https://target.example", config.Audience, session.TransferResponseOnly)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.DigestForTransfer(config.LookupKeys[0], string(request.TenantID), target)
	if err != nil {
		t.Fatal(err)
	}
	child, err := session.PlanTransferredSession(source.Session, session.TransferredSessionPlan{
		Target: target, SessionID: "session-child", AuthorityScopeKey: "session:tenant-a:session-child", Lookup: digest,
	}, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	childSpec, _ := child.Bindings()
	sourceSpec, _ := source.Session.Bindings()
	clock.now = sourceSpec.IssuedAt.Add(-2 * time.Second)
	source.ReadStartedAt, source.ValidUntil = clock.now, clock.now.Add(19*time.Second)
	childRead := session.SessionObservation{Active: true, Session: child, Current: childSpec.Authority, ReadStartedAt: clock.now, ValidUntil: clock.now.Add(20 * time.Second)}
	query, err := session.NewTransferredSessionService(service, target, targetReader(func(context.Context, session.TransferredSessionLookup) (session.TransferredSessionObservation, error) {
		return session.TransferredSessionObservation{Source: *source, Child: childRead}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	request.Credential, err = session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := query.Get(t.Context(), request, "https://target.example")
	if err != nil || !accepted.Authenticated() || accepted.Record() != child {
		t.Fatal("transferred child refused 2s behind its primary stamps", err)
	}
	if err := accepted.ValidateAt("https://target.example", clock.now); err != nil {
		t.Fatal("admitted transferred child failed revalidation", err)
	}
}

// skewedGet returns a Get result admitted while the clock trails the session's
// stamps by 2s, as an application host behind the database clock.
func skewedGet(t *testing.T) (*session.SessionService, session.GetResult, *mutableIssueClock, *session.SessionObservation) {
	t.Helper()
	service, request, clock, observed, _, _ := validationFixture(t)
	spec, _ := observed.Session.Bindings()
	clock.now = spec.IssuedAt.Add(-2 * time.Second)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	result, err := service.Get(context.Background(), request)
	if err != nil || !result.Authenticated {
		t.Fatal("skewed Get not admitted", err)
	}
	return service, result, clock, observed
}

// Freshness pattern: RequireFresh judges freshness at the judging instant.
func TestRequireFreshJudgesStampsThroughTheBoundedLead(t *testing.T) {
	service, request, clock, observed, _, _ := validationFixture(t)
	spec, _ := observed.Session.Bindings()
	clock.now = spec.IssuedAt.Add(-2 * time.Second)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	policy, err := session.NewFreshnessPolicy(15 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := service.RequireFresh(context.Background(), request, policy)
	if err != nil || !fresh.Authenticated {
		t.Fatal("fresh session refused 2s behind its stamp", err)
	}
}

// Revoke pattern: preparing and validating a revoke-set judge the caller
// across clocks.
func TestRevokeSetJudgesCallerStampsThroughTheBoundedLead(t *testing.T) {
	service, caller, clock, _ := skewedGet(t)
	spec, _ := caller.Session.Bindings()
	command, err := session.NewRevokeOtherCommand(setBinding(spec, false), caller.Session, 100)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := service.PrepareRevokeSet(caller, command)
	if err != nil {
		t.Fatal("revoke-set preparation refused 2s behind the caller's stamp", err)
	}
	if err := prepared.Validate(service, clock.now); err != nil {
		t.Fatal("revoke-set validation refused 2s behind the caller's stamp", err)
	}
}

// Rotator pattern: a caller whose stamps lead the clock is judged across
// clocks; such a session is never yet due for refresh, so rotation defers
// rather than refusing it as unauthenticated.
func TestRotatorDefersCallerStampedAheadOfTheClock(t *testing.T) {
	service, request, clock, observed, config, _ := validationFixture(t)
	spec, _ := observed.Session.Bindings()
	clock.now = spec.IssuedAt.Add(-2 * time.Second)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	caller, err := service.Get(context.Background(), request)
	if err != nil || !caller.Authenticated {
		t.Fatal("skewed Get not admitted", err)
	}
	key := config.LookupKeys[0]
	cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	executor := &rotationExecutor{execute: func(_ context.Context, r session.RotationRequest) (session.RotationExecution, error) {
		return committedRotation(r), nil
	}, recover: func(_ context.Context, r session.RotationRequest) (session.RotationExecution, error) {
		return committedRotation(r), nil
	}}
	rotator, rotatorErr := session.NewSessionRotator(service, executor, session.RotationConfig{PolicyID: "session-policy", PolicyVersion: 1, MaximumDuration: time.Second, LookupKey: key, TokenSize: 32, Cookie: cookie})
	if rotatorErr != nil {
		t.Fatal(rotatorErr)
	}
	if _, err := rotator.Prepare(caller, "AQEBAQEBAQEBAQEBAQEBAQ", "rotation"); !errors.Is(err, session.ErrRotationDeferred) {
		t.Fatal("caller stamped ahead of the clock was not judged across clocks", err)
	}
}

// Cookie-cache pattern: storing an admitted result judges its session across
// clocks.
func TestCookieCachePutJudgesStampsThroughTheBoundedLead(t *testing.T) {
	service, request, clock, observed, _, _ := validationFixture(t)
	spec, _ := observed.Session.Bindings()
	clock.now = spec.IssuedAt.Add(-2 * time.Second)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	keys, err := keyring.New(map[string][]byte{"cache-v1": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, _ := envelope.NewService(keys)
	codec, err := session.NewEncryptedCacheCodec(service, crypto, session.EncryptedCacheConfig{Issuer: "issuer", Environment: "test", DeploymentEpoch: 1, KeyReference: "cache-v1", MaximumAge: 5 * time.Minute, MaximumBytes: 32768})
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.Get(context.Background(), request)
	if err != nil || !result.Authenticated {
		t.Fatal("skewed Get not admitted", err)
	}
	credential, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	companion, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_cache", SameSite: http.SameSiteLaxMode})
	cache, err := session.NewCookieCache(codec, session.CookieCacheConfig{Credential: credential, Cache: companion, MaximumCookieBytes: 3800})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Put(context.Background(), result); err != nil {
		t.Fatal("cookie cache refused a result 2s behind its stamp", err)
	}
}

// Rotation apply rechecks the prepared command on database time, while the
// rotator stamped the successor's activity on the application clock. Database
// time trailing that stamp within the bounded lead must not refuse it.
func TestValidateRotationAtJudgesTheSuccessorAcrossClocks(t *testing.T) {
	_, prepared, _, _, _, _ := rotationFixture(t)
	request, ok := prepared.Request()
	if !ok {
		t.Fatal("prepared rotation has no request")
	}
	command, ok := request.Command()
	if !ok {
		t.Fatal("prepared rotation has no command")
	}
	rotation, ok := command.Rotation()
	if !ok {
		t.Fatal("rotation command has no rotation")
	}
	successor, _ := rotation.Successor.Bindings()
	if err := command.ValidateRotationAt(successor.LastActivityAt.Add(-2 * time.Second)); err != nil {
		t.Fatal("database 2s behind the successor's activity refused:", err)
	}
	if err := command.ValidateRotationAt(successor.LastActivityAt.Add(-identity.MaximumStampLead - time.Nanosecond)); !errors.Is(err, session.ErrInvalidTime) {
		t.Fatal("database beyond the maximum lead not refused as invalid time:", err)
	}
}

// Issue admission passes database time to ValidateIssueAt, while a password
// sign-in stamped its proof and session on the application clock. The proof
// is judged at the same instant as the lifetime, so database time trailing
// the stamps within the bounded lead admits it.
func TestValidateIssueAtJudgesTheProofAtTheSessionInstant(t *testing.T) {
	spec := sessionSpec(t)
	a := authoritySpec()
	a.Session.Version = 1
	spec.Version = 1
	spec.Authority, _ = session.NewAuthoritySnapshot(a)
	spec.Authentication.Proof.IssuedAt = spec.IssuedAt
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	command, err := session.NewIssueCommand(issueBinding(spec), record)
	if err != nil {
		t.Fatal(err)
	}
	if err := command.ValidateIssueAt(spec.IssuedAt.Add(-2 * time.Second)); err != nil {
		t.Fatal("database 2s behind the proof stamp refused:", err)
	}
	if err := command.ValidateIssueAt(spec.IssuedAt.Add(-identity.MaximumStampLead - time.Nanosecond)); !errors.Is(err, session.ErrInvalidTime) {
		t.Fatal("database beyond the maximum lead not refused as invalid time:", err)
	}
	if err := command.ValidateIssueAt(spec.Authentication.Proof.ExpiresAt); !errors.Is(err, auth.ErrExpiredProof) {
		t.Fatal("proof expiry not judged at the reading:", err)
	}
}

// Validate judges the acceptance window on the clock of the service that
// accepted the result, whatever clock the caller reads.
func TestGetResultValidateUsesTheAcceptingServiceClock(t *testing.T) {
	service, request, clock, _, _, _ := validationFixture(t)
	result, err := service.Get(context.Background(), request)
	if err != nil || !result.Authenticated {
		t.Fatal("Get not admitted", err)
	}
	accepted := clock.now
	if err := result.Validate(); err != nil {
		t.Fatal("fresh result refused:", err)
	}
	clock.now = result.ValidUntil()
	if err := result.Validate(); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("result past its observation deadline admitted:", err)
	}
	clock.now = accepted.Add(-time.Nanosecond)
	if err := result.Validate(); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("clock before the acceptance admitted:", err)
	}
	if err := (session.GetResult{}).Validate(); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("zero result admitted:", err)
	}
	clock.now, clock.panicNow = accepted, true
	if err := result.Validate(); !errors.Is(err, session.ErrUnavailable) {
		t.Fatal("clock panic not reported as an operational fault:", err)
	}
}

// A listed session stamped on the database clock or another host within the
// bounded lead is listed as active; one beyond the lead fails the page.
func TestSessionListJudgesEntriesStampedAheadOfTheClock(t *testing.T) {
	for _, tc := range []struct {
		name string
		lead time.Duration
		ok   bool
	}{{"within the lead", 2 * time.Second, true}, {"beyond the lead", identity.MaximumStampLead + time.Second, false}} {
		t.Run(tc.name, func(t *testing.T) {
			reader, input, clock, observed, _, _ := validationFixture(t)
			record := listRecord(t, observed.Session, "a", func(s *session.SessionSpec) {
				s.IssuedAt = clock.now.Add(tc.lead)
				s.LastActivityAt = s.IssuedAt
			})
			pages := sessionPageReader(func(context.Context, session.SessionPageQuery) (session.SessionPage, error) {
				return session.SessionPage{Entries: []session.SessionListEntry{{Session: record}}}, nil
			})
			service, err := session.NewListService(reader, pages, session.ListConfig{Authorization: allowListPolicy(), PolicyRevision: 1, MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			out, err := service.List(context.Background(), session.ListRequest{TenantID: input.TenantID, Credential: input.Credential, CorrelationID: "skew-list", Limit: 1})
			if !tc.ok {
				if !errors.Is(err, session.ErrUnavailable) || len(out.Sessions) != 0 {
					t.Fatal("entry beyond the lead listed:", err)
				}
				return
			}
			if err != nil || len(out.Sessions) != 1 || out.Sessions[0].Inactive {
				t.Fatal("entry 2s ahead of the clock not listed as active:", err)
			}
		})
	}
}

// A session-set preparation validates each original admission on the clock
// that accepted it, so a database reading that trails that clock cannot
// refuse it; zero denies and a clock panic is an operational fault.
func TestSessionSetTransitionValidateUsesTheAcceptingServiceClock(t *testing.T) {
	f := openSetFixture(t, 2)
	transition, err := f.selector.PrepareEnrollment(f.empty, testSetOrigin, session.SessionSetAuthorization{}, f.proofs[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := transition.ValidateAt(f.clock.now.Add(-2 * time.Second)); err == nil {
		t.Fatal("reading before the acceptance admitted by ValidateAt")
	}
	if err := transition.Validate(); err != nil {
		t.Fatal("fresh preparation refused:", err)
	}
	if err := (session.SessionSetTransition{}).Validate(); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("zero preparation admitted:", err)
	}
	f.clock.panicNow = true
	if err := transition.Validate(); !errors.Is(err, session.ErrUnavailable) {
		t.Fatal("clock panic not reported as an operational fault:", err)
	}
}

// Bearer and transfer sources validate on the clock that prepared them, so a
// database reading that trails it cannot refuse them; zero denies and a clock
// panic is an operational fault.
func TestPreparedSourcesValidateOnTheAcceptingServiceClock(t *testing.T) {
	type source interface {
		ValidateAt(time.Time) error
		Validate() error
	}
	prepare := map[string]func(t *testing.T, service *session.SessionService, get session.GetResult) (source, source){
		"bearer issuance": func(t *testing.T, service *session.SessionService, get session.GetResult) (source, source) {
			target, authorize := bearerAuthorizationRequest(t, get.Session)
			got, err := service.PrepareBearerIssuanceSource(get, target, authorize)
			if err != nil {
				t.Fatal(err)
			}
			return got, session.BearerIssuanceSource{}
		},
		"session transfer": func(t *testing.T, service *session.SessionService, get session.GetResult) (source, source) {
			spec, _ := get.Session.Bindings()
			target, err := session.NewSessionTransferTarget("https://target.example", spec.Audience, session.TransferResponseOnly)
			if err != nil {
				t.Fatal(err)
			}
			got, err := service.PrepareTransferSource(get, target)
			if err != nil {
				t.Fatal(err)
			}
			return got, session.SessionTransferSource{}
		},
	}
	for name, build := range prepare {
		t.Run(name, func(t *testing.T) {
			service, request, clock, _, _, _ := validationFixture(t)
			get, err := service.Get(t.Context(), request)
			if err != nil || !get.Authenticated {
				t.Fatal("source not admitted", err)
			}
			got, zero := build(t, service, get)
			if err := got.ValidateAt(clock.now.Add(-2 * time.Second)); err == nil {
				t.Fatal("reading before the preparation admitted by ValidateAt")
			}
			if err := got.Validate(); err != nil {
				t.Fatal("fresh source refused:", err)
			}
			if err := zero.Validate(); !errors.Is(err, session.ErrUnauthenticated) {
				t.Fatal("zero source admitted:", err)
			}
			clock.panicNow = true
			if err := got.Validate(); !errors.Is(err, session.ErrUnavailable) {
				t.Fatal("clock panic not reported as an operational fault:", err)
			}
		})
	}
}
