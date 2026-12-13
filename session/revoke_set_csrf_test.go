package session_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

type csrfSetExecutor struct{ setExecutor }

func (csrfSetExecutor) ExecuteRevokeSet(context.Context, session.RevokeSetRequest) (session.RevokeSetExecutionResult, error) {
	return session.RevokeSetExecutionResult{}, errors.New("wrong legacy execution profile")
}

func (f csrfSetExecutor) ExecuteRevokeSetWithCSRF(ctx context.Context, r session.RevokeSetRequest) (session.RevokeSetExecutionResult, error) {
	return f.setExecutor(ctx, r)
}

func cookieSetService(t *testing.T, reader *session.SessionService, executor session.RevokeSetExecutor, keys []session.CSRFKey) *session.CookieSetRevocationService {
	t.Helper()
	base, err := session.NewSetRevocationService(reader, executor, session.SetRevocationConfig{PolicyID: "policy", PolicyVersion: 1, MaximumSessions: 100, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	service, err := session.NewCookieSetRevocationService(base, keys)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func cookieSetReceipt(t *testing.T, r session.RevokeSetRequest, outcome identity.CommitOutcome) session.RevokeSetExecutionResult {
	t.Helper()
	command, _ := r.Command()
	set, _ := command.RevokeSet()
	spec, _ := set.Caller.Bindings()
	vector, _ := spec.Authority.Bindings()
	op := session.RevokeOtherOperation()
	if set.Binding.OperationID == session.RevokeAllOperation().OperationID {
		op = session.RevokeAllOperation()
	}
	result := session.RevokeSetExecutionResult{Receipt: identity.CommandResult{Binding: set.Binding, Outcome: outcome, Feature: &identity.FeatureReceipt{Operation: op}}}
	if outcome == identity.CommitOutcomeCommitted {
		result.Receipt.AuditEventID = "audit"
		result.Receipt.Feature.BeforeVersion, result.Receipt.Feature.AfterVersion = spec.Version, spec.Version+1
		result.RevokedCount, result.SubjectVersion, result.CurrentSessionRevoked = 2, vector.User.Version, set.IncludeCurrent
	}
	if outcome == identity.CommitOutcomeInProgress {
		result.Receipt.RetryAfter = time.Second
	}
	return result
}

func TestCookieRevokeSetCarriesOriginalCSRFAndExactOutcome(t *testing.T) {
	for _, mode := range []string{"other", "all-preserve", "all-include"} {
		t.Run(mode, func(t *testing.T) {
			reader, get, clock, observed, token, key := cookieSignOutFixture(t)
			spec, _ := observed.Session.Bindings()
			vector, _ := spec.Authority.Bindings()
			calls := 0
			service := cookieSetService(t, reader, csrfSetExecutor{setExecutor(func(ctx context.Context, request session.RevokeSetRequest) (session.RevokeSetExecutionResult, error) {
				calls++
				csrf, present := request.CSRFToken()
				if !present || request.Validate(reader, clock.now) != nil || request.Caller() != observed.Session {
					t.Fatal("original caller/token custody lost")
				}
				if err := observed.Session.CSRFState().Check(session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, csrf, key); err != nil {
					t.Fatal("wrong token retained", err)
				}
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > request.ValidUntil().Sub(clock.now) {
					t.Fatal("executor outlives original admission")
				}
				return cookieSetReceipt(t, request, identity.CommitOutcomeCommitted), nil
			})}, []session.CSRFKey{key})
			b := setBinding(spec, mode != "other")
			var result session.RevokeSetResult
			var err error
			if mode == "other" {
				result, err = service.RevokeOther(context.Background(), session.RevokeOtherInput{TenantID: get.TenantID, Credential: get.Credential, CommandID: b.CommandID, CorrelationID: b.CorrelationID}, token)
			} else {
				result, err = service.RevokeAll(context.Background(), session.RevokeAllInput{TenantID: get.TenantID, Credential: get.Credential, CommandID: b.CommandID, CorrelationID: b.CorrelationID, IncludeCurrent: mode == "all-include", ExpectedSubjectVersion: vector.User.Version}, token)
			}
			if err != nil || calls != 1 || result.CommitOutcome != identity.CommitOutcomeCommitted || result.RevokedCount != 2 || result.SubjectVersion != vector.User.Version || result.SessionVersion != spec.Version+1 || result.CurrentSessionRevoked != (mode == "all-include") || result.Recovery.RecordID != spec.SessionID {
				t.Fatal("exact committed result lost", result.CommitOutcome, err)
			}
			if _, err := token.Reveal(); err != nil {
				t.Fatal("admission consumed token reveal custody", err)
			}
		})
	}
}

func TestCookieRevokeSetRequiresExplicitExecutorAndImmutableNamedKeys(t *testing.T) {
	reader, get, _, observed, token, key := cookieSignOutFixture(t)
	base, _ := session.NewSetRevocationService(reader, setExecutor(func(context.Context, session.RevokeSetRequest) (session.RevokeSetExecutionResult, error) {
		t.Fatal("legacy executor selected by strict cookie service")
		return session.RevokeSetExecutionResult{}, nil
	}), session.SetRevocationConfig{PolicyID: "policy", PolicyVersion: 1, MaximumSessions: 100, MaximumDuration: time.Second})
	if service, err := session.NewCookieSetRevocationService(base, []session.CSRFKey{key}); err == nil || service != nil {
		t.Fatal("legacy executor accepted")
	}
	strict, _ := session.NewSetRevocationService(reader, csrfSetExecutor{setExecutor(func(_ context.Context, r session.RevokeSetRequest) (session.RevokeSetExecutionResult, error) {
		return cookieSetReceipt(t, r, identity.CommitOutcomeCommitted), nil
	})}, session.SetRevocationConfig{PolicyID: "policy", PolicyVersion: 1, MaximumSessions: 100, MaximumDuration: time.Second})
	newer, _ := session.NewCSRFKey(4, []byte(strings.Repeat("n", 32)))
	wrong, _ := session.NewCSRFKey(3, []byte(strings.Repeat("z", 32)))
	for _, keys := range [][]session.CSRFKey{nil, {}, {{}}, {key, key}, {key, wrong}, {key, newer, key, newer, key}} {
		if service, err := session.NewCookieSetRevocationService(strict, keys); err == nil || service != nil {
			t.Fatal("invalid key selection accepted")
		}
	}
	if _, err := session.NewCookieSetRevocationService(nil, []session.CSRFKey{key}); err == nil {
		t.Fatal("nil base accepted")
	}
	spec, _ := observed.Session.Bindings()
	b := setBinding(spec, false)
	input := session.RevokeOtherInput{TenantID: get.TenantID, Credential: get.Credential, CommandID: b.CommandID, CorrelationID: b.CorrelationID}
	for _, keys := range [][]session.CSRFKey{{newer}, {wrong}} {
		service, err := session.NewCookieSetRevocationService(strict, keys)
		if err != nil {
			t.Fatal(err)
		}
		result, err := service.RevokeOther(context.Background(), input, token)
		if !errors.Is(err, session.ErrCSRFDenied) || result.CommitOutcome != identity.CommitOutcomeInvalid || result.Recovery != (identity.RecoveryQuery{}) {
			t.Fatal("unknown/wrong named key reached mutation", err)
		}
	}
	keys := []session.CSRFKey{newer, key}
	service, _ := session.NewCookieSetRevocationService(strict, keys)
	keys[1] = wrong
	if result, err := service.RevokeOther(context.Background(), input, token); err != nil || result.CommitOutcome != identity.CommitOutcomeCommitted || !service.Configured() {
		t.Fatal("caller slice changed frozen key selection", err)
	}
	if _, err := json.Marshal(service); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("service serialized")
	}
	if _, err := service.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) || !strings.Contains(fmt.Sprintf("%#v", service), "redacted") {
		t.Fatal("service disclosed runtime custody")
	}
	for _, service := range []*session.CookieSetRevocationService{nil, {}} {
		if service.Configured() {
			t.Fatal("zero service configured")
		}
	}
}

func TestCookieRevokeSetPreparedRequestPreservesCustodyDeadlineAndSecrets(t *testing.T) {
	reader, get, clock, observed, token, key := cookieSignOutFixture(t)
	caller, err := reader.Get(context.Background(), get)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := observed.Session.Bindings()
	command, _ := session.NewRevokeOtherCommand(setBinding(spec, false), observed.Session, 100)
	legacy, _ := reader.PrepareRevokeSet(caller, command)
	request, err := reader.PrepareRevokeSetWithCSRF(caller, command, token, key)
	if err != nil || !request.ValidUntil().Equal(legacy.ValidUntil()) || request.Caller() != caller.Session {
		t.Fatal("CSRF preparation renewed/substituted caller", err)
	}
	for _, absent := range []session.RevokeSetRequest{{}, legacy} {
		if _, present := absent.CSRFToken(); present {
			t.Fatal("zero/legacy request invented CSRF custody")
		}
	}
	if _, err := json.Marshal(request); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("request serialized")
	}
	if _, err := request.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) || !strings.Contains(fmt.Sprintf("%#v", request), "redacted") {
		t.Fatal("request disclosed custody")
	}
	if _, err := reader.PrepareRevokeSetWithCSRF(session.GetResult{Authenticated: true, Session: caller.Session}, command, token, key); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("structural caller admitted", err)
	}
	copy := request
	clock.now = request.ValidUntil()
	if copy.Validate(reader, clock.now) == nil || request.Validate(reader, clock.now) == nil {
		t.Fatal("copy extended original deadline")
	}
	if _, err := reader.PrepareRevokeSetWithCSRF(caller, command, token, key); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("expired caller prepared mutation", err)
	}
}

func TestCookieRevokeSetRejectsMissingCSRFTransportAndAuthorityBeforeExecution(t *testing.T) {
	for _, mode := range []string{"token", "wrong-token", "stored-state", "bearer", "inactive", "subject-cas", "nil-context"} {
		t.Run(mode, func(t *testing.T) {
			reader, get, _, observed, token, key := cookieSignOutFixture(t)
			spec, _ := observed.Session.Bindings()
			vector, _ := spec.Authority.Bindings()
			service := cookieSetService(t, reader, csrfSetExecutor{setExecutor(func(context.Context, session.RevokeSetRequest) (session.RevokeSetExecutionResult, error) {
				t.Fatal("invalid caller/token reached mutation")
				return session.RevokeSetExecutionResult{}, nil
			})}, []session.CSRFKey{key})
			b := setBinding(spec, true)
			input := session.RevokeAllInput{TenantID: get.TenantID, Credential: get.Credential, CommandID: b.CommandID, CorrelationID: b.CorrelationID, ExpectedSubjectVersion: vector.User.Version}
			ctx := context.Background()
			want := session.ErrCSRFDenied
			switch mode {
			case "token":
				token = session.CSRFToken{}
			case "wrong-token":
				token, _ = session.NewCSRFToken()
			case "stored-state":
				observed.Session, _ = session.NewSession(spec)
			case "bearer":
				bearer, _ := session.ParseToken(tokenFixture(32))
				input.Credential, _ = session.NewCredential(session.CredentialBearer, bearer)
				want = session.ErrInvalidInput
			case "inactive":
				observed.Active = false
				want = session.ErrUnauthenticated
			case "subject-cas":
				input.ExpectedSubjectVersion++
			case "nil-context":
				ctx = nil
				want = session.ErrInvalidInput
			}
			result, err := service.RevokeAll(ctx, input, token)
			var conflict identity.ConflictError
			if mode == "subject-cas" {
				if !errors.As(err, &conflict) {
					t.Fatal("subject CAS ignored", err)
				}
			} else if !errors.Is(err, want) {
				t.Fatal("invalid input classification", err)
			}
			if result.CommitOutcome != identity.CommitOutcomeInvalid || result.Recovery != (identity.RecoveryQuery{}) || result.RevokedCount != 0 {
				t.Fatal("denied input gained execution outcome")
			}
		})
	}
}

func TestCookieRevokeSetPreparationCannotAcquireCookieCustodyOrRefreshFreshness(t *testing.T) {
	reader, get, clock, observed, token, key := cookieSignOutFixture(t)
	spec, _ := observed.Session.Bindings()
	lookupKey, _ := session.NewDigestKey(1, make([]byte, 32))
	bearer, _ := session.ParseToken(tokenFixture(32))
	spec.Lookup, _ = bearer.Digest(lookupKey, string(spec.TenantID))
	state, _ := token.Digest(key, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	observed.Session, _ = session.NewSessionWithCSRF(spec, state)
	get.Credential, _ = session.NewCredential(session.CredentialBearer, bearer)
	caller, err := reader.Get(context.Background(), get)
	if err != nil || !caller.Authenticated {
		t.Fatal("bearer fixture", err)
	}
	command, _ := session.NewRevokeOtherCommand(setBinding(spec, false), observed.Session, 100)
	if _, err := reader.PrepareRevokeSet(caller, command); err != nil {
		t.Fatal("ordinary bearer profile changed", err)
	}
	if _, err := reader.PrepareRevokeSetWithCSRF(caller, command, token, key); !errors.Is(err, session.ErrCSRFDenied) {
		t.Fatal("bearer acquired cookie custody", err)
	}
	get.Credential, _ = session.NewCredential(session.CredentialCookie, bearer)
	policy, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: 24 * time.Hour, IdleTTL: 24 * time.Hour, RefreshAfter: 12 * time.Hour, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	spec.Remember = policy
	observed.Session, err = session.NewSessionWithCSRF(spec, state)
	if err != nil {
		t.Fatal(err)
	}
	boundary := spec.Authentication.Proof.IssuedAt.Add(15 * time.Minute)
	clock.now = boundary.Add(-5 * time.Second)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	caller, err = reader.Get(context.Background(), get)
	if err != nil || !caller.Authenticated {
		t.Fatal("freshness fixture", err)
	}
	command, _ = session.NewRevokeOtherCommand(setBinding(spec, false), observed.Session, 100)
	request, err := reader.PrepareRevokeSetWithCSRF(caller, command, token, key)
	if err != nil || !request.ValidUntil().Equal(boundary) || !caller.ValidUntil().After(boundary) {
		t.Fatal("strict preparation renewed freshness", err)
	}
	clock.now = boundary
	if !errors.Is(request.Validate(reader, clock.now), session.ErrFreshnessRequired) {
		t.Fatal("strict request survived exclusive freshness deadline")
	}
	if _, err := reader.PrepareRevokeSetWithCSRF(caller, command, token, key); !errors.Is(err, session.ErrFreshnessRequired) {
		t.Fatal("strict reprepare renewed freshness", err)
	}
}

func TestCookieRevokeSetConcurrentCallsPreserveSharedTokenCustody(t *testing.T) {
	reader, get, _, observed, token, key := cookieSignOutFixture(t)
	spec, _ := observed.Session.Bindings()
	service := cookieSetService(t, reader, csrfSetExecutor{setExecutor(func(_ context.Context, request session.RevokeSetRequest) (session.RevokeSetExecutionResult, error) {
		csrf, present := request.CSRFToken()
		if !present || observed.Session.CSRFState().Check(session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, csrf, key) != nil {
			t.Error("concurrent custody lost")
		}
		return cookieSetReceipt(t, request, identity.CommitOutcomeCommitted), nil
	})}, []session.CSRFKey{key})
	b := setBinding(spec, false)
	input := session.RevokeOtherInput{TenantID: get.TenantID, Credential: get.Credential, CommandID: b.CommandID, CorrelationID: b.CorrelationID}
	var calls sync.WaitGroup
	for range 16 {
		calls.Go(func() {
			if result, err := service.RevokeOther(context.Background(), input, token); err != nil || result.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Error("concurrent strict call failed", err)
			}
		})
	}
	calls.Wait()
	if _, err := token.Reveal(); err != nil {
		t.Fatal("concurrent admission consumed original token reveal", err)
	}
}

func TestCookieRevokeSetLeavesLegacyCookieAndBearerDispatchUnchanged(t *testing.T) {
	for _, kind := range []session.CredentialKind{session.CredentialCookie, session.CredentialBearer} {
		t.Run(fmt.Sprint(uint8(kind)), func(t *testing.T) {
			reader, get, _, observed, _, _ := cookieSignOutFixture(t)
			spec, _ := observed.Session.Bindings()
			lookupKey, _ := session.NewDigestKey(1, make([]byte, 32))
			bearer, _ := session.ParseToken(tokenFixture(32))
			spec.Lookup, _ = bearer.Digest(lookupKey, string(spec.TenantID))
			observed.Session, _ = session.NewSession(spec)
			get.Credential, _ = session.NewCredential(kind, bearer)
			base, err := session.NewSetRevocationService(reader, setExecutor(func(_ context.Context, request session.RevokeSetRequest) (session.RevokeSetExecutionResult, error) {
				if _, present := request.CSRFToken(); present {
					t.Fatal("legacy profile acquired cookie-CSRF request custody")
				}
				return session.RevokeSetExecutionResult{}, session.ErrCSRFDenied
			}), session.SetRevocationConfig{PolicyID: "policy", PolicyVersion: 1, MaximumSessions: 100, MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			b := setBinding(spec, false)
			result, err := base.RevokeOther(context.Background(), session.RevokeOtherInput{TenantID: get.TenantID, Credential: get.Credential, CommandID: b.CommandID, CorrelationID: b.CorrelationID})
			var unknown identity.UnknownCommitError
			if result.CommitOutcome != identity.CommitOutcomeUnknown || !errors.As(err, &unknown) || result.Recovery.RecordID != spec.SessionID {
				t.Fatal("legacy dependency outcome classification changed", result.CommitOutcome, err)
			}
		})
	}
}

func TestCookieRevokeSetPreservesSettledAndAmbiguousExecutionOutcomes(t *testing.T) {
	for _, mode := range []string{"pre-reservation-csrf", "unknown-csrf", "notcommitted", "conflict", "inprogress", "metadata-failure", "committed-error", "cancelled", "panic"} {
		t.Run(mode, func(t *testing.T) {
			reader, get, _, observed, token, key := cookieSignOutFixture(t)
			spec, _ := observed.Session.Bindings()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			want := identity.CommitOutcomeCommitted
			service := cookieSetService(t, reader, csrfSetExecutor{setExecutor(func(_ context.Context, request session.RevokeSetRequest) (session.RevokeSetExecutionResult, error) {
				switch mode {
				case "pre-reservation-csrf":
					want = identity.CommitOutcomeInvalid
					return session.RevokeSetExecutionResult{}, session.ErrCSRFDenied
				case "unknown-csrf":
					want = identity.CommitOutcomeUnknown
					return cookieSetReceipt(t, request, want), session.ErrCSRFDenied
				case "notcommitted":
					want = identity.CommitOutcomeNotCommitted
				case "conflict":
					want = identity.CommitOutcomeConflict
				case "inprogress":
					want = identity.CommitOutcomeInProgress
				case "metadata-failure":
					result := cookieSetReceipt(t, request, want)
					result.RevokedCount, result.SubjectVersion, result.CurrentSessionRevoked = 0, 0, false
					return result, errors.New("private metadata detail")
				case "committed-error":
					return cookieSetReceipt(t, request, want), errors.New("private dependency detail")
				case "cancelled":
					cancel()
				case "panic":
					want = identity.CommitOutcomeUnknown
					panic("private panic detail")
				}
				return cookieSetReceipt(t, request, want), nil
			})}, []session.CSRFKey{key})
			b := setBinding(spec, false)
			result, err := service.RevokeOther(ctx, session.RevokeOtherInput{TenantID: get.TenantID, Credential: get.Credential, CommandID: b.CommandID, CorrelationID: b.CorrelationID}, token)
			if err == nil || strings.Contains(err.Error(), "private") || result.CommitOutcome != want || result.RevokedCount != 0 || result.SubjectVersion != 0 || result.SessionVersion != 0 || result.CurrentSessionRevoked || result.Recovery.RecordID != spec.SessionID {
				t.Fatal("settled/ambiguous outcome lost or failed call disclosed success", result.CommitOutcome, err)
			}
			if mode == "pre-reservation-csrf" && !errors.Is(err, session.ErrCSRFDenied) {
				t.Fatal("pre-reservation denial lost", err)
			}
			if mode == "unknown-csrf" {
				var unknown identity.UnknownCommitError
				if !errors.As(err, &unknown) {
					t.Fatal("CSRF error erased an existing unknown receipt", err)
				}
			}
		})
	}
}
