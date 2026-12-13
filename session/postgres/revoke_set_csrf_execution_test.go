package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func cookieSetRequestFixture(t *testing.T, all, include bool) (session.RevokeSetRequest, *session.SessionService, session.CSRFToken, session.CSRFKey) {
	t.Helper()
	one, _, csrf, key := revokeCSRFRequestFixture(t, true)
	source := one.Caller()
	spec, _ := source.Bindings()
	now := spec.IssuedAt.Add(time.Second)
	lookup, _ := session.NewDigestKey(1, make([]byte, 32))
	token, _ := session.NewToken(32)
	spec.Lookup, _ = token.Digest(lookup, string(spec.TenantID))
	source, err := session.NewSessionWithCSRF(spec, source.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	reader := revokeTestReader{session.SessionObservation{Session: source, Current: spec.Authority, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}}
	service, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: spec.Audience, Clock: issueTestClock{now: now}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}})
	if err != nil {
		t.Fatal(err)
	}
	credential, _ := session.NewCredential(session.CredentialCookie, token)
	caller, err := service.Get(context.Background(), session.GetRequest{TenantID: spec.TenantID, Credential: credential})
	if err != nil || !caller.Authenticated {
		t.Fatal("cookie admission", err)
	}
	b := revokeBinding()
	op := session.RevokeOtherOperation()
	if all {
		op = session.RevokeAllOperation()
	}
	b.OperationID, b.SchemaID, b.RecordID = op.OperationID, op.SchemaID, spec.SessionID
	var command session.SessionCommand
	if all {
		command, err = session.NewRevokeAllCommand(b, source, include, 100)
	} else {
		command, err = session.NewRevokeOtherCommand(b, source, 100)
	}
	if err != nil {
		t.Fatal(err)
	}
	request, err := service.PrepareRevokeSetWithCSRF(caller, command, csrf, key)
	if err != nil {
		t.Fatal(err)
	}
	return request, service, csrf, key
}

func TestNativeCookieRevokeSetRejectsIncompleteProfile(t *testing.T) {
	key, _ := session.NewCSRFKey(7, []byte("independent-test-csrf-material-32bytes"))
	for _, keys := range [][]session.CSRFKey{nil, {{}}, {key, key}, {key, key, key, key, key}, {key}} {
		if e, err := NewCookieRevokeSetExecutor(nil, RevokeSetExecutorConfig{}, keys); e != nil || err == nil {
			t.Fatal("incomplete strict configuration accepted")
		}
	}
	var executor *CookieRevokeSetExecutor
	for _, run := range []func(context.Context, session.RevokeSetRequest) (session.RevokeSetExecutionResult, error){executor.ExecuteRevokeSet, executor.ExecuteRevokeSetWithCSRF} {
		if out, err := run(context.Background(), session.RevokeSetRequest{}); err == nil || out.Receipt.Outcome != identity.CommitOutcomeInvalid || out.RevokedCount != 0 {
			t.Fatal("zero strict executor executed")
		}
	}
	if _, err := executor.RecoverRevokeSetCommand(context.Background(), identity.RecoveryQuery{}, authorization.DecisionContext{}); err == nil {
		t.Fatal("zero recovery acquired history")
	}
	e := CookieRevokeSetExecutor{}
	if fmt.Sprintf("%+v", e) != "postgres.CookieRevokeSetExecutor(redacted)" {
		t.Fatal("runtime not redacted")
	}
	if _, err := json.Marshal(e); err == nil {
		t.Fatal("runtime serialized")
	}
	if _, err := e.MarshalText(); err == nil {
		t.Fatal("runtime text serialized")
	}
}

func TestLegacyRevokeSetRejectsCSRFCustodyBeforeIO(t *testing.T) {
	request, service, _, _ := cookieSetRequestFixture(t, false, false)
	spec, _ := request.Caller().Bindings()
	legacy := &RevokeSetExecutor{owned: &IssueExecutor{clock: issueTestClock{now: spec.IssuedAt}}, sessions: service}
	out, err := legacy.ExecuteRevokeSet(context.Background(), request)
	if !errors.Is(err, session.ErrCSRFDenied) || out.Receipt.Outcome != identity.CommitOutcomeInvalid {
		t.Fatal("legacy profile admitted cookie custody", err)
	}
}

func TestNativeCookieRevokeSetRejectsLegacyOrExpiredCustodyBeforeIO(t *testing.T) {
	request, service, _, key := cookieSetRequestFixture(t, false, false)
	legacyRequest := setRequestFixture(t, false, false)
	e := &RevokeSetExecutor{owned: &IssueExecutor{}, sessions: service}
	if out, err := e.executeRevokeSet(context.Background(), legacyRequest, []session.CSRFKey{key}); !errors.Is(err, session.ErrCSRFDenied) || out.Receipt.Outcome != identity.CommitOutcomeInvalid {
		t.Fatal("strict execution admitted legacy custody", err)
	}
	e.owned.clock = issueTestClock{now: request.ValidUntil()}
	if out, err := e.executeRevokeSet(context.Background(), request, []session.CSRFKey{key}); !errors.Is(err, session.ErrUnauthenticated) || out.Receipt.Outcome != identity.CommitOutcomeInvalid {
		t.Fatal("exclusive original admission expiry was renewed", err)
	}
	spec, _ := request.Caller().Bindings()
	e.owned.clock = issueTestClock{now: spec.IssuedAt.Add(time.Second)}
	wrong, _ := session.NewCSRFKey(key.Version(), []byte("different-independent-key-material"))
	if out, err := e.executeRevokeSet(context.Background(), request, []session.CSRFKey{wrong}); !errors.Is(err, session.ErrCSRFDenied) || out.Receipt.Outcome != identity.CommitOutcomeInvalid {
		t.Fatal("strict execution admitted substituted named key", err)
	}
}

func TestNativeCookieRevokeSetMappingRetainsStrictProfile(t *testing.T) {
	for _, mode := range []string{"other", "all-preserve", "all-include"} {
		t.Run(mode, func(t *testing.T) {
			request, _, _, _ := cookieSetRequestFixture(t, mode != "other", mode == "all-include")
			mapped, err := MapRevokeSetRequest(request)
			if err != nil {
				t.Fatal(err)
			}
			if !revokeSetCSRFRequired(mapped) {
				t.Fatal("strict intent lost CSRF profile")
			}
			if _, until, err := nativeRevokeSet(mapped); err != nil || !until.Equal(request.ValidUntil()) {
				t.Fatal("strict mapping lost custody deadline", err)
			}
			projection, _ := mapped.Feature()
			for i, f := range projection.Fields {
				if f.Name == "caller.csrf-required" {
					projection.Fields[i].Value.Bool = false
					bad, err := identity.NewFeatureCommand(projection)
					if err != nil {
						t.Fatal(err)
					}
					if _, _, err := nativeRevokeSet(bad); err == nil {
						t.Fatal("false strict marker downgraded")
					}
				}
			}
		})
	}
}

func TestNativeCookieRevokeSetSurvivorRetainsOriginalCSRF(t *testing.T) {
	request, _, token, key := cookieSetRequestFixture(t, false, false)
	successor, err := cookieRevokeSetSuccessor(request.Caller(), &revokeCSRFInput{token: token, key: key})
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := successor.Bindings()
	if err := successor.CSRFState().Check(session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, token, key); err != nil {
		t.Fatal("surviving source lost the original CSRF token", err)
	}
}
