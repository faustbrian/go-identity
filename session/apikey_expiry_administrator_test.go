package session_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestAPIKeyExpiryAdministratorRetainsExactOriginalCustody(t *testing.T) {
	f := apiKeyExpiryAdministratorFixture(t)
	caller := f.get(t)
	prepared, err := f.service.PrepareAPIKeyExpiryAdministrator(caller, f.binding, f.token, f.key)
	if err != nil {
		t.Fatal("original ordinary password/TOTP cookie denied", err)
	}
	bound, ok := prepared.Binding()
	if !ok || bound != f.binding || prepared.Caller() != caller.Session || !prepared.ValidUntil().Equal(caller.ValidUntil()) || prepared.Validate(f.service, f.clock.now) != nil {
		t.Fatal("exact batch, caller or original deadline changed")
	}
	foreign, err := session.NewSessionService(f.reader, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Validate(foreign, f.clock.now) == nil {
		t.Fatal("foreign service adopted original administrator custody")
	}
	spec, _ := caller.Session.Bindings()
	csrf := session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}
	if caller.Session.CSRFState().Check(csrf, prepared.CSRFToken(), f.key) != nil {
		t.Fatal("native owner lost the original opaque synchronizer")
	}
	bound.UserID = "other-user"
	unchanged, _ := prepared.Binding()
	if unchanged != f.binding {
		t.Fatal("returned binding changed retained command")
	}
	copy := prepared
	f.clock.now = caller.ValidUntil().Add(-time.Nanosecond)
	if copy.Validate(f.service, f.clock.now) != nil || !copy.ValidUntil().Equal(caller.ValidUntil()) {
		t.Fatal("copy changed original exclusive admission")
	}
	f.clock.now = caller.ValidUntil()
	if !errors.Is(prepared.Validate(f.service, f.clock.now), session.ErrUnauthenticated) || copy.Validate(f.service, f.clock.now) == nil {
		t.Fatal("exclusive original deadline was renewed")
	}
	if _, err := f.service.PrepareAPIKeyExpiryAdministrator(caller, f.binding, f.token, f.key); err == nil {
		t.Fatal("repreparation renewed expired original custody")
	}
	f.observed.ReadStartedAt, f.observed.ValidUntil = f.clock.now, f.clock.now.Add(20*time.Second)
	later := f.get(t)
	if !later.ValidUntil().After(prepared.ValidUntil()) || prepared.Validate(f.service, f.clock.now) == nil || !prepared.ValidUntil().Equal(caller.ValidUntil()) {
		t.Fatal("a later independent observation renewed original custody")
	}
	for _, value := range []session.APIKeyExpiryAdministrator{prepared, {}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, value); got != "session.APIKeyExpiryAdministrator(redacted)" {
				t.Fatal("format exposed administrator custody")
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("custody serialized as JSON", err)
		}
		if _, err := value.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("custody serialized as text", err)
		}
	}
	var zero session.APIKeyExpiryAdministrator
	if _, ok := zero.Binding(); ok || zero.Caller() != (session.Session{}) || !zero.ValidUntil().IsZero() || zero.Validate(f.service, f.clock.now) == nil {
		t.Fatal("zero custody admitted or disclosed state")
	}
	if zero.Caller().CSRFState().Check(csrf, zero.CSRFToken(), f.key) == nil {
		t.Fatal("zero custody supplied a synchronizer")
	}
}

func TestAPIKeyExpiryAdministratorFreshnessBoundariesRemainExclusive(t *testing.T) {
	for _, mode := range []string{"factor", "primary"} {
		t.Run(mode, func(t *testing.T) {
			f := apiKeyExpiryAdministratorFixture(t)
			deadline := f.factor.VerifiedAt.Add(15 * time.Minute)
			if mode == "primary" {
				policy, _ := f.spec.Remember.Bindings()
				policy.FreshFor = 15 * time.Minute
				var err error
				f.spec.Remember, err = session.NewRememberPolicy(policy)
				if err != nil {
					t.Fatal(err)
				}
				f.factor.Remember = policy
				f.setPasswordRecord(t)
				deadline = f.spec.Authentication.Proof.IssuedAt.Add(policy.FreshFor)
			}
			f.clock.now = deadline.Add(-time.Nanosecond)
			f.observed.ReadStartedAt, f.observed.ValidUntil = f.clock.now, f.clock.now.Add(20*time.Second)
			caller := f.get(t)
			prepared, err := f.service.PrepareAPIKeyExpiryAdministrator(caller, f.binding, f.token, f.key)
			if err != nil || prepared.Validate(f.service, f.clock.now) != nil {
				t.Fatal("still-fresh original administrator denied", err)
			}
			f.clock.now = deadline
			if prepared.Validate(f.service, f.clock.now) == nil {
				t.Fatal("exclusive authentication freshness deadline admitted")
			}
		})
	}
}

func TestAPIKeyExpiryAdministratorRejectsOtherCommands(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*identity.CommandBinding)
	}{
		{"operation", func(b *identity.CommandBinding) { b.OperationID = "identity.apikey.revoke" }},
		{"schema", func(b *identity.CommandBinding) { b.SchemaID = "apikey-revoke-v1" }},
		{"schema version", func(b *identity.CommandBinding) { b.SchemaVersion++ }},
		{"omitted record", func(b *identity.CommandBinding) { b.RecordID = "" }},
		{"other batch", func(b *identity.CommandBinding) { b.RecordID = "AgICAgICAgICAgICAgICAg" }},
		{"API-key actor", func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectAPIKey }},
		{"service actor", func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount }},
		{"other actor", func(b *identity.CommandBinding) { b.ActorID = "other-user" }},
		{"other user", func(b *identity.CommandBinding) { b.UserID = "other-user" }},
		{"other tenant", func(b *identity.CommandBinding) { b.TenantID = "other-tenant" }},
		{"policy version", func(b *identity.CommandBinding) { b.PolicyVersion = 0 }},
		{"correlation", func(b *identity.CommandBinding) { b.CorrelationID = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := apiKeyExpiryAdministratorFixture(t)
			caller := f.get(t)
			tc.change(&f.binding)
			got, err := f.service.PrepareAPIKeyExpiryAdministrator(caller, f.binding, f.token, f.key)
			if err == nil || got != (session.APIKeyExpiryAdministrator{}) {
				t.Fatal("misbound cleanup command admitted")
			}
		})
	}
}

func TestAPIKeyExpiryAdministratorRequiresOriginalReaderCookieAndProvenance(t *testing.T) {
	for _, mode := range []string{"foreign reader", "bearer", "public reconstruction", "public substitution", "password only", "OTP factor", "magic-link TOTP", "stale factor", "stale primary", "backward clock", "nil service", "zero service"} {
		t.Run(mode, func(t *testing.T) {
			f := apiKeyExpiryAdministratorFixture(t)
			switch mode {
			case "password only":
				base := sessionSpec(t)
				base.Lookup = f.spec.Lookup
				var err error
				f.observed.Session, err = session.NewSession(base)
				if err != nil {
					t.Fatal(err)
				}
				f.observed.Current = base.Authority
			case "OTP factor":
				f.factor.Method = "otp"
				f.setPasswordRecord(t)
			case "magic-link TOTP":
				spec, primary, factor := mfaMagicLinkSession(t)
				spec.Lookup = f.spec.Lookup
				metadata, err := session.NewMFAAuthentication(factor)
				if err != nil {
					t.Fatal(err)
				}
				f.observed.Session, err = session.NewSessionWithMagicLinkMFAAndCSRF(spec, primary, metadata, f.csrf)
				if err != nil {
					t.Fatal(err)
				}
			case "stale factor":
				f.clock.now = f.factor.VerifiedAt.Add(15 * time.Minute)
			case "stale primary":
				policy, _ := f.spec.Remember.Bindings()
				policy.FreshFor = 15 * time.Minute
				var err error
				f.spec.Remember, err = session.NewRememberPolicy(policy)
				if err != nil {
					t.Fatal(err)
				}
				f.factor.Remember = policy
				f.setPasswordRecord(t)
				f.clock.now = f.spec.Authentication.Proof.IssuedAt.Add(policy.FreshFor)
			case "bearer":
				token, err := session.NewToken(32)
				if err != nil {
					t.Fatal(err)
				}
				f.spec.Lookup, err = token.Digest(f.config.LookupKeys[0], string(f.spec.TenantID))
				if err != nil {
					t.Fatal(err)
				}
				f.request.Credential, err = session.NewCredential(session.CredentialBearer, token)
				if err != nil {
					t.Fatal(err)
				}
				f.setPasswordRecord(t)
			}
			f.observed.ReadStartedAt, f.observed.ValidUntil = f.clock.now, f.clock.now.Add(20*time.Second)
			caller := f.get(t)
			service := f.service
			switch mode {
			case "foreign reader":
				var err error
				service, err = session.NewSessionService(f.reader, f.config)
				if err != nil {
					t.Fatal(err)
				}
			case "public reconstruction":
				caller = session.GetResult{Authenticated: true, Session: caller.Session}
			case "public substitution":
				caller.Session = session.Session{}
			case "backward clock":
				f.clock.now = f.clock.now.Add(-time.Nanosecond)
			case "nil service":
				service = nil
			case "zero service":
				service = &session.SessionService{}
			}
			got, err := service.PrepareAPIKeyExpiryAdministrator(caller, f.binding, f.token, f.key)
			if err == nil || got != (session.APIKeyExpiryAdministrator{}) {
				t.Fatal("non-original ordinary fresh password/TOTP cookie admitted")
			}
		})
	}
}

func TestAPIKeyExpiryAdministratorRequiresExactStoredSynchronizer(t *testing.T) {
	for _, mode := range []string{"absent token", "other token", "absent key", "other key material", "other key version", "absent state", "other tenant digest", "other session digest", "other version digest"} {
		t.Run(mode, func(t *testing.T) {
			f := apiKeyExpiryAdministratorFixture(t)
			token, key := f.token, f.key
			var err error
			switch mode {
			case "absent token":
				token = session.CSRFToken{}
			case "other token":
				token, err = session.NewCSRFToken()
			case "absent key":
				key = session.CSRFKey{}
			case "other key material":
				material := make([]byte, 32)
				material[0] = 1
				key, err = session.NewCSRFKey(1, material)
			case "other key version":
				key, err = session.NewCSRFKey(2, make([]byte, 32))
			case "absent state":
				metadata, e := session.NewMFAAuthentication(f.factor)
				if e != nil {
					t.Fatal(e)
				}
				f.observed.Session, err = session.NewSessionWithPasswordMFA(f.spec, metadata)
			default:
				stored, e := f.csrf.Bindings()
				if e != nil {
					t.Fatal(e)
				}
				origin := stored.Binding
				switch mode {
				case "other tenant digest":
					origin.TenantID = "other-tenant"
				case "other session digest":
					origin.SessionID = "other-session"
				case "other version digest":
					origin.SessionVersion++
				}
				foreign, e := f.token.Digest(f.key, origin)
				if e != nil {
					t.Fatal(e)
				}
				foreignSpec, _ := foreign.Bindings()
				stored.Digest = foreignSpec.Digest
				f.csrf, err = session.NewCSRFState(stored)
				if err == nil {
					f.setPasswordRecord(t)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			caller := f.get(t)
			got, err := f.service.PrepareAPIKeyExpiryAdministrator(caller, f.binding, token, key)
			if !errors.Is(err, session.ErrCSRFDenied) || got != (session.APIKeyExpiryAdministrator{}) {
				t.Fatal("missing or differently bound stored synchronizer admitted", err)
			}
		})
	}
}

type apiKeyExpiryAdministratorTestFixture struct {
	service  *session.SessionService
	request  session.GetRequest
	clock    *mutableIssueClock
	observed *session.SessionObservation
	config   session.ServiceConfig
	reader   observedSession
	spec     session.SessionSpec
	factor   session.MFAAuthenticationSpec
	csrf     session.CSRFState
	token    session.CSRFToken
	key      session.CSRFKey
	binding  identity.CommandBinding
}

func apiKeyExpiryAdministratorFixture(t testing.TB) *apiKeyExpiryAdministratorTestFixture {
	t.Helper()
	service, request, clock, observed, config, reader := validationFixture(t)
	spec, primary, factor := mfaMagicLinkSession(t)
	base, _ := observed.Session.Bindings()
	spec.Lookup, spec.Authentication = base.Lookup, base.Authentication
	proof, _ := primary.Bindings()
	spec.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	spec.Authentication.Proof.ID = auth.ProofID(factor.PrimaryCommandID)
	spec.Authentication.Proof.IssuedAt = proof.AuthenticatedAt
	spec.Authentication.Proof.ExpiresAt = proof.ValidUntil
	key, err := session.NewCSRFKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := token.Digest(key, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	binding := issueBinding(spec)
	binding.OperationID, binding.SchemaID = "identity.apikey.delete-expired", "apikey-delete-expired-v1"
	binding.RecordID = string(binding.CommandID)
	f := &apiKeyExpiryAdministratorTestFixture{service: service, request: request, clock: clock, observed: observed, config: config, reader: reader, spec: spec, factor: factor, csrf: csrf, token: token, key: key, binding: binding}
	f.setPasswordRecord(t)
	return f
}

func (f *apiKeyExpiryAdministratorTestFixture) setPasswordRecord(t testing.TB) {
	t.Helper()
	metadata, err := session.NewMFAAuthentication(f.factor)
	if err != nil {
		t.Fatal(err)
	}
	f.observed.Session, err = session.NewSessionWithPasswordMFAAndCSRF(f.spec, metadata, f.csrf)
	if err != nil {
		t.Fatal(err)
	}
	f.observed.Current = f.spec.Authority
}

func (f *apiKeyExpiryAdministratorTestFixture) get(t testing.TB) session.GetResult {
	t.Helper()
	caller, err := f.service.Get(context.Background(), f.request)
	if err != nil || !caller.Authenticated {
		t.Fatal("test requires authentic original SessionService admission", err)
	}
	return caller
}
