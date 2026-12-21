package session_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func selectedRevokeRequestCommand(t testing.TB, target session.Session) session.SessionCommand {
	t.Helper()
	spec, err := target.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	binding := issueBinding(spec)
	op := session.CanonicalRevokeOneOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	command, err := session.NewCanonicalRevokeOneCommand(binding, target, "AgICAgICAgICAgICAgICAg")
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func TestCanonicalRevokeRequestRetainsSelectedCommandOriginalCallerAndDeadline(t *testing.T) {
	reader, get, clock, observed, _, _ := validationFixture(t)
	caller, err := reader.Get(context.Background(), get)
	if err != nil || !caller.Authenticated {
		t.Fatal("synthetic caller was not admitted", err)
	}
	command := selectedRevokeRequestCommand(t, observed.Session)
	request, err := reader.PrepareCanonicalRevokeOne(caller, command)
	if err != nil {
		t.Fatal(err)
	}
	projected, ok := request.Command()
	selected, targeted := projected.CanonicalRevokeOne()
	want, _ := command.CanonicalRevokeOne()
	if !ok || !targeted || !reflect.DeepEqual(selected, want) || request.Caller() != caller.Session || !request.ValidUntil().Equal(caller.ValidUntil()) {
		t.Fatal("selected command/event or original caller custody changed")
	}
	if _, ok := projected.RevokeOne(); ok {
		t.Fatal("selected command became legacy during preparation")
	}
	if _, err := reader.PrepareRevokeOne(caller, command); err != session.ErrInvalidSessionCommand {
		t.Fatal("legacy preparation implicitly selected canonical publication", err)
	}
	legacyBinding := want.Binding
	legacyOperation := session.RevokeOneOperation()
	legacyBinding.SchemaID, legacyBinding.SchemaVersion = legacyOperation.SchemaID, legacyOperation.SchemaVersion
	legacy, err := session.NewRevokeOneCommand(legacyBinding, want.Session)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.PrepareCanonicalRevokeOne(caller, legacy); err != session.ErrInvalidSessionCommand {
		t.Fatal("selected preparation converted legacy admitted intent", err)
	}
	copied := request
	clock.now = clock.now.Add(time.Second)
	if request.Validate(reader, clock.now) != nil || copied.Validate(reader, clock.now) != nil {
		t.Fatal("valid original caller custody lost")
	}
	clock.now = caller.ValidUntil()
	if request.Validate(reader, clock.now) != session.ErrUnauthenticated || copied.Validate(reader, clock.now) != session.ErrUnauthenticated {
		t.Fatal("selected request copy renewed original deadline")
	}
	if _, err := reader.PrepareCanonicalRevokeOne(caller, command); err != session.ErrUnauthenticated {
		t.Fatal("expired caller prepared selected request", err)
	}
}

func TestCanonicalRevokeRequestRetainsExistingScopeAndNonfreshAdmissionRules(t *testing.T) {
	reader, get, clock, observed, _, _ := validationFixture(t)
	spec, _ := observed.Session.Bindings()
	policy, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: 24 * time.Hour, IdleTTL: 24 * time.Hour, RefreshAfter: 12 * time.Hour, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	spec.Remember = policy
	observed.Session, err = session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	clock.now = spec.IssuedAt.Add(time.Hour)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	caller, err := reader.Get(context.Background(), get)
	if err != nil || !caller.Authenticated {
		t.Fatal(err)
	}
	if lifetime, err := caller.Session.Lifetime(clock.now); err != nil || lifetime.Fresh {
		t.Fatal("fixture did not establish nonfresh original admission", err)
	}
	for _, kind := range []string{"sibling", "tenant", "user", "audience", "actor", "actor-kind", "same-id-record", "same-id-csrf"} {
		t.Run(kind, func(t *testing.T) {
			targetSpec := spec
			targetSpec.SessionID = "sibling"
			switch kind {
			case "tenant":
				targetSpec.TenantID = "foreign"
				targetSpec.Authentication.Proof.Tenant = "foreign"
			case "user":
				targetSpec.UserID = "foreign"
				targetSpec.Authentication.Proof.Subject = "foreign"
			case "audience":
				targetSpec.Audience = "foreign"
				targetSpec.Authentication.Proof.Audience = "foreign"
			case "same-id-record":
				targetSpec.SessionID = spec.SessionID
				targetSpec.LastActivityAt = spec.LastActivityAt.Add(time.Second)
			case "same-id-csrf":
				targetSpec.SessionID = spec.SessionID
			}
			target, err := session.NewSession(targetSpec)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "same-id-csrf" {
				state, err := session.NewCSRFState(session.CSRFStateSpec{Binding: session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, KeyVersion: 1, Digest: [32]byte{1}})
				if err != nil {
					t.Fatal(err)
				}
				target, err = session.NewSessionWithCSRF(targetSpec, state)
				if err != nil {
					t.Fatal(err)
				}
			}
			binding := issueBinding(targetSpec)
			op := session.CanonicalRevokeOneOperation()
			binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
			if kind == "actor" {
				binding.ActorID = "foreign"
			}
			if kind == "actor-kind" {
				binding.ActorKind = authorization.SubjectServiceAccount
			}
			command, err := session.NewCanonicalRevokeOneCommand(binding, target, "AgICAgICAgICAgICAgICAg")
			if err != nil {
				t.Fatal(err)
			}
			request, err := reader.PrepareCanonicalRevokeOne(caller, command)
			if kind != "sibling" {
				if err != session.ErrUnauthenticated {
					t.Fatal("foreign/substituted selected target admitted", err)
				}
				return
			}
			if err != nil || request.Validate(reader, clock.now) != nil || request.Caller() != caller.Session {
				t.Fatal("nonfresh independent sibling target lost original caller", err)
			}
			projected, _ := request.Command()
			selected, _ := projected.CanonicalRevokeOne()
			if selected.Session != target || selected.Session == request.Caller() {
				t.Fatal("caller substituted for independent target")
			}
		})
	}
}

func TestCanonicalRevokeRequestRejectsPublicReconstructionForeignReaderAndClockFailure(t *testing.T) {
	reader, get, clock, observed, config, underlying := validationFixture(t)
	caller, err := reader.Get(context.Background(), get)
	if err != nil {
		t.Fatal(err)
	}
	command := selectedRevokeRequestCommand(t, observed.Session)
	foreign, err := session.NewSessionService(underlying, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreign.PrepareCanonicalRevokeOne(caller, command); err != session.ErrUnauthenticated {
		t.Fatal("foreign configured reader admitted selected request", err)
	}
	for _, reconstructed := range []session.GetResult{{}, {Authenticated: true, Session: caller.Session}} {
		if _, err := reader.PrepareCanonicalRevokeOne(reconstructed, command); err != session.ErrUnauthenticated {
			t.Fatal("public caller reconstruction acquired custody", err)
		}
	}
	substituted := caller
	substituted.NeedsRefresh = !caller.NeedsRefresh
	if _, err := reader.PrepareCanonicalRevokeOne(substituted, command); err != session.ErrUnauthenticated {
		t.Fatal("substituted caller admitted", err)
	}
	if _, err := reader.PrepareCanonicalRevokeOne(caller, session.SessionCommand{}); err != session.ErrInvalidSessionCommand {
		t.Fatal("zero selected command admitted", err)
	}
	var nilReader *session.SessionService
	if _, err := nilReader.PrepareCanonicalRevokeOne(caller, command); err != session.ErrInvalidInput {
		t.Fatal("nil configured owner admitted", err)
	}
	clock.panicNow = true
	if request, err := reader.PrepareCanonicalRevokeOne(caller, command); err != session.ErrUnavailable || request.ValidUntil() != (time.Time{}) {
		t.Fatal("clock panic escaped or returned partial custody", err)
	}
}

func TestCanonicalRevokeCookieRequestRetainsExactOriginalCSRFWithoutLegacyConversion(t *testing.T) {
	reader, get, clock, observed, token, key := cookieSignOutFixture(t)
	caller, err := reader.Get(context.Background(), get)
	if err != nil {
		t.Fatal(err)
	}
	command := selectedRevokeRequestCommand(t, observed.Session)
	request, err := reader.PrepareCanonicalRevokeOneWithCSRF(caller, command, token, key)
	if err != nil {
		t.Fatal(err)
	}
	retained, strict := request.CSRFToken()
	if !strict || retained != token || !request.ValidUntil().Equal(caller.ValidUntil()) || request.Validate(reader, clock.now) != nil {
		t.Fatal("selected cookie request changed original custody")
	}
	projected, _ := request.Command()
	selected, ok := projected.CanonicalRevokeOne()
	if !ok || selected.EventID != identity.LifecycleEventID("AgICAgICAgICAgICAgICAg") {
		t.Fatal("cookie preparation lost selected original event")
	}
	if _, err := reader.PrepareCanonicalRevokeOneWithCSRF(caller, command, session.CSRFToken{}, key); !errors.Is(err, session.ErrCSRFDenied) {
		t.Fatal("missing token admitted", err)
	}
	if _, err := reader.PrepareCanonicalRevokeOneWithCSRF(caller, command, token, session.CSRFKey{}); !errors.Is(err, session.ErrCSRFDenied) {
		t.Fatal("missing trusted key admitted", err)
	}
	wrong, err := session.NewCSRFKey(key.Version(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.PrepareCanonicalRevokeOneWithCSRF(caller, command, token, wrong); !errors.Is(err, session.ErrCSRFDenied) {
		t.Fatal("wrong material at named trusted key version admitted", err)
	}
	if _, err := reader.PrepareRevokeOneWithCSRF(caller, command, token, key); err != session.ErrInvalidSessionCommand {
		t.Fatal("legacy cookie preparation implicitly selected canonical publication", err)
	}
	if direct, err := reader.PrepareCanonicalRevokeOne(caller, command); err != nil {
		t.Fatal(err)
	} else if _, strict := direct.CSRFToken(); strict {
		t.Fatal("direct preparation silently retained cookie token")
	}
}

func TestCanonicalRevokeCookieRequestRejectsBearerCallerWithoutTransportFallback(t *testing.T) {
	reader, get, _, observed, token, key := cookieSignOutFixture(t)
	_, _, _, _, config, _ := validationFixture(t)
	// This is an ordinary synthetic bearer and in-memory observation, not a
	// credential probe or request against any running service.
	bearer, err := session.ParseToken(tokenFixture(32))
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := observed.Session.Bindings()
	spec.Lookup, err = bearer.Digest(config.LookupKeys[0], string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	observed.Session, err = session.NewSessionWithCSRF(spec, observed.Session.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	get.Credential, err = session.NewCredential(session.CredentialBearer, bearer)
	if err != nil {
		t.Fatal(err)
	}
	caller, err := reader.Get(context.Background(), get)
	if err != nil || !caller.Authenticated {
		t.Fatal("synthetic bearer caller was not admitted", err)
	}
	command := selectedRevokeRequestCommand(t, observed.Session)
	if _, err := reader.PrepareCanonicalRevokeOneWithCSRF(caller, command, token, key); err != session.ErrCSRFDenied {
		t.Fatal("selected cookie preparation accepted bearer caller", err)
	}
	if request, err := reader.PrepareCanonicalRevokeOne(caller, command); err != nil {
		t.Fatal(err)
	} else if _, strict := request.CSRFToken(); strict {
		t.Fatal("direct selected bearer preparation invented CSRF custody")
	}
}
