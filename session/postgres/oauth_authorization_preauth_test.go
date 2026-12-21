package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func testOAuthAuthorizationPreAuth(t testing.TB) session.PreAuthTransaction {
	t.Helper()
	base, err := testPreAuth(t, time.Date(2026, 12, 21, 0, 0, 0, 123456789, time.UTC)).Bindings()
	if err != nil {
		t.Fatal(err)
	}
	base.Binding.Intent.Action, base.Binding.Intent.Purpose = session.OAuthAuthorizationPreAuthAction, session.PreAuthOAuthAuthorization
	base.Binding.Intent.Remember = session.RememberPolicy{}
	scope := session.OAuthAuthorizationPreAuthScope{Issuer: base.Binding.Intent.Origin, Environment: "test", ClientID: "managed.client-a", ClientVersion: 3,
		RedirectURI: base.Binding.Intent.CallbackURL, RequestDigest: [32]byte{11}}
	record, err := session.NewOAuthAuthorizationPreAuthTransaction(session.OAuthAuthorizationPreAuthTransactionSpec{Transaction: base, Scope: scope})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func oauthAuthorizationIssueBinding(t testing.TB, record session.PreAuthTransaction) identity.CommandBinding {
	t.Helper()
	s, err := record.OAuthAuthorizationBindings()
	if err != nil {
		t.Fatal(err)
	}
	b := s.Transaction.Binding
	op := preAuthIssueOperation()
	return identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: b.Intent.TenantID,
		AnonymousFlowID: string(b.ID), ActorID: "oauth-authorize-service", ActorKind: authorization.SubjectServiceAccount,
		OperationID: op.OperationID, RecordID: string(b.ID), PolicyID: b.Intent.PolicyID, PolicyVersion: b.Intent.PolicyVersion,
		SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: "oauth-authorization-initiation"}
}

func TestOAuthAuthorizationPreAuthNativeCanonicalStorageAndCommandRoundTrip(t *testing.T) {
	record := testOAuthAuthorizationPreAuth(t)
	want, _ := record.OAuthAuthorizationBindings()
	wire, err := encodePreAuth(record)
	if err != nil {
		t.Fatal("selected OAuth authorization cannot be persisted", err)
	}
	if !bytes.Contains(wire, []byte(`"Schema":4`)) || !bytes.Contains(wire, []byte(`"OAuthAuthorization":`)) {
		t.Fatal("selected OAuth authorization lacks isolated durable encoding")
	}
	restored, err := decodePreAuth(wire)
	if err != nil {
		t.Fatal("canonical OAuth transaction cannot be decoded", err)
	}
	got, err := restored.OAuthAuthorizationBindings()
	if err != nil || got != want {
		t.Fatal("durable round-trip lost exact OAuth request or flow scope", err)
	}
	binding := oauthAuthorizationIssueBinding(t, record)
	command, err := mapPreAuthIssue(binding, record)
	if err != nil {
		t.Fatal("selected OAuth original issue command unavailable", err)
	}
	gotBinding, reconstructed, err := nativePreAuthIssue(command)
	if err != nil || gotBinding != binding {
		t.Fatal("native mapping changed original command custody", err)
	}
	encoded, err := encodePreAuth(reconstructed)
	if err != nil || !bytes.Equal(encoded, wire) {
		t.Fatal("native mapping changed OAuth request, cookie or original timeline", err)
	}
	if _, err := restored.Bindings(); err == nil {
		t.Fatal("stored OAuth transaction became ordinary login")
	}
	if _, _, err := preAuthRecordProjection(restored); err == nil {
		t.Fatal("legacy native projection omitted selected OAuth scope")
	}
}

func TestOAuthAuthorizationPreAuthNativeRejectsScopeStrippingAndNoncanonicalState(t *testing.T) {
	record := testOAuthAuthorizationPreAuth(t)
	wire, err := encodePreAuth(record)
	if err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string][]byte{
		"legacy schema":        bytes.Replace(wire, []byte(`"Schema":4`), []byte(`"Schema":1`), 1),
		"wrong purpose":        bytes.Replace(wire, []byte(`"Purpose":5`), []byte(`"Purpose":4`), 1),
		"null scope":           bytes.Replace(wire, []byte(`"OAuthAuthorization":{`), []byte(`"OAuthAuthorization":null,"Unknown":{`), 1),
		"short request digest": bytes.Replace(wire, []byte(`"RequestDigest":[11,0`), []byte(`"RequestDigest":[11`), 1),
		"null request byte":    bytes.Replace(wire, []byte(`"RequestDigest":[11,0`), []byte(`"RequestDigest":[11,null`), 1),
		"duplicate member":     bytes.Replace(wire, []byte(`"Environment":"test"`), []byte(`"Environment":"other","Environment":"test"`), 1),
		"trailing data":        append(bytes.Clone(wire), ' '),
	} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(changed, wire) {
				t.Fatal("corruption fixture did not change original")
			}
			if _, err := decodePreAuth(changed); !errors.Is(err, ErrInvalidRecord) {
				t.Fatal("scope-stripped or noncanonical OAuth record accepted", err)
			}
		})
	}
	binding := oauthAuthorizationIssueBinding(t, record)
	command, err := mapPreAuthIssue(binding, record)
	if err != nil {
		t.Fatal(err)
	}
	feature, _ := command.Feature()
	for _, field := range []string{"flow.oauth-authorization.environment", "flow.oauth-authorization.client", "flow.oauth-authorization.client-version", "flow.oauth-authorization.request"} {
		t.Run(field, func(t *testing.T) {
			changed := feature
			changed.Fields = nil
			for _, f := range feature.Fields {
				if f.Name != field {
					changed.Fields = append(changed.Fields, f)
				}
			}
			if len(changed.Fields) == len(feature.Fields) {
				t.Fatal("missing mapped OAuth field")
			}
			partial, err := identity.NewFeatureCommand(changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := nativePreAuthIssue(partial); err == nil {
				t.Fatal("native command omitted original OAuth scope")
			}
		})
	}
}

func TestOAuthAuthorizationPreAuthNativeRequiresExactSelectedExecutorProfile(t *testing.T) {
	record := testOAuthAuthorizationPreAuth(t)
	spec, _ := record.OAuthAuthorizationBindings()
	b := oauthAuthorizationIssueBinding(t, record)
	command, err := mapPreAuthIssue(b, record)
	if err != nil {
		t.Fatal(err)
	}
	profile := &preAuthIssueProfile{actor: b.ActorID, action: spec.Transaction.Binding.Intent.Action, origin: spec.Scope.Issuer,
		callback: spec.Scope.RedirectURI, policy: b.PolicyID, version: b.PolicyVersion, purpose: session.PreAuthOAuthAuthorization,
		oauthAuthorization: spec.Scope}
	repository := &Repository{preAuthIssue: profile}
	plan := kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: repository.Descriptor(), Operation: preAuthIssueOperation()},
		SubjectType: "preauth_transaction", Lifecycle: &kernel.LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1},
		Audits: []kernel.AuditPlan{{EventType: "identity.session.preauth-issue", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "standard"}}}
	if err := repository.ValidateFeatureCommand(command, plan); err != nil {
		t.Fatal("complete selected native OAuth issuance declaration denied", err)
	}
	legacy := *profile
	legacy.oauthAuthorization = session.OAuthAuthorizationPreAuthScope{}
	if legacy.matches(b, record) {
		t.Fatal("legacy executor selected OAuth without its exact scope")
	}
	changed := spec
	changed.Scope.RequestDigest[0]++
	other, err := session.NewOAuthAuthorizationPreAuthTransaction(changed)
	if err != nil {
		t.Fatal(err)
	}
	if profile.matches(b, other) {
		t.Fatal("configured native issuer admitted a different OAuth request")
	}
	if _, err := NewOAuthAuthorizationPreAuthIssueExecutor(nil, PreAuthIssueExecutorConfig{}, spec.Scope); err == nil {
		t.Fatal("zero native composition selected OAuth issuance")
	}
	if err := RequirePreAuth(context.Background(), kernel.Work{}, Config{Schema: "session_store", MaximumDuration: time.Second}, record); err == nil {
		t.Fatal("ordinary admission accepted an OAuth authorization flow")
	}
	if _, err := repository.ApplyFeature(context.Background(), kernel.Work{}, command); err == nil {
		t.Fatal("zero kernel work obtained selected OAuth issuance authority")
	}
}

func oauthAuthorizationConsumeFixture(t testing.TB, now time.Time) (session.PreAuthTransaction, session.OAuthAuthorizationPreAuthScope, PreAuthUse) {
	t.Helper()
	spec, _ := testOAuthAuthorizationPreAuth(t).OAuthAuthorizationBindings()
	spec.Transaction.Binding.IssuedAt, spec.Transaction.Binding.ExpiresAt = now, now.Add(5*time.Minute)
	record, err := session.NewOAuthAuthorizationPreAuthTransaction(spec)
	if err != nil {
		t.Fatal(err)
	}
	binding := oauthAuthorizationIssueBinding(t, record)
	binding.UserID, binding.AnonymousFlowID = "user-a", ""
	binding.ActorID, binding.ActorKind = "user-a", authorization.SubjectUser
	binding.OperationID, binding.SchemaID = "identity.oauth-server.authorize", "identity.oauth-server.authorize.public-password-v1"
	binding.RecordID = string(binding.CommandID)
	return record, spec.Scope, PreAuthUse{Command: binding, Fingerprint: [32]byte{41}, Generation: 1}
}

func TestOAuthAuthorizationPreAuthSelectedConsumption(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 123456789, time.UTC)
	record, scope, use := oauthAuthorizationConsumeFixture(t, now)
	payload, _ := encodePreAuth(record)
	q := &ssoRecoveryConsumeQuery{payload: payload, now: now}
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	if err := ReserveOAuthAuthorizationPreAuth(t.Context(), q, config, record, scope, use); err != nil {
		t.Fatal("original authorize command cannot reserve its selected OAuth flow", err)
	}
	if err := FinalizeOAuthAuthorizationPreAuth(t.Context(), q, config, record, scope, use); err != nil {
		t.Fatal("original authorize command cannot consume its selected OAuth flow", err)
	}
	if q.writes != 2 || q.reads != 4 {
		t.Fatal("selected transition skipped original lock, primary clock or state change")
	}
	for _, rows := range q.rows {
		if !rows.closed {
			t.Fatal("selected transition leaked a borrowed cursor")
		}
	}
}

func TestOAuthAuthorizationPreAuthConsumptionRejectsForeignCommand(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	record, scope, use := oauthAuthorizationConsumeFixture(t, now)
	payload, _ := encodePreAuth(record)
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	for name, change := range map[string]func(*PreAuthUse){
		"operation":         func(u *PreAuthUse) { u.Command.OperationID = "identity.oauth-server.continue" },
		"schema":            func(u *PreAuthUse) { u.Command.SchemaID = "identity.oauth-server.authorize.configured-workload-v1" },
		"schema version":    func(u *PreAuthUse) { u.Command.SchemaVersion++ },
		"tenant":            func(u *PreAuthUse) { u.Command.TenantID = "tenant-b" },
		"policy":            func(u *PreAuthUse) { u.Command.PolicyID = "other" },
		"policy version":    func(u *PreAuthUse) { u.Command.PolicyVersion-- },
		"anonymous subject": func(u *PreAuthUse) { u.Command.AnonymousFlowID = "other-flow" },
		"missing user":      func(u *PreAuthUse) { u.Command.UserID = "" },
		"foreign actor":     func(u *PreAuthUse) { u.Command.ActorID = "user-b" },
		"service actor":     func(u *PreAuthUse) { u.Command.ActorKind = authorization.SubjectServiceAccount },
		"record":            func(u *PreAuthUse) { u.Command.RecordID = "another-grant" },
		"fingerprint":       func(u *PreAuthUse) { u.Fingerprint = [32]byte{} },
		"generation":        func(u *PreAuthUse) { u.Generation = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := use
			change(&bad)
			q := &ssoRecoveryConsumeQuery{payload: payload, now: now}
			if err := ReserveOAuthAuthorizationPreAuth(t.Context(), q, config, record, scope, bad); err == nil || q.reads != 0 || q.writes != 0 {
				t.Fatal("foreign authorize command reached original storage", err)
			}
			if err := FinalizeOAuthAuthorizationPreAuth(t.Context(), q, config, record, scope, bad); err == nil || q.reads != 0 || q.writes != 0 {
				t.Fatal("foreign authorize command reached reserved storage", err)
			}
		})
	}
	for name, change := range map[string]func(*session.OAuthAuthorizationPreAuthScope){
		"absent":         func(s *session.OAuthAuthorizationPreAuthScope) { *s = session.OAuthAuthorizationPreAuthScope{} },
		"issuer":         func(s *session.OAuthAuthorizationPreAuthScope) { s.Issuer = "https://foreign.test" },
		"environment":    func(s *session.OAuthAuthorizationPreAuthScope) { s.Environment = "other" },
		"client":         func(s *session.OAuthAuthorizationPreAuthScope) { s.ClientID = "other-client" },
		"client version": func(s *session.OAuthAuthorizationPreAuthScope) { s.ClientVersion++ },
		"redirect":       func(s *session.OAuthAuthorizationPreAuthScope) { s.RedirectURI = "https://other.test/return" },
		"request":        func(s *session.OAuthAuthorizationPreAuthScope) { s.RequestDigest[0]++ },
	} {
		t.Run(name, func(t *testing.T) {
			selected := scope
			change(&selected)
			q := &ssoRecoveryConsumeQuery{payload: payload, now: now}
			if err := ReserveOAuthAuthorizationPreAuth(t.Context(), q, config, record, selected, use); err == nil || q.reads != 0 || q.writes != 0 {
				t.Fatal("different selected scope reached storage", err)
			}
			if err := FinalizeOAuthAuthorizationPreAuth(t.Context(), q, config, record, selected, use); err == nil || q.reads != 0 || q.writes != 0 {
				t.Fatal("different selected scope reached reserved storage", err)
			}
		})
	}
	q := &ssoRecoveryConsumeQuery{payload: payload, now: now}
	if err := ReservePreAuth(t.Context(), q, config, record, use); err == nil || q.reads != 0 || q.writes != 0 {
		t.Fatal("ordinary reservation admitted selected OAuth authorization", err)
	}
	if err := FinalizePreAuth(t.Context(), q, config, record, use); err == nil || q.reads != 0 || q.writes != 0 {
		t.Fatal("ordinary finalization admitted selected OAuth authorization", err)
	}
	q.now = now.Add(5 * time.Minute)
	if err := ReserveOAuthAuthorizationPreAuth(t.Context(), q, config, record, scope, use); err == nil || q.writes != 0 {
		t.Fatal("selected authorization renewed expired original browser", err)
	}
}

func TestOAuthAuthorizationPreAuthFinalizationRetainsExpiryAndWriteFailures(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	record, scope, use := oauthAuthorizationConsumeFixture(t, now)
	payload, _ := encodePreAuth(record)
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	q := &ssoRecoveryConsumeQuery{payload: payload, now: now}
	if err := ReserveOAuthAuthorizationPreAuth(t.Context(), q, config, record, scope, use); err != nil {
		t.Fatal(err)
	}
	q.now = now.Add(5 * time.Minute)
	if err := FinalizeOAuthAuthorizationPreAuth(t.Context(), q, config, record, scope, use); err == nil || q.writes != 1 {
		t.Fatal("expiry between reserve and finalization consumed original", err)
	}
	for _, fail := range []int{1, 2} {
		q := &ssoRecoveryConsumeQuery{payload: payload, now: now, failWrite: fail}
		err := ReserveOAuthAuthorizationPreAuth(t.Context(), q, config, record, scope, use)
		if fail == 2 && err == nil {
			err = FinalizeOAuthAuthorizationPreAuth(t.Context(), q, config, record, scope, use)
		}
		if err == nil || q.writes != fail {
			t.Fatal("native write failure became successful consumption", fail, err)
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	q = &ssoRecoveryConsumeQuery{payload: payload, now: now}
	if err := ReserveOAuthAuthorizationPreAuth(canceled, q, config, record, scope, use); err == nil || q.reads != 0 || q.writes != 0 {
		t.Fatal("canceled authorize command reached original storage", err)
	}
}
