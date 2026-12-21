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
