package passwordpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// This fixture has a genuine signed record and original session framing, but
// forbids database connections. It proves restoration and scope, not live use.
func securityKeyPrimaryFixture(t *testing.T, action string) (*SecurityKeyEnrollmentPrimarySource, MFAEnablePrimaryRequest, []byte, identity.CommandBinding) {
	t.Helper()
	legacy, request, fields, binding := phonePrimaryFixture(t, action)
	var sessionFields []identity.FeatureField
	for _, field := range fields {
		if strings.HasPrefix(field.Name, "source-session.") {
			sessionFields = append(sessionFields, field)
		}
	}
	original, err := sessionpg.OriginalSessionFromFields(request.TenantID, "user", sessionFields)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(1, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseCSRFToken("BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU")
	if err != nil {
		t.Fatal(err)
	}
	state, err := token.Digest(key, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	original, err = session.NewSessionWithCSRF(spec, state)
	if err != nil {
		t.Fatal(err)
	}
	sessionFields, err = sessionpg.OriginalSessionFields(original)
	if err != nil {
		t.Fatal(err)
	}
	record, err := actionPrimaryRecord(fields)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := encodeReauthenticationRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	pool, err := database.Connect(t.Context(), database.Config{DSN: "postgres://localhost/security-key-offline?sslmode=disable", StartupPolicy: database.StartupLazy, MaxConns: 1, Configure: func(config *database.PoolConfig) error {
		config.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
			return errors.New("offline security-key fixture forbids connections")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	_, _, policy := storedFixture(t)
	service := legacy.primary.source
	service.repository = &Repository{pool: pool, maximumDuration: time.Second, policy: policy}
	service.sessions = &sessionpg.Repository{}
	service.c.Repository.MaximumDuration = time.Second
	service.c.Verifier.Now = func() time.Time { return record.Proof.Proof.IssuedAt }
	service.c.Targets = []ReauthenticationTarget{{Purpose: "identity.password.verify", Action: "identity.mfa.security-key-register-options", Audience: "phone-action"}, {Purpose: "identity.password.verify", Action: "identity.mfa.enable", Audience: "phone-action"}}
	c := MFAEnablePrimaryConfig{Audience: "phone-action", MaximumAge: 2 * time.Minute, PrimaryFreshFor: 10 * time.Minute}
	source, err := NewSecurityKeyEnrollmentPrimarySource(service, c, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(mfaEnableSnapshot{Schema: 1, Issuer: service.c.Issuer, Environment: service.c.Environment, Audience: c.Audience, MaximumAge: c.MaximumAge, PrimaryFreshFor: c.PrimaryFreshFor, Session: sessionFields, Record: encoded, Cookie: true})
	if err != nil {
		t.Fatal(err)
	}
	input := MFAEnablePrimaryRequest{TenantID: request.TenantID, CommandID: request.CommandID, FactorID: "AgICAgICAgICAgICAgICAg", Session: request.Session, Proof: request.Proof, Caller: request.Caller, CSRFToken: token}
	binding.RecordID, binding.SchemaID = input.FactorID, "mfa-security-key-register-options"
	return source, input, wire, binding
}

func TestSecurityKeyPrimaryRestoresOnlyExactSignedActionAndCookie(t *testing.T) {
	source, request, wire, binding := securityKeyPrimaryFixture(t, "identity.mfa.security-key-register-options")
	admission, err := source.Restore(t.Context(), request, wire)
	if err != nil {
		t.Fatal("exact signed original security-key custody denied", err)
	}
	command, err := admission.Command(binding, nil)
	if err != nil {
		t.Fatal("dedicated registration command denied", err)
	}
	f, ok := command.Feature()
	if !ok || f.Operation.Owner != "identity/mfa" || f.Operation.SchemaID != "mfa-security-key-register-options" {
		t.Fatal("wrong native scope")
	}
	deadline, err := admission.Deadline()
	if err != nil || deadline != request.Proof.Proof.IssuedAt.Add(2*time.Minute) {
		t.Fatal("original freshness changed", err)
	}
	for name, mutate := range map[string]func(*MFAEnablePrimaryRequest){
		"enable action":  func(r *MFAEnablePrimaryRequest) { r.Proof.Action = "identity.mfa.enable" },
		"other tenant":   func(r *MFAEnablePrimaryRequest) { r.TenantID = "other" },
		"other session":  func(r *MFAEnablePrimaryRequest) { r.Proof.SessionVersion++ },
		"missing cookie": func(r *MFAEnablePrimaryRequest) { r.CSRFToken = session.CSRFToken{} },
		"other cookie": func(r *MFAEnablePrimaryRequest) {
			r.CSRFToken, _ = session.ParseCSRFToken("BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY")
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := request
			mutate(&r)
			if _, err := source.Restore(t.Context(), r, wire); err == nil {
				t.Fatal("substituted primary custody accepted")
			}
		})
	}
	ordinary, err := NewMFAEnablePrimarySource(source.primary.source, source.primary.config)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err = NewCookieMFAEnablePrimarySource(ordinary, source.primary.csrfKeys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ordinary.Restore(t.Context(), request, wire); err == nil {
		t.Fatal("ordinary enable admitted security-key action")
	}
	for _, operation := range []identity.FeatureOperation{mfaEnableOperation(), {Owner: "identity/mfa", OperationID: "identity.mfa.security-key-register-verify", SchemaID: "mfa-security-key-register-verify", SchemaVersion: 1}} {
		other := binding
		other.OperationID, other.SchemaID = operation.OperationID, operation.SchemaID
		if _, err := admission.Command(other, nil); err == nil {
			t.Fatal("registration admission widened another operation")
		}
	}
	wrongSource, wrongRequest, wrongWire, _ := securityKeyPrimaryFixture(t, "identity.mfa.enable")
	if _, err := wrongSource.Restore(t.Context(), wrongRequest, wrongWire); err == nil {
		t.Fatal("genuine signed enable proof was retargeted")
	}
}

func TestSecurityKeyPrimaryZeroAndMissingCookieDeny(t *testing.T) {
	if source, err := NewSecurityKeyEnrollmentPrimarySource(nil, MFAEnablePrimaryConfig{}, nil); err == nil || source != nil {
		t.Fatal("zero source configured")
	}
	for _, source := range []*SecurityKeyEnrollmentPrimarySource{nil, {}} {
		if a, err := source.Prepare(t.Context(), MFAEnablePrimaryRequest{}); err == nil || a.custody != nil {
			t.Fatal("zero source prepared authority")
		}
		if a, err := source.Restore(t.Context(), MFAEnablePrimaryRequest{}, []byte(`{}`)); err == nil || a.custody != nil {
			t.Fatal("zero source restored authority")
		}
	}
}
