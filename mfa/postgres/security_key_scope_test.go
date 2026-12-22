package mfapostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
	"github.com/jackc/pgx/v5"
)

// Pure constructor/scope fixture: actual native protocol custody and root
// creation, no primary adapter, denied policy and connections forbidden. It
// cannot authenticate, admit, generate, write or certify any live factor.
func securityKeyScopeFixture(t *testing.T) (*SecurityKeyEnrollmentWrite, identity.CommandBinding, kernel.CommandPlan) {
	t.Helper()
	pool, err := database.Connect(t.Context(), database.Config{DSN: "postgres://localhost/security-key-scope?sslmode=disable", StartupPolicy: database.StartupLazy, MaxConns: 1, Configure: func(c *database.PoolConfig) error {
		c.BeforeConnect = func(context.Context, *pgx.ConnConfig) error { return errors.New("scope fixture forbids connections") }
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
	policy := kernel.CommandQueryPolicy{PolicyVersion: 1, Clock: clock.System{}, Authorization: securityKeyScopeDeniedPolicy{}}
	native, err := webauthnpg.New(pool, webauthnpg.Config{PolicyID: "security-key-scope", PolicyVersion: 1, Coordinator: kernel.CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &policy, AdmissionPolicy: &policy}})
	if err != nil {
		t.Fatal(err)
	}
	input := securityKeyEnrollmentInput(t, false, false)
	pending, err := NewPreparedSecurityKeyEnrollment(input, securityKeyEnrollmentPreparation())
	if err != nil {
		t.Fatal(err)
	}
	protocol, err := native.SecurityKeyRegistrationCreation(input)
	if err != nil {
		t.Fatal(err)
	}
	// This unbound internal value intentionally has no primary. Only pure
	// Fields/Validate are exercised; public construction still requires the
	// explicit genuine owner port, and every effectful method must reject it.
	write := &SecurityKeyEnrollmentWrite{pending: pending, store: native, protocol: protocol}
	t.Cleanup(write.Discard)
	op := securityKeyEnrollmentOperation()
	binding := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, RecordID: "AgICAgICAgICAgICAgICAg", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "security-key-scope", PolicyVersion: 1, CorrelationID: "security-key-enrollment"}
	plan := kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}, Lifecycle: &kernel.LifecyclePlan{EventType: "factor.enrollment-created.v1", BeforeVersion: 0, AfterVersion: 1}}
	return write, binding, plan
}

type securityKeyScopeDeniedPolicy struct{}

func (securityKeyScopeDeniedPolicy) Decide(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
}

func TestSecurityKeyPendingScopeRetainsFactorAndOpaqueProtocolWithoutPrimaryAuthority(t *testing.T) {
	write, binding, plan := securityKeyScopeFixture(t)
	fields, err := write.Fields()
	if err != nil {
		t.Fatal("pure scope cannot retain genuine native protocol without manufacturing primary authority", err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: securityKeyEnrollmentOperation(), Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	if err := write.Validate(command, plan); err != nil {
		t.Fatal("genuine root/native factor scope rejected", err)
	}
	for name, change := range map[string]func(*identity.CommandBinding, []identity.FeatureField){
		"factor":  func(b *identity.CommandBinding, _ []identity.FeatureField) { b.RecordID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"tenant":  func(b *identity.CommandBinding, _ []identity.FeatureField) { b.TenantID = "tenant-b" },
		"subject": func(b *identity.CommandBinding, _ []identity.FeatureField) { b.UserID = "user-b"; b.ActorID = "user-b" },
		"command": func(b *identity.CommandBinding, _ []identity.FeatureField) { b.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"original instant": func(_ *identity.CommandBinding, f []identity.FeatureField) {
			for i := range f {
				if f[i].Name == "factor.enrollment-created-at" {
					f[i].Value.Time = f[i].Value.Time.Add(time.Second)
				}
			}
		},
		"RP": func(_ *identity.CommandBinding, f []identity.FeatureField) {
			for i := range f {
				if f[i].Name == "factor.security-key.rp-id" {
					f[i].Value.Text = "other.example"
				}
			}
		},
		"protocol": func(_ *identity.CommandBinding, f []identity.FeatureField) {
			for i := range f {
				if f[i].Name == "webauthn.registration.intent" {
					f[i].Value.Bytes[0] ^= 1
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := binding
			f, err := write.Fields()
			if err != nil {
				t.Fatal(err)
			}
			change(&b, f)
			other, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: securityKeyEnrollmentOperation(), Fields: f})
			if err != nil {
				t.Fatal("scope fixture failed before validation", err)
			}
			if err := write.Validate(other, plan); err == nil {
				t.Fatal("substituted pending/protocol scope admitted")
			}
		})
	}
	if err := write.Apply(t.Context(), kernel.Work{}, nil, command); err == nil {
		t.Fatal("pure scope granted protected mutation without primary")
	}
	if err := write.Generate(t.Context(), time.Now()); err == nil {
		t.Fatal("pure scope generated challenge without primary")
	}
}
