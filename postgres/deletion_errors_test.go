package postgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

type deletionErrorAdmission struct{ deadline time.Time }

func (a deletionErrorAdmission) Deadline() (time.Time, error) { return a.deadline, nil }
func (deletionErrorAdmission) CheckDeletion(context.Context, DeletionAdmissionWork) error {
	return identity.UnavailableError{}
}

type deletionErrorIssuer struct {
	DeletionCapabilityIssuer
	err     error
	origin  identity.CommandID
	version uint32
	grant   capability.Grant
}

func (s deletionErrorIssuer) ReadIssuanceOrigin(context.Context, *database.Pool, capability.Proof, capability.Purpose) (capability.Grant, identity.CommandID, uint32, error) {
	return s.grant, s.origin, s.version, s.err
}

func deletionErrorCommand(t *testing.T) (identity.Command, identity.DeletionConfirmCommandSpec, capability.Proof) {
	t.Helper()
	request := identity.DeletionRequestCommandSpec{Binding: identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant", UserID: "user", ActorID: "user", ActorKind: authorization.SubjectUser,
		OperationID: identity.DeletionRequestOperation, SchemaID: identity.DeletionRequestSchema, SchemaVersion: 1, PolicyID: "policy", PolicyVersion: 1, CorrelationID: "original"},
		ExpectedUserVersion: 1, ExpectedAuthorityVersion: 1, ExpectedPrivacyEpoch: 1, ExpectedLegalHoldVersion: 1, SessionID: "session", SessionVersion: 1, RetentionPolicyVersion: 1, ConsumerManifestSHA256: [32]byte{1}}
	now := time.Now().UTC().Truncate(time.Second)
	payload, err := identity.BuildDeletionConfirmationPayload(request, "https://identity.example.test", "backend", now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	payload.ID = "confirmation-error-fixture"
	signer, err := capability.NewHMACSHA256Signer("error-fixture", bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := capability.NewKeySet([]capability.Key{{Issuer: payload.Issuer, ID: "error-fixture", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	token, err := capability.Issue(context.Background(), payload, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	grant, err := capability.Verify(context.Background(), token, resolver, capability.VerifyOptions{Issuer: payload.Issuer, Now: now, Limits: capability.DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(token, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	binding := request.Binding
	binding.CommandID = "AgICAgICAgICAgICAgICAg"
	binding.OperationID = identity.DeletionConfirmOperation
	binding.SchemaID = identity.DeletionConfirmSchema
	spec := identity.DeletionConfirmCommandSpec{Binding: binding, Request: request, Grant: grant}
	command, err := identity.NewDeletionConfirmCommand(spec, proof)
	if err != nil {
		t.Fatal(err)
	}
	return command, spec, proof
}

func TestDeletionConfirmPreservesCurrentRequestReadErrors(t *testing.T) {
	command, spec, _ := deletionErrorCommand(t)
	// Startup is lazy and every dial is intercepted locally. No PostgreSQL or
	// other running service participates in this error-classification test.
	pool, err := database.Connect(context.Background(), database.Config{DSN: "postgres://127.0.0.1:1/deletion?sslmode=disable", StartupPolicy: database.StartupLazy, MaxConns: 1,
		Configure: func(c *database.PoolConfig) error {
			c.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("synthetic unavailable transport")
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
	coordinator := &Coordinator{pool: pool, maximumDuration: time.Second, admissionPolicy: &CommandQueryPolicy{PolicyVersion: 1}}
	s := &DeletionService[struct{}]{owner: &CreationUnitOfWork{coordinator: coordinator, retention: 1}, manifest: spec.Request.ConsumerManifestSHA256,
		config: DeletionServiceConfig[struct{}]{PrepareSession: func(context.Context, identity.DeletionRequestCommandSpec, struct{}) (DeletionPrimaryAdmission, error) {
			return deletionErrorAdmission{deadline: time.Now().Add(time.Minute)}, nil
		}}}
	for _, tc := range []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
		want error
	}{
		{"cancelled", func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx, cancel
		}, identity.CancelledError{}},
		{"deadline", func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		}, identity.DeadlineExceededError{}},
		{"unavailable", func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), time.Second)
		}, identity.UnavailableError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := tc.ctx()
			defer cancel()
			result, err := s.Confirm(ctx, command, struct{}{})
			if !errors.Is(err, tc.want) || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatalf("current request read returned %T; want %T", err, tc.want)
			}
		})
	}
}

func TestDeletionConfirmationPreservesIssuerReadErrors(t *testing.T) {
	command, spec, proof := deletionErrorCommand(t)
	for _, wanted := range []error{identity.CancelledError{}, identity.DeadlineExceededError{}, identity.UnavailableError{}} {
		t.Run(wanted.Error(), func(t *testing.T) {
			s := &DeletionService[struct{}]{owner: &CreationUnitOfWork{coordinator: &Coordinator{}}, config: DeletionServiceConfig[struct{}]{Issuer: deletionErrorIssuer{err: wanted}}}
			_, err := s.prepareConfirmationConsumption(context.Background(), command, spec, proof)
			if !errors.Is(err, wanted) {
				t.Fatalf("issuer read returned %T; want %T", err, wanted)
			}
		})
	}
	for _, source := range []deletionErrorIssuer{{origin: "foreign", version: 1, grant: spec.Grant}, {origin: spec.Request.Binding.CommandID, grant: spec.Grant}, {origin: spec.Request.Binding.CommandID, version: 1}} {
		s := &DeletionService[struct{}]{owner: &CreationUnitOfWork{coordinator: &Coordinator{}}, config: DeletionServiceConfig[struct{}]{Issuer: source}}
		if _, err := s.prepareConfirmationConsumption(context.Background(), command, spec, proof); !errors.Is(err, identity.ForbiddenError{}) {
			t.Fatalf("mismatched provenance returned %T; want Forbidden", err)
		}
	}
}
