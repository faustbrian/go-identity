package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestFirstPasswordServiceRequiresExplicitNativeComposition(t *testing.T) {
	if service, err := NewFirstPasswordService(nil, FirstPasswordConfig{}); err == nil || service != nil {
		t.Fatal("missing original OTP/password/risk composition enabled first-password creation")
	}
	for _, service := range []*FirstPasswordService{nil, {}} {
		result, err := service.Set(context.Background(), FirstPasswordRequest{})
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted || result.CredentialVersion != 0 {
			t.Fatal("unconfigured first-password creation reported success")
		}
		result, err = service.Recover(context.Background(), identity.RecoveryQuery{}, otp.CheckRecovery{}, authorization.DecisionContext{})
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted || result.CredentialVersion != 0 {
			t.Fatal("unconfigured recovery reported success")
		}
	}
}

func TestFirstPasswordServiceRequiresSelfScopeBeforeIO(t *testing.T) {
	native := &firstPasswordService{c: FirstPasswordConfig{CredentialID: "password"}}
	service := &FirstPasswordService{read: func() *firstPasswordService { return native }}
	caller := authorization.DecisionContext{Request: authorization.Request{Tenant: "tenant", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user"}}}
	for _, r := range []FirstPasswordRequest{
		{TenantID: "foreign", UserID: "user", Caller: caller},
		{TenantID: "tenant", UserID: "foreign", Caller: caller},
		{TenantID: "tenant", UserID: "user", Caller: authorization.DecisionContext{}},
		{TenantID: "tenant", UserID: "user", Caller: caller},
	} {
		result, err := service.Set(context.Background(), r)
		if err == nil || result.CredentialVersion != 0 || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("foreign or unbound submission reached password creation")
		}
	}
	q := identity.RecoveryQuery{TenantID: "tenant", UserID: "user", ActorID: "user", ActorKind: authorization.SubjectUser, OperationID: "identity.password.set", RecordID: "password"}
	for _, change := range []func(*identity.RecoveryQuery){
		func(q *identity.RecoveryQuery) { q.UserID = "foreign" },
		func(q *identity.RecoveryQuery) { q.ActorID = "foreign" },
		func(q *identity.RecoveryQuery) { q.RecordID = "foreign" },
		func(q *identity.RecoveryQuery) { q.OperationID = "identity.password.change" },
		func(*identity.RecoveryQuery) {},
	} {
		candidate := q
		change(&candidate)
		result, err := service.Recover(context.Background(), candidate, otp.CheckRecovery{}, caller)
		if err == nil || result.CredentialVersion != 0 || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("foreign or missing original recovery reached native IO")
		}
	}
}

func firstPasswordServiceCommand(t *testing.T) (identity.Command, kernel.FirstPasswordIntent, *Repository) {
	t.Helper()
	_, row, policy := storedFixture(t)
	hash, err := primitive.ParseEncodedHash(row.hash, policy.Limits())
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	i := kernel.FirstPasswordIntent{Credential: identity.CredentialRef{ID: "password", TenantID: "tenant", UserID: "user", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 1}, Authority: kernel.UserAuthorityAdmission{UserAuthorityVersion: 1, IdentifierAuthorityVersion: 2, CredentialAuthorityVersion: 3}}
	fields, err := kernel.FirstPasswordFields(i)
	if err != nil {
		t.Fatal(err)
	}
	op := kernel.FirstPasswordRegistration().Operation
	b := identity.CommandBinding{CommandID: id, TenantID: "tenant", UserID: "user", ActorID: "user", ActorKind: authorization.SubjectUser, RecordID: "password", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "first-password", PolicyVersion: 1, CorrelationID: string(id)}
	code, err := auth.NewOneTimeCode("193847")
	if err != nil {
		t.Fatal("synthetic code unavailable")
	}
	c, err := identity.NewFeaturePasswordFirstSetCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields}, hash, code, bearer.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	return c, i, &Repository{policy: policy, maximumDuration: time.Second}
}

func TestFirstPasswordServicePhaseRejectsDetachedWorkAndReconstructedCustody(t *testing.T) {
	c, intent, repository := firstPasswordServiceCommand(t)
	p := &firstPasswordPhase{service: &firstPasswordService{repository: repository}, expected: c, intent: intent, factorVersion: 7}
	for _, stage := range []func(context.Context, kernel.Work, identity.Command) error{
		p.AdmitFeaturePreparation,
		func(ctx context.Context, w kernel.Work, c identity.Command) error {
			_, err := p.ApplyFeature(ctx, w, c)
			return err
		},
		p.CheckFeatureCommit,
	} {
		if err := stage(context.Background(), kernel.Work{}, c); err == nil {
			t.Fatal("detached Work granted early, mutation or final authority")
		}
	}
	spec, _ := c.PasswordFirstSetFeature()
	hash, code, session, _ := c.PasswordFirstSetCustody()
	rebuilt, err := identity.NewFeaturePasswordFirstSetCommand(spec, hash, code, session)
	if err != nil {
		t.Fatal(err)
	}
	if p.matches(rebuilt) || !p.matches(c) {
		t.Fatal("reconstructed scalar-equivalent command replaced the exact original invocation")
	}
	if status, err := p.RecoverParticipant(context.Background(), kernel.RecoveryWork{}); err != nil || status != kernel.RecoveryUnknown {
		t.Fatal("current material absence manufactured original noncommit proof")
	}
}

func TestFirstPasswordServiceReceiptRejectsForeignCommittedTransition(t *testing.T) {
	c, _, _ := firstPasswordServiceCommand(t)
	spec, _ := c.PasswordFirstSetFeature()
	receipt := identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, Feature: &identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}}
	for _, change := range []func(*identity.CommandResult){
		func(r *identity.CommandResult) { r.Binding.CommandID, _ = identity.NewCommandID() },
		func(r *identity.CommandResult) { r.Feature = nil },
		func(r *identity.CommandResult) {
			r.Feature = &identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 2}
		},
	} {
		candidate := receipt
		change(&candidate)
		got, err := firstPasswordReceipt(spec.Binding.CommandID, candidate, nil)
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) || got.CredentialVersion != 0 || got.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("foreign/malformed committed receipt exposed a successful first password")
		}
	}
}

func TestFirstPasswordServiceSelectsOnlyOriginalSessionFields(t *testing.T) {
	c, _, _ := firstPasswordServiceCommand(t)
	spec, _ := c.PasswordFirstSetFeature()
	sourceStart := len(spec.Fields)
	// This is only the shared source-session projection contract. Actual OTP
	// authentication and first-set authority remain with native confirmation.
	_, _, fields, _ := phonePrimaryFixture(t, "identity.phone.send-verification")
	for _, field := range fields {
		if strings.HasPrefix(field.Name, "source-session.") {
			spec.Fields = append(spec.Fields, field)
		}
	}
	if err := firstPasswordOriginalSession(spec); err != nil {
		t.Fatal("joint first-password metadata prevented restoration of its original source-session projection", err)
	}
	for _, change := range []func(*identity.FeatureCommandSpec){
		func(s *identity.FeatureCommandSpec) { s.Fields = s.Fields[:sourceStart] },
		func(s *identity.FeatureCommandSpec) { s.Fields = append(s.Fields, s.Fields[sourceStart]) },
		func(s *identity.FeatureCommandSpec) {
			s.Fields = append(s.Fields, identity.FeatureField{Name: "source-session.unknown", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "unknown"}})
		},
	} {
		candidate := spec
		candidate.Fields = append([]identity.FeatureField(nil), spec.Fields...)
		change(&candidate)
		if err := firstPasswordOriginalSession(candidate); err == nil {
			t.Fatal("missing, duplicate or foreign source-session projection was accepted")
		}
	}
}
