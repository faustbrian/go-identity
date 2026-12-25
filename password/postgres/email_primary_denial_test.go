package passwordpostgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// A missing cookie synchronizer is a genuine CSRF mismatch: keyed preparation
// reports the definite ProofDeniedError, while every existing caller keeps the
// ForbiddenError it maps today.
func TestEmailPrimaryKeyedPreparationDeniesDefinitely(t *testing.T) {
	source := &ReauthenticationService{}
	source.c.Repository.MaximumDuration = time.Second
	s := &EmailPrimarySource{source: source, validator: &auth.AuthorityAuthenticator{}, config: EmailPrimaryConfig{Transport: session.CredentialCookie}}
	request := EmailPrimaryRequest{TenantID: "tenant", CommandID: "AwMDAwMDAwMDAwMDAwMDAw", AddressID: "BAQEBAQEBAQEBAQEBAQEBA",
		Caller: authorization.DecisionContext{Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user"}}}}
	if _, err := s.prepareKeyed(t.Context(), request); err != (identity.ProofDeniedError{}) {
		t.Fatal("keyed CSRF mismatch was not a definite denial", err)
	}
	if _, err := s.Prepare(t.Context(), request); err != (identity.ForbiddenError{}) {
		t.Fatal("existing callers lost their ForbiddenError", err)
	}
}

// A revoked, expired or absent session is a definite refusal: keyed
// preparation reports ProofDeniedError so the kernel passes a typed 403,
// while every non-definite caller keeps the session's ForbiddenError.
func TestEmailPrimaryKeyedPreparationDeniesRefusedSession(t *testing.T) {
	source := &ReauthenticationService{}
	source.c.Repository.MaximumDuration = time.Second
	s := &EmailPrimarySource{source: source, validator: &auth.AuthorityAuthenticator{}, config: EmailPrimaryConfig{Transport: session.CredentialBearer}}
	request := EmailPrimaryRequest{TenantID: "tenant", CommandID: "AwMDAwMDAwMDAwMDAwMDAw", AddressID: "BAQEBAQEBAQEBAQEBAQEBA",
		Caller: authorization.DecisionContext{Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user"}}}}
	if _, err := s.prepareKeyed(t.Context(), request); err != (identity.ProofDeniedError{}) {
		t.Fatal("keyed preparation did not deny a refused session definitely", err)
	}
	if _, err := s.Prepare(t.Context(), request); err != (identity.ForbiddenError{}) {
		t.Fatal("a non-definite caller lost the session's ForbiddenError", err)
	}
}

// Definite mode separates a policy Deny from a failure to decide: Deny is a
// proof denial, while an outage, stale revision or cancellation never is.
func TestEmailPrimaryDefiniteDecisionClassification(t *testing.T) {
	const revision = 7
	b := identity.CommandBinding{TenantID: "tenant", UserID: "user", ActorID: "user", OperationID: "identity.email.change-request"}
	caller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user"}}}
	target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: "identity.email.change-request", Audience: "audience"}
	decision := func(outcome authorization.Outcome, rev authorization.Revision, err error) decideFunc {
		return func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: outcome, Revision: rev}, err
		}
	}
	for name, c := range map[string]struct {
		decide decideFunc
		want   error
	}{
		"allow":  {decision(authorization.Allow, revision, nil), nil},
		"deny":   {decision(authorization.Deny, revision, nil), identity.ProofDeniedError{}},
		"outage": {decision(0, 0, authorization.ErrDecisionUnavailable), identity.UnavailableError{}},
		"stale":  {decision(authorization.Allow, revision-1, nil), identity.UnavailableError{}},
	} {
		s := &ReauthenticationService{}
		s.c.Coordinator.AdmissionPolicy = &kernel.CommandQueryPolicy{Authorization: c.decide, PolicyVersion: revision}
		allowed, err := s.decideProofMethod(t.Context(), caller, b, target, "password", "single-factor", 1)
		if got := proofDecisionFailure(t.Context(), allowed, err); got != c.want {
			t.Fatal("decision misclassified", name, got)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := proofDecisionFailure(ctx, false, identity.UnavailableError{}); !errors.Is(got, context.Canceled) {
		t.Fatal("cancellation became a denial or outage", got)
	}
}

// An absent or mismatched record and a stable validator rejection are proof
// denials; any other store or validator failure is unavailable in definite
// mode and keeps the legacy ForbiddenError otherwise.
func TestEmailPrimaryDefiniteProofClassification(t *testing.T) {
	ctx := t.Context()
	outage := errors.New("private proof store outage")
	for name, c := range map[string]struct {
		got, want error
	}{
		"record absent":           {proofRecordFailure(ctx, auth.ErrInvalidProof, false, true), identity.ProofDeniedError{}},
		"record mismatch":         {proofRecordFailure(ctx, nil, true, true), identity.ProofDeniedError{}},
		"record match":            {proofRecordFailure(ctx, nil, false, true), nil},
		"record outage":           {proofRecordFailure(ctx, outage, false, true), password.ErrPasswordWork},
		"record outage legacy":    {proofRecordFailure(ctx, outage, false, false), identity.ForbiddenError{}},
		"validator expired":       {proofValidationFailure(ctx, auth.ErrExpiredProof, true), identity.ProofDeniedError{}},
		"validator invalid":       {proofValidationFailure(ctx, auth.ErrInvalidProof, true), identity.ProofDeniedError{}},
		"validator outage":        {proofValidationFailure(ctx, outage, true), password.ErrPasswordWork},
		"validator outage legacy": {proofValidationFailure(ctx, outage, false), identity.ForbiddenError{}},
		"validator pass":          {proofValidationFailure(ctx, nil, true), nil},
		"enrolled factor":         {enrolledFactorDenial(true), identity.ProofDeniedError{}},
		"enrolled factor legacy":  {enrolledFactorDenial(false), identity.ForbiddenError{}},
	} {
		if c.got != c.want {
			t.Fatal("proof misclassified", name, c.got)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got := proofRecordFailure(cancelled, outage, false, true); !errors.Is(got, context.Canceled) {
		t.Fatal("cancelled record read lost cancellation", got)
	}
	if got := proofValidationFailure(cancelled, outage, true); !errors.Is(got, context.Canceled) {
		t.Fatal("cancelled validation lost cancellation", got)
	}
}

// A prepared command for another actor, tenant or subject is a definite
// denial in keyed preparation.
func TestKeyedEmailCommandActorMismatchDenies(t *testing.T) {
	scope := kernel.RequestKeyScope{TenantID: "tenant", ActorID: "user", ActorKind: authorization.SubjectUser}
	b := identity.CommandBinding{TenantID: "tenant", ActorID: "user", ActorKind: authorization.SubjectUser, UserID: "user"}
	if err := keyedEmailCommandActorFailure(b, scope); err != nil {
		t.Fatal("matching command denied", err)
	}
	for _, mutate := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.ActorID = "other" },
		func(b *identity.CommandBinding) { b.TenantID = "other" },
		func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		func(b *identity.CommandBinding) { b.UserID = "other" },
	} {
		candidate := b
		mutate(&candidate)
		if err := keyedEmailCommandActorFailure(candidate, scope); err != (identity.ProofDeniedError{}) {
			t.Fatal("foreign command was not a definite denial", err)
		}
	}
}

// The rate-source stage reports only a definite denial as a denial; a
// proof-store outage, stale version or helper ForbiddenError is unavailable.
func TestKeyedEmailRateSourceClassification(t *testing.T) {
	for name, c := range map[string]struct{ in, want error }{
		"none":                       {nil, nil},
		"denial":                     {identity.ProofDeniedError{}, identity.ProofDeniedError{}},
		"store outage":               {password.ErrPasswordWork, identity.UnavailableError{}},
		"stale":                      {identity.ForbiddenError{}, identity.UnavailableError{}},
		"wrapped":                    {fmt.Errorf("private: %w", identity.ProofDeniedError{}), identity.UnavailableError{}},
		"cancelled":                  {context.Canceled, context.Canceled},
		"conflict":                   {identity.ConflictError{CommandID: "AwMDAwMDAwMDAwMDAwMDAw"}, identity.ConflictError{CommandID: "AwMDAwMDAwMDAwMDAwMDAw"}},
		"invalid input":              {identity.InvalidInputError{Field: "number"}, identity.InvalidInputError{Field: "number"}},
		"invalid change":             {phone.ErrInvalidChange, phone.ErrInvalidChange},
		"invalid verification":       {phone.ErrInvalidVerification, phone.ErrInvalidVerification},
		"invalid number":             {phone.ErrNumberInvalid, phone.ErrNumberInvalid},
		"joined input and outage":    {errors.Join(identity.InvalidInputError{Field: "number"}, identity.UnavailableError{}), identity.UnavailableError{}},
		"joined conflict and outage": {errors.Join(identity.ConflictError{}, identity.UnavailableError{}), identity.UnavailableError{}},
		"wrapped number":             {fmt.Errorf("private: %w", phone.ErrNumberInvalid), identity.UnavailableError{}},
	} {
		if got := keyedRateFailure(c.in); got != c.want {
			t.Fatal("rate source misclassified", name, got)
		}
	}
}
