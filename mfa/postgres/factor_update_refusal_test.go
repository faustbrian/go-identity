package mfapostgres

import (
	"context"
	"errors"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type factorUpdateRefusalPrimary struct {
	TOTPActivePrimary
	original session.Session
}

func (p factorUpdateRefusalPrimary) Original() (session.Session, error) { return p.original, nil }

type factorUpdateRefusalSource struct {
	original session.Session
	observed session.GetResult
}

func (s factorUpdateRefusalSource) PrepareFactorUpdate(context.Context, mfa.FactorUpdateRequest, identity.CommandID) (TOTPActivePrimary, session.GetResult, error) {
	return factorUpdateRefusalPrimary{original: s.original}, s.observed, nil
}

func (factorUpdateRefusalSource) RestoreFactorUpdate(context.Context, mfa.FactorUpdateRequest, identity.CommandID, []byte) (TOTPActivePrimary, error) {
	return nil, identity.UnavailableError{}
}

// factorUpdateRefusalPhase is a factor-update preparation for the caller
// "actor" whose primary returns original and observed.
func factorUpdateRefusalPhase(original session.Session, observed session.GetResult) (*factorUpdatePhase, kernel.RequestKeyPreparationBinding) {
	operation := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.factor-update", SchemaID: "mfa-factor-update", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	shared := &totpEnrollmentState{config: TOTPEnrollmentConfig{RequestKeys: kernel.RequestKeyConfig{Namespace: "mfa", Policy: kernel.CommandQueryPolicy{PolicyVersion: 1}}}}
	state := &factorUpdateState{shared: shared, operation: operation, config: FactorUpdateConfig{Primary: factorUpdateRefusalSource{original: original, observed: observed}}}
	caller := authorization.DecisionContext{Request: authorization.Request{Subject: authorization.Subject{ID: "actor", Kind: authorization.SubjectUser}}}
	p := &factorUpdatePhase{state: state, request: mfa.FactorUpdateRequest{TenantID: "tenant", Caller: caller, FactorProof: auth.Proof{ID: "BAQEBAQEBAQEBAQEBAQEBA"}}}
	k := kernel.RequestKeyPreparationBinding{Namespace: "mfa", PolicyVersion: 1, IntentDigest: [32]byte{1},
		Scope:     kernel.RequestKeyScope{TenantID: "tenant", ActorID: "actor", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: operation.OperationID},
		Admission: kernel.RequestKeyAdmission{CommandID: "AwMDAwMDAwMDAwMDAwMDAw", FingerprintKeyVersion: 1},
		Feature:   kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: operation}}
	return p, k
}

// TestFactorUpdatePreparationDefiniteRefusalsAreProofDenials proves the
// caller's own definite refusals answer a proof denial (403) rather than a
// redacted outage: a proof naming this command, an original session that is
// not the caller's, and an observation that is no longer valid.
func TestFactorUpdatePreparationDefiniteRefusalsAreProofDenials(t *testing.T) {
	foreign := passwordMFALocaleFactorSession(t, "totp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	for name, build := range map[string]func() (*factorUpdatePhase, kernel.RequestKeyPreparationBinding){
		"proof naming this command": func() (*factorUpdatePhase, kernel.RequestKeyPreparationBinding) {
			p, k := factorUpdateRefusalPhase(foreign, session.GetResult{})
			p.request.FactorProof.ID = auth.ProofID(k.Admission.CommandID)
			return p, k
		},
		"another user's or an expired session": func() (*factorUpdatePhase, kernel.RequestKeyPreparationBinding) {
			return factorUpdateRefusalPhase(foreign, session.GetResult{Authenticated: true})
		},
	} {
		p, k := build()
		_, err := p.PrepareRequestKey(context.Background(), k, identity.RequestIntent{})
		if !errors.As(err, new(identity.ProofDeniedError)) {
			t.Fatal("a definite factor-update refusal was not a proof denial", name, err)
		}
	}
}
