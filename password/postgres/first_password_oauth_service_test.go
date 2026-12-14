package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestOAuthFirstPasswordSignedRecordCommitmentPreservesEveryOriginal(t *testing.T) {
	r := originalReauthenticationFixture(t)
	r.ProofVersion = 1
	r.Proof.Proof.Method, r.Proof.Proof.Purpose, r.Proof.Action = "oauth", "identity.password.set", "identity.password.set"
	want, err := oauthFirstPasswordRecordDigest(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*auth.SignedReauthenticationRecord){
		func(r *auth.SignedReauthenticationRecord) { r.Signature[0]++ },
		func(r *auth.SignedReauthenticationRecord) { r.CredentialVersion-- },
		func(r *auth.SignedReauthenticationRecord) { r.Proof.SessionVersion-- },
		func(r *auth.SignedReauthenticationRecord) {
			r.Proof.Proof.IssuedAt = r.Proof.Proof.IssuedAt.Add(time.Nanosecond)
		},
		func(r *auth.SignedReauthenticationRecord) { r.KeyID = "other-key" },
	} {
		candidate := r
		candidate.Signature = bytes.Clone(r.Signature)
		change(&candidate)
		if got, err := oauthFirstPasswordRecordDigest(candidate); err != nil || got == want {
			t.Fatal("changed signed original aliased command commitment", err)
		}
	}
	if err := oauthFirstPasswordProof(r.Proof, "tenant", "user", "backend", time.Minute, r.Proof.Proof.IssuedAt); err != nil {
		t.Fatal("original OAuth proof structure denied", err)
	}
	if err := oauthFirstPasswordProof(r.Proof, "tenant", "user", "backend", time.Minute, r.Proof.Proof.IssuedAt.Add(time.Minute+time.Nanosecond)); err == nil {
		t.Fatal("maximum-age deadline was renewed")
	}
}

func TestOAuthFirstPasswordServiceRequiresExplicitNativeComposition(t *testing.T) {
	if service, err := NewOAuthFirstPasswordService(nil, OAuthFirstPasswordConfig{}); err == nil || service != nil {
		t.Fatal("missing native OAuth/session/password/risk composition enabled first password")
	}
	for _, service := range []*OAuthFirstPasswordService{nil, {}} {
		if got, err := service.Set(t.Context(), OAuthFirstPasswordRequest{}); err == nil || got != (OAuthFirstPasswordResult{}) {
			t.Fatal("unconfigured first-password creation succeeded")
		}
		if got, err := service.Recover(t.Context(), identity.RecoveryQuery{}, authorization.DecisionContext{}); err == nil || got != (OAuthFirstPasswordResult{}) {
			t.Fatal("unconfigured first-password recovery disclosed a receipt")
		}
	}
}

func TestOAuthFirstPasswordPhaseRequiresOriginalInvocationAndProofConsumption(t *testing.T) {
	s, intent, hash, policy := firstPasswordMaterialFixture(t)
	s = firstPasswordOAuthMaterialSpec(s)
	c := firstPasswordOAuthMaterialCommand(t, s, hash)
	p := &oauthFirstPasswordPhase{service: &oauthFirstPasswordService{repository: &Repository{policy: policy}}, expected: c, intent: intent}
	_, cookie, proof, _ := c.OAuthFirstPasswordCustody()
	rebuilt, err := identity.NewFeatureOAuthFirstPasswordCommand(s, hash, cookie, proof)
	if err != nil {
		t.Fatal(err)
	}
	if p.matches(rebuilt) || !p.matches(c) {
		t.Fatal("reconstructed command replaced original custody")
	}
	for _, run := range []func(context.Context, kernel.Work, identity.Command) error{
		p.ConsumeOAuthFirstPasswordProof,
		func(ctx context.Context, w kernel.Work, c identity.Command) error {
			_, err := p.ApplyFeature(ctx, w, c)
			return err
		},
		p.CheckFeatureCommit,
	} {
		if err := run(t.Context(), kernel.Work{}, c); err == nil {
			t.Fatal("detached Work bypassed proof consumption or final admission")
		}
	}
	if got, err := p.RecoverParticipant(t.Context(), kernel.RecoveryWork{}); err != nil || got != kernel.RecoveryUnknown {
		t.Fatal("present material manufactured original noncommit proof")
	}
}

func TestOAuthFirstPasswordReceiptSelectsOnlyOriginalInitialTransition(t *testing.T) {
	s, _, _, _ := firstPasswordMaterialFixture(t)
	s = firstPasswordOAuthMaterialSpec(s)
	result := identity.CommandResult{Binding: s.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "original-audit", Feature: &identity.FeatureReceipt{Operation: s.Operation, AfterVersion: 1}}
	got, err := oauthFirstPasswordReceipt(s.Binding.CommandID, result, nil)
	if err != nil || got.CredentialVersion != 1 || got.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("exact initial OAuth receipt was denied", err)
	}
	for _, change := range []func(*identity.CommandResult){
		func(r *identity.CommandResult) {
			r.Feature = &identity.FeatureReceipt{Operation: kernel.FirstPasswordRegistration().Operation, AfterVersion: 1}
		},
		func(r *identity.CommandResult) {
			r.Feature = &identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: 1, AfterVersion: 2}
		},
		func(r *identity.CommandResult) { r.Binding.CommandID, _ = identity.NewCommandID() },
		func(r *identity.CommandResult) { r.Feature = nil },
	} {
		changed := result
		change(&changed)
		if got, err := oauthFirstPasswordReceipt(s.Binding.CommandID, changed, nil); err == nil || got.CredentialVersion != 0 || got.Outcome != identity.CommitOutcomeUnknown {
			t.Fatal("foreign or replacement receipt exposed initial-password success")
		}
	}
	if got, err := oauthFirstPasswordReceipt(s.Binding.CommandID, result, password.ErrPasswordWork); !errors.Is(err, password.ErrPasswordWork) || got.CredentialVersion != 0 {
		t.Fatal("failed original acknowledgement exposed verifier success")
	}
}

func TestOAuthFirstPasswordServiceRedactsCustody(t *testing.T) {
	for _, value := range []any{OAuthFirstPasswordConfig{}, OAuthFirstPasswordRequest{}, OAuthFirstPasswordService{}, KeyedOAuthFirstPasswordConfig{}, KeyedOAuthFirstPasswordRequest{}, KeyedOAuthFirstPasswordService{}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if !strings.Contains(fmt.Sprintf(verb, value), "redacted") {
				t.Fatal("diagnostic traversed private OAuth first-password custody")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("OAuth first-password custody serialized")
		}
	}
}
