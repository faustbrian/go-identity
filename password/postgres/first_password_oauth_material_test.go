package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	primitive "github.com/faustbrian/go-password/v2"
)

func firstPasswordOAuthMaterialSpec(s identity.FeatureCommandSpec) identity.FeatureCommandSpec {
	s.Operation = kernel.OAuthFirstPasswordRegistration().Operation
	s.Binding.OperationID, s.Binding.SchemaID, s.Binding.SchemaVersion = s.Operation.OperationID, s.Operation.SchemaID, s.Operation.SchemaVersion
	return s
}

func firstPasswordOAuthMaterialCommand(t *testing.T, s identity.FeatureCommandSpec, hash primitive.EncodedHash) identity.Command {
	t.Helper()
	now := time.Date(2026, 12, 14, 8, 0, 0, 123456789, time.UTC)
	proof := authproof.ReauthenticationProof{Proof: authproof.Proof{
		ID: authproof.ProofID(strings.Repeat("p", 22)), Tenant: string(s.Binding.TenantID), Subject: string(s.Binding.UserID),
		Method: "oauth", Assurance: authproof.AssuranceSingleFactor, Purpose: "identity.password.set", Audience: "identity-platform",
		IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}, SessionID: "original-session", SessionVersion: ^uint64(0), Action: s.Operation.OperationID}
	cookie := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	c, err := identity.NewFeatureOAuthFirstPasswordCommand(s, hash, cookie, proof)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestFirstPasswordOAuthMaterialSharesOnlyExactInitialVerifierMapping(t *testing.T) {
	s, intent, hash, policy := firstPasswordMaterialFixture(t)
	r := &Repository{policy: policy}
	for _, profile := range []struct {
		name         string
		registration kernel.FeatureRegistration
		command      func(*testing.T, identity.FeatureCommandSpec, primitive.EncodedHash) identity.Command
	}{
		{"OTP", kernel.FirstPasswordRegistration(), firstPasswordMaterialCommand},
		{"OAuth", kernel.OAuthFirstPasswordRegistration(), firstPasswordOAuthMaterialCommand},
	} {
		t.Run(profile.name, func(t *testing.T) {
			spec := s
			spec.Operation = profile.registration.Operation
			spec.Binding.SchemaID = spec.Operation.SchemaID
			c := profile.command(t, spec, hash)
			metadata, registration, material, ok := firstPasswordMaterialProfile(c)
			if !ok || registration != profile.registration || metadata.Binding != spec.Binding || material.String() != hash.String() {
				t.Fatal("original custody selected a different material profile")
			}
			got, err := r.firstPasswordMaterial(c, intent)
			if err != nil || got.String() != hash.String() || got.Algorithm() != hash.Algorithm() {
				t.Fatal("exact initial verifier denied or changed")
			}
		})
	}
	for _, epoch := range []uint64{1<<53 + 1, 1 << 63, ^uint64(0)} {
		i := intent
		i.Authority.CredentialAuthorityVersion = epoch
		spec := firstPasswordOAuthMaterialSpec(s)
		var err error
		spec.Fields, err = kernel.FirstPasswordFields(i)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := r.firstPasswordMaterial(firstPasswordOAuthMaterialCommand(t, spec, hash), i); err != nil || got.String() != hash.String() {
			t.Fatal("OAuth custody narrowed the original authority epoch")
		}
	}
}

func TestFirstPasswordOAuthMaterialRejectsForeignIntentAndIssuancePolicy(t *testing.T) {
	s, intent, hash, policy := firstPasswordMaterialFixture(t)
	s = firstPasswordOAuthMaterialSpec(s)
	r := &Repository{policy: policy}
	for name, mutate := range map[string]func(*identity.FeatureCommandSpec){
		"foreign tenant": func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "other-tenant" },
		"foreign user": func(s *identity.FeatureCommandSpec) {
			s.Binding.UserID, s.Binding.ActorID = "other-user", "other-user"
		},
		"foreign credential": func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "other-password" },
		"missing field":      func(s *identity.FeatureCommandSpec) { s.Fields = s.Fields[:len(s.Fields)-1] },
		"changed epoch":      func(s *identity.FeatureCommandSpec) { s.Fields[len(s.Fields)-1].Value.Uint64++ },
		"narrowed kind":      func(s *identity.FeatureCommandSpec) { s.Fields[4].Value.Uint64 = 1<<32 + 1 },
		"unknown field": func(s *identity.FeatureCommandSpec) {
			s.Fields = append(s.Fields, identity.FeatureField{Name: "first-password.unknown", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "unknown"}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := s
			candidate.Fields = append([]identity.FeatureField(nil), s.Fields...)
			mutate(&candidate)
			got, err := r.firstPasswordMaterial(firstPasswordOAuthMaterialCommand(t, candidate, hash), intent)
			if !errors.Is(err, password.ErrPasswordWork) || got.String() != "" {
				t.Fatal("OAuth custody admitted foreign or noncanonical initial intent")
			}
		})
	}
	legacy, err := primitive.ParseEncodedHash("$argon2id$v=19$m=16,t=1,p=1$c3ludGhldGlj$RkFLRUZBS0VGQUtFRkFLRQ", policy.Limits())
	if err != nil {
		t.Fatal("synthetic legacy material unavailable")
	}
	if got, err := r.firstPasswordMaterial(firstPasswordOAuthMaterialCommand(t, s, legacy), intent); !errors.Is(err, password.ErrPasswordWork) || got.String() != "" {
		t.Fatal("OAuth custody admitted a non-issuance verifier profile")
	}
}

func TestFirstPasswordOAuthMaterialRejectsUnboundCustodyAndWork(t *testing.T) {
	s, intent, hash, policy := firstPasswordMaterialFixture(t)
	s = firstPasswordOAuthMaterialSpec(s)
	plain, err := identity.NewFeatureCommand(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []identity.Command{{}, plain} {
		if _, _, material, ok := firstPasswordMaterialProfile(c); ok || material.String() != "" {
			t.Fatal("metadata without original custody selected initial material")
		}
		if got, err := (&Repository{policy: policy}).firstPasswordMaterial(c, intent); !errors.Is(err, password.ErrPasswordWork) || got.String() != "" {
			t.Fatal("unbound OAuth metadata obtained verifier")
		}
	}
	c := firstPasswordOAuthMaterialCommand(t, s, hash)
	for _, r := range []*Repository{nil, {}, {policy: policy}} {
		if got, err := r.firstPasswordMaterialScope(kernel.Work{}, nil, c, intent); !errors.Is(err, password.ErrPasswordWork) || got.String() != "" {
			t.Fatal("detached OAuth work obtained initial verifier")
		}
		if err := r.applyFirstPasswordMaterial(context.Background(), kernel.Work{}, nil, c, intent); !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("detached OAuth work created initial material")
		}
		if err := r.checkFirstPasswordMaterialCommit(context.Background(), kernel.Work{}, nil, c, intent); !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("detached OAuth work passed final material fence")
		}
	}
}
