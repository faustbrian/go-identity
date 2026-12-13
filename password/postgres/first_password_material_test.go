package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	primitive "github.com/faustbrian/go-password/v2"
)

type firstPasswordMaterialReader interface {
	firstPasswordMaterial(identity.Command, kernel.FirstPasswordIntent) (primitive.EncodedHash, error)
}

func firstPasswordMaterialFixture(t *testing.T) (identity.FeatureCommandSpec, kernel.FirstPasswordIntent, primitive.EncodedHash, primitive.Policy) {
	t.Helper()
	_, row, policy := storedFixture(t)
	hash, err := primitive.ParseEncodedHash(row.hash, policy.Limits())
	if err != nil {
		t.Fatal("synthetic material unavailable")
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	i := kernel.FirstPasswordIntent{Credential: identity.CredentialRef{ID: "initial-password", TenantID: "tenant", UserID: "user", Owner: "identity/password", Kind: identity.CredentialPassword, Version: 1}, Authority: kernel.UserAuthorityAdmission{UserAuthorityVersion: 7, IdentifierAuthorityVersion: 11, CredentialAuthorityVersion: 13}}
	fields, err := kernel.FirstPasswordFields(i)
	if err != nil {
		t.Fatal(err)
	}
	op := kernel.FirstPasswordRegistration().Operation
	b := identity.CommandBinding{CommandID: id, TenantID: i.Credential.TenantID, UserID: i.Credential.UserID, ActorID: identity.ActorID(i.Credential.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: string(i.Credential.ID), PolicyID: "first-password", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: string(id)}
	return identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields}, i, hash, policy
}

func firstPasswordMaterialCommand(t *testing.T, s identity.FeatureCommandSpec, h primitive.EncodedHash) identity.Command {
	t.Helper()
	code, err := authproof.NewOneTimeCode("193847")
	if err != nil {
		t.Fatal("synthetic code unavailable")
	}
	c, err := identity.NewFeaturePasswordFirstSetCommand(s, h, code, auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestFirstPasswordMaterialRetainsOnlyExactInitialVerifier(t *testing.T) {
	s, intent, hash, policy := firstPasswordMaterialFixture(t)
	r := &Repository{policy: policy}
	reader, ok := any(r).(firstPasswordMaterialReader)
	if !ok {
		t.Fatal("native initial-password material owner is missing")
	}
	c := firstPasswordMaterialCommand(t, s, hash)
	got, err := reader.firstPasswordMaterial(c, intent)
	if err != nil || got.String() != hash.String() {
		t.Fatal("exact initial typed verifier denied or changed")
	}
	for _, epoch := range []uint64{1<<53 + 1, 1 << 63, ^uint64(0)} {
		i := intent
		i.Authority.CredentialAuthorityVersion = epoch
		candidate := s
		candidate.Fields, err = kernel.FirstPasswordFields(i)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := reader.firstPasswordMaterial(firstPasswordMaterialCommand(t, candidate, hash), i); err != nil || got.String() != hash.String() {
			t.Fatal("full-width original epoch was changed")
		}
	}
	for name, mutate := range map[string]func(*identity.FeatureCommandSpec){
		"foreign actor":  func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "foreign" },
		"foreign tenant": func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "foreign" },
		"foreign user":   func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "foreign" },
		"foreign target": func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "foreign" },
		"missing field":  func(s *identity.FeatureCommandSpec) { s.Fields = s.Fields[:len(s.Fields)-1] },
		"unknown first-password field": func(s *identity.FeatureCommandSpec) {
			s.Fields = append(s.Fields, identity.FeatureField{Name: "first-password.unknown", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "unknown"}})
		},
		"changed epoch":            func(s *identity.FeatureCommandSpec) { s.Fields[len(s.Fields)-1].Value.Uint64++ },
		"narrowed credential kind": func(s *identity.FeatureCommandSpec) { s.Fields[4].Value.Uint64 = 1<<32 + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := s
			candidate.Fields = append([]identity.FeatureField(nil), s.Fields...)
			mutate(&candidate)
			got, err := reader.firstPasswordMaterial(firstPasswordMaterialCommand(t, candidate, hash), intent)
			if !errors.Is(err, password.ErrPasswordWork) || got.String() != "" {
				t.Fatal("foreign or noncanonical original intent obtained verifier")
			}
		})
	}
	plain, err := identity.NewFeatureCommand(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []identity.Command{{}, plain} {
		if got, err := reader.firstPasswordMaterial(c, intent); !errors.Is(err, password.ErrPasswordWork) || got.String() != "" {
			t.Fatal("missing joint verifier/code/bearer custody admitted")
		}
	}
	legacy, err := primitive.ParseEncodedHash("$argon2id$v=19$m=16,t=1,p=1$c3ludGhldGlj$RkFLRUZBS0VGQUtFRkFLRQ", policy.Limits())
	if err != nil {
		t.Fatal("synthetic legacy material unavailable")
	}
	if got, err := reader.firstPasswordMaterial(firstPasswordMaterialCommand(t, s, legacy), intent); !errors.Is(err, password.ErrPasswordWork) || got.String() != "" {
		t.Fatal("legacy verification profile accepted for initial issuance")
	}
	for _, r := range []*Repository{nil, {}} {
		reader := any(r).(firstPasswordMaterialReader)
		if got, err := reader.firstPasswordMaterial(c, intent); !errors.Is(err, password.ErrPasswordWork) || got.String() != "" {
			t.Fatal("zero material owner admitted verifier")
		}
	}
}

type firstPasswordMaterialWriter interface {
	applyFirstPasswordMaterial(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, kernel.FirstPasswordIntent) error
	checkFirstPasswordMaterialCommit(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, kernel.FirstPasswordIntent) error
}

func TestFirstPasswordMaterialRejectsZeroWorkAndRepository(t *testing.T) {
	s, intent, hash, policy := firstPasswordMaterialFixture(t)
	c := firstPasswordMaterialCommand(t, s, hash)
	for _, r := range []*Repository{nil, {}, {maximumDuration: time.Second, policy: policy}} {
		writer, ok := any(r).(firstPasswordMaterialWriter)
		if !ok {
			t.Fatal("native initial-password write and final fence are missing")
		}
		if err := writer.applyFirstPasswordMaterial(context.Background(), kernel.Work{}, nil, c, intent); !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("zero writer admitted initial password")
		}
		if err := writer.checkFirstPasswordMaterialCommit(context.Background(), kernel.Work{}, nil, c, intent); !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("zero writer admitted initial-password final fence")
		}
	}
}
