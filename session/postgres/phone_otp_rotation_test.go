package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func phoneOTPRotationFixture(t *testing.T) (session.RotationRequest, *Repository, kernel.CommandPlan) {
	t.Helper()
	request, repo, plan := otpRotationFixture(t)
	command, _ := request.Command()
	r, _ := command.Rotation()
	p, _ := r.Source.OTPAuthentication().Bindings()
	p.IdentifierKind = identity.IdentifierPhone
	proof, err := session.NewOTPAuthentication(p)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := r.Source.Bindings()
	n, _ := r.Successor.Bindings()
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	s.Lookup, _ = token.Digest(key, string(s.TenantID))
	source, err := session.NewSessionWithOTPAndCSRF(s, proof, r.Source.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	next, err := session.NewSessionWithOTPAndCSRF(n, proof, r.Successor.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	now := n.LastActivityAt
	reader, err := session.NewProfileSessionService(rotationObservation{Session: source, Current: s.Authority, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: s.Audience, Clock: sessionReadClock(func() time.Time { return now }), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}, session.AuthenticationOTP, "phone-otp-rotation")
	if err != nil {
		t.Fatal(err)
	}
	// Admission is obtained through the trusted observation boundary, not by
	// treating a structural OTP fixture as a genuinely consumed SMS challenge.
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	caller, err := reader.Get(context.Background(), session.GetRequest{TenantID: s.TenantID, Credential: credential})
	if err != nil || !caller.Authenticated {
		t.Fatal("original phone OTP admission", err)
	}
	command, err = session.NewRotateCommand(r.Binding, source, next)
	if err != nil {
		t.Fatal(err)
	}
	request, err = reader.PrepareRotation(caller, command)
	if err != nil {
		t.Fatal(err)
	}
	repo.rotationPhoneOTP, repo.rotationOTP = repo.rotationOTP, nil
	return request, repo, plan
}

func TestPhoneOTPRotationAdmissionPreservesExactPhoneOwner(t *testing.T) {
	request, repo, plan := phoneOTPRotationFixture(t)
	command, _ := request.Command()
	r, _ := command.Rotation()
	p, _ := r.Source.OTPAuthentication().Bindings()
	s, _ := r.Source.Bindings()
	a, _ := s.Authority.Bindings()
	admission, err := repo.rotationRecordAdmission(r.Source, r.Binding)
	if err != nil || admission.identifier == nil || admission.credential != nil || admission.passkey {
		t.Fatal("explicit verified-phone OTP rotation denied or borrowed another owner", err)
	}
	want := kernel.VerifiedIdentifierAdmission{IdentifierID: p.IdentifierID, Kind: identity.IdentifierPhone, IdentifierVersion: p.IdentifierVersion, VerificationVersion: p.VerificationVersion, User: kernel.UserAuthorityAdmission{UserAuthorityVersion: a.User.Version, IdentifierAuthorityVersion: a.Identifier.Version, CredentialAuthorityVersion: a.Credential.Version}}
	if *admission.identifier != want || admission.directory.GlobalVersion != a.Global.Version || admission.directory.TenantVersion != a.Tenant.Version || admission.policy.Version != a.Authorization.Version {
		t.Fatal("phone identity or original security epochs changed")
	}
	mapped, err := MapRotationRequest(request)
	if err != nil || repo.ValidateFeatureCommand(mapped, plan) != nil {
		t.Fatal("explicit phone OTP native rotation plan denied", err)
	}
}

func TestPhoneOTPRotationNativeMappingPreservesProvenanceLifetimeAndCSRF(t *testing.T) {
	request, _, _ := phoneOTPRotationFixture(t)
	command, _ := request.Command()
	original, _ := command.Rotation()
	mapped, err := MapRotationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	retained, until, transport, err := nativeRotationIntent(mapped)
	if err != nil || until != request.ValidUntil() || transport != session.CredentialCookie {
		t.Fatal("phone rotation changed original deadline or transport", err)
	}
	r, _ := retained.Rotation()
	for _, pair := range [][2]session.Session{{original.Source, r.Source}, {original.Successor, r.Successor}} {
		want, _, wantErr := encodeRecord(pair[0])
		got, _, gotErr := encodeRecord(pair[1])
		wantProof, _ := pair[0].OTPAuthentication().Bindings()
		gotProof, _ := pair[1].OTPAuthentication().Bindings()
		wantCSRF, _ := pair[0].CSRFState().Bindings()
		gotCSRF, _ := pair[1].CSRFState().Bindings()
		if wantErr != nil || gotErr != nil || !bytes.Equal(got, want) || gotProof != wantProof || gotCSRF != wantCSRF {
			t.Fatal("native phone intent lost exact session, OTP or CSRF state")
		}
	}
	s, _ := r.Source.Bindings()
	n, _ := r.Successor.Bindings()
	beforeProof, _ := r.Source.OTPAuthentication().Bindings()
	afterProof, _ := r.Successor.OTPAuthentication().Bindings()
	beforeLife, _ := r.Source.Lifetime(n.LastActivityAt)
	afterLife, _ := r.Successor.Lifetime(n.LastActivityAt)
	beforeRemember, _ := s.Remember.Bindings()
	afterRemember, _ := n.Remember.Bindings()
	beforeCSRF, _ := r.Source.CSRFState().Bindings()
	afterCSRF, _ := r.Successor.CSRFState().Bindings()
	if s.Authentication != n.Authentication || beforeRemember != afterRemember || !s.IssuedAt.Equal(n.IssuedAt) || beforeProof != afterProof || !beforeLife.AbsoluteExpiresAt.Equal(afterLife.AbsoluteExpiresAt) || beforeCSRF == afterCSRF {
		t.Fatal("phone refresh changed authentication/lifetime or reused predecessor CSRF")
	}
}

func TestPhoneOTPRotationAdmissionRejectsForeignScopeAndUnselectedVariants(t *testing.T) {
	request, repo, _ := phoneOTPRotationFixture(t)
	command, _ := request.Command()
	r, _ := command.Rotation()
	for _, change := range []struct {
		name  string
		apply func(*identity.CommandBinding)
	}{
		{"tenant", func(b *identity.CommandBinding) { b.TenantID = "other" }},
		{"user", func(b *identity.CommandBinding) { b.UserID = "other" }},
		{"actor", func(b *identity.CommandBinding) { b.ActorID = "other" }},
		{"actor-kind", func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount }},
		{"session", func(b *identity.CommandBinding) { b.RecordID = "other" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			binding := r.Binding
			change.apply(&binding)
			if _, err := repo.rotationRecordAdmission(r.Source, binding); err == nil {
				t.Fatal("phone rotation changed original caller or session ownership")
			}
		})
	}
	_, mfa := mfaCompletionMappingFixture(t, true)
	passkey, _, _ := passkeySessionFixture(t)
	for _, record := range []session.Session{magicLinkRecordFixture(t, true), mfa, passkey} {
		s, _ := record.Bindings()
		binding := r.Binding
		binding.TenantID, binding.UserID, binding.ActorID, binding.RecordID = s.TenantID, s.UserID, identity.ActorID(s.UserID), s.SessionID
		if _, err := repo.rotationRecordAdmission(record, binding); err == nil {
			t.Fatal("phone OTP selection borrowed an omitted method or factor")
		}
	}
	for _, mismatch := range []string{"deployment", "namespace", "audience"} {
		t.Run(mismatch, func(t *testing.T) {
			changed := *repo.rotationPhoneOTP
			switch mismatch {
			case "deployment":
				changed.GlobalAuthorityID = "other"
			case "namespace":
				changed.PolicyNamespace = "other"
			case "audience":
				changed.Audience = "other"
			}
			foreign := *repo
			foreign.rotationPhoneOTP = &changed
			if _, err := foreign.rotationRecordAdmission(r.Source, r.Binding); err == nil {
				t.Fatal("phone rotation accepted another deployment, policy namespace or audience")
			}
		})
	}
}

func TestPhoneOTPRotationConstructorsKeepEmailSelectionSeparate(t *testing.T) {
	pool, config, magicLink, profile := singleFactorRotationComposition(t)
	phoneRequest, _, phonePlan := phoneOTPRotationFixture(t)
	phoneCommand, _ := phoneRequest.Command()
	phoneRotation, _ := phoneCommand.Rotation()
	emailRequest, _, emailPlan := otpRotationFixture(t)
	_, _, passkeyProfile, _ := passkeyRotationFixture(t)
	passkeyProfile.GlobalAuthorityID = profile.GlobalAuthorityID
	passkey := PasskeySessionAdmission{Profile: passkeyProfile, Authority: &passkeyRotationAuthority{}}
	for _, selection := range []struct {
		name         string
		phone, email bool
		build        func() (*RotationExecutor, error)
	}{
		{"default", false, false, func() (*RotationExecutor, error) { return NewRotationExecutor(pool, config) }},
		{"email-only", false, true, func() (*RotationExecutor, error) { return NewOTPRotationExecutor(pool, config, profile) }},
		{"phone-only", true, false, func() (*RotationExecutor, error) { return NewPhoneOTPRotationExecutor(pool, config, profile) }},
		{"selected-email-only", false, true, func() (*RotationExecutor, error) {
			return NewSelectedSingleFactorRotationExecutor(pool, config, SelectedSingleFactorRotationProfiles{nil, &profile, nil})
		}},
		{"selected-phone-only", true, false, func() (*RotationExecutor, error) {
			return NewSelectedSingleFactorRotationExecutorWithPhoneOTP(pool, config, SelectedSingleFactorRotationProfiles{}, profile)
		}},
		{"all-selected", true, true, func() (*RotationExecutor, error) {
			return NewSelectedSingleFactorRotationExecutorWithPhoneOTP(pool, config, SelectedSingleFactorRotationProfiles{MagicLink: &magicLink, OTP: &profile, Passkey: &passkey}, profile)
		}},
	} {
		t.Run(selection.name, func(t *testing.T) {
			executor, err := selection.build()
			if err != nil {
				t.Fatal(err)
			}
			if selection.name == "all-selected" {
				magicRequest, _, _ := magicLinkRotationFixture(t)
				magicCommand, _ := magicRequest.Command()
				magicRotation, _ := magicCommand.Rotation()
				if admission, err := executor.owned.native.rotationRecordAdmission(magicRotation.Source, magicRotation.Binding); err != nil || admission.identifier == nil || admission.identifier.Kind != identity.IdentifierEmail {
					t.Fatal("phone selection displaced selected magic-link authority", err)
				}
				passkeyRequest, _, _, _ := passkeyRotationFixture(t)
				passkeyCommand, _ := passkeyRequest.Command()
				passkeyRotation, _ := passkeyCommand.Rotation()
				passkeyRecord := selectedRotationCredentialRecord(t, passkeyRotation.Source, profile)
				if admission, err := executor.owned.native.rotationRecordAdmission(passkeyRecord, passkeyRotation.Binding); err != nil || !admission.passkey || admission.credential == nil || admission.credential.Credential.Kind != identity.CredentialPasskey || admission.identifier != nil {
					t.Fatal("phone selection displaced selected passkey authority", err)
				}
			}
			for _, source := range []struct {
				name    string
				request session.RotationRequest
				plan    kernel.CommandPlan
				allowed bool
			}{
				{"phone", phoneRequest, phonePlan, selection.phone},
				{"email", emailRequest, emailPlan, selection.email},
			} {
				t.Run(source.name, func(t *testing.T) {
					mapped, err := MapRotationRequest(source.request)
					if err != nil {
						t.Fatal(err)
					}
					if err = executor.owned.native.ValidateFeatureCommand(mapped, source.plan); (err == nil) != source.allowed {
						t.Fatal("native rotation used a missing or another identifier-kind selection", err)
					}
				})
			}
		})
	}
	for _, mismatch := range []string{"zero", "deployment", "namespace", "audience"} {
		t.Run(mismatch, func(t *testing.T) {
			changed := profile
			switch mismatch {
			case "zero":
				changed = OTPAdmissionConfig{}
			case "deployment":
				changed.GlobalAuthorityID = "other"
			case "namespace":
				changed.PolicyNamespace = "other"
			case "audience":
				changed.Audience = "other"
			}
			for _, build := range []func() (*RotationExecutor, error){
				func() (*RotationExecutor, error) { return NewPhoneOTPRotationExecutor(pool, config, changed) },
				func() (*RotationExecutor, error) {
					return NewSelectedSingleFactorRotationExecutorWithPhoneOTP(pool, config, SelectedSingleFactorRotationProfiles{OTP: &profile}, changed)
				},
			} {
				if got, err := build(); got != nil || !errors.Is(err, session.ErrInvalidInput) {
					t.Fatal("another selected method hid an invalid phone owner", err)
				}
			}
		})
	}
	phone := profile
	executor, err := NewSelectedSingleFactorRotationExecutorWithPhoneOTP(pool, config, SelectedSingleFactorRotationProfiles{}, phone)
	if err != nil {
		t.Fatal(err)
	}
	phone.PolicyNamespace = "changed-after-construction"
	if _, err := executor.owned.native.rotationRecordAdmission(phoneRotation.Source, phoneRotation.Binding); err != nil {
		t.Fatal("caller mutation retargeted the selected phone owner", err)
	}
}
