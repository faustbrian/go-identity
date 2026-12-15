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

// Controlled reader custody and mapping only. The genuine public password/OTP
// completion and native rotation are proved by the Reference integration hook.
func passwordOTPRotationFixture(t *testing.T, choice session.RememberChoice) (session.RotationRequest, IdentifierAdmissionConfig) {
	t.Helper()
	base, profile := passwordTOTPRotationRememberFixture(t, choice)
	command, _ := base.Command()
	r, _ := command.Rotation()
	s, _ := r.Source.Bindings()
	n, _ := r.Successor.Bindings()
	m, _ := r.Source.MFAAuthentication().Bindings()
	m.Method = "otp"
	factor, err := session.NewMFAAuthentication(m)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	s.Lookup, _ = token.Digest(key, string(s.TenantID))
	source, err := session.NewSessionWithPasswordMFAAndCSRF(s, factor, r.Source.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	next, err := session.NewSessionWithPasswordMFAAndCSRF(n, factor, r.Successor.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	now := n.LastActivityAt
	reader, err := session.NewProfileSessionService(rotationObservation{Session: source, Current: s.Authority, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: s.Audience, Clock: sessionReadClock(func() time.Time { return now }), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}, session.AuthenticationVerified, "password-otp-rotation")
	if err != nil {
		t.Fatal(err)
	}
	credential, _ := session.NewCredential(session.CredentialCookie, token)
	caller, err := reader.Get(t.Context(), session.GetRequest{TenantID: s.TenantID, Credential: credential})
	if err != nil || !caller.Authenticated {
		t.Fatal("original password/OTP observation rejected", err)
	}
	command, err = session.NewRotateCommand(r.Binding, source, next)
	if err != nil {
		t.Fatal(err)
	}
	request, err := reader.PrepareRotation(caller, command)
	if err != nil {
		t.Fatal(err)
	}
	return request, profile
}

func TestPasswordOTPRotationMappingPreservesOriginalProvenance(t *testing.T) {
	for _, choice := range []session.RememberChoice{session.BrowserSession, session.PersistentSession} {
		request, _ := passwordOTPRotationFixture(t, choice)
		command, _ := request.Command()
		want, _ := command.Rotation()
		mapped, err := MapRotationRequest(request)
		if err != nil {
			t.Fatal("mapping lost completed password/OTP provenance", err)
		}
		native, until, transport, err := nativeRotationIntent(mapped)
		if err != nil || until != request.ValidUntil() || transport != session.CredentialCookie {
			t.Fatal("original admission deadline or transport changed", err)
		}
		got, _ := native.Rotation()
		if got.Binding != want.Binding {
			t.Fatal("original tenant, actor or command binding changed")
		}
		for _, pair := range [][2]session.Session{{want.Source, got.Source}, {want.Successor, got.Successor}} {
			expected, _, beforeErr := encodeRecord(pair[0])
			actual, _, afterErr := encodeRecord(pair[1])
			if beforeErr != nil || afterErr != nil || !bytes.Equal(expected, actual) {
				t.Fatal("native mapping changed authentication, factor, authority, remember or CSRF")
			}
		}
		s, _ := got.Source.Bindings()
		n, _ := got.Successor.Bindings()
		originalFactor, _ := got.Source.MFAAuthentication().Bindings()
		nextFactor, _ := got.Successor.MFAAuthentication().Bindings()
		originalLife, _ := got.Source.Lifetime(n.LastActivityAt)
		nextLife, _ := got.Successor.Lifetime(n.LastActivityAt)
		remember, _ := n.Remember.Bindings()
		oldCSRF, _ := got.Source.CSRFState().Bindings()
		nextCSRF, _ := got.Successor.CSRFState().Bindings()
		if originalFactor.Method != "otp" || originalFactor != nextFactor || s.Authentication != n.Authentication || s.IssuedAt != n.IssuedAt || originalLife.AbsoluteExpiresAt != nextLife.AbsoluteExpiresAt || remember.Choice != choice || oldCSRF == nextCSRF || !n.LastActivityAt.After(originalFactor.ValidUntil) {
			t.Fatal("refresh changed factor, renewed historical authentication or reused predecessor state")
		}
	}
}

func TestPasswordOTPRotationSelectionPreservesNativePrimaryAndFactor(t *testing.T) {
	pool, config, _, _ := singleFactorRotationComposition(t)
	request, profile := passwordOTPRotationFixture(t, session.BrowserSession)
	config.Execution.Profile = IssueAdmissionConfig(profile)
	executor, err := NewPasswordOTPRotationExecutor(pool, config)
	if err != nil || executor == nil || executor.sessions != config.Sessions {
		t.Fatal("explicit password/OTP selection rejected", err)
	}
	command, _ := request.Command()
	r, _ := command.Rotation()
	s, _ := r.Source.Bindings()
	repo := executor.owned.native
	admission, err := repo.rotationRecordAdmission(r.Source, r.Binding)
	if err != nil || admission.credential == nil || admission.identifier != nil || admission.passkey || admission.factor == nil {
		t.Fatal("selected password/OTP admission lost original owners", err)
	}
	directory, credential, policy, err := passwordMFASessionAdmissionMethod(profile, r.Source, r.Binding, s.SessionID, s.Version, "otp")
	if err != nil || admission.directory != directory || *admission.credential != credential || admission.policy != policy {
		t.Fatal("rotation changed original native password authority", err)
	}
	factor, _ := r.Source.MFAAuthentication().Bindings()
	if *admission.factor != factor {
		t.Fatal("rotation substituted original enrollment or factor generation")
	}
	mapped, err := MapRotationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	plan := kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: repo.Descriptor(), Operation: session.RotateOperation()}, SubjectType: "session", Lifecycle: &kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: s.Version, AfterVersion: s.Version + 1}, Audits: []kernel.AuditPlan{{EventType: "identity.session.refresh", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "standard"}}}
	if err := repo.ValidateFeatureCommand(mapped, plan); err != nil {
		t.Fatal("native password/OTP rotation plan denied", err)
	}
	ordinary, ordinaryCommand, _ := identifierSessionFixture(t)
	os, _ := ordinary.Bindings()
	binding := ordinaryCommand.Binding
	binding.RecordID = os.SessionID
	if admitted, err := repo.rotationRecordAdmission(ordinary, binding); err != nil || admitted.credential == nil || admitted.factor != nil {
		t.Fatal("OTP selection displaced ordinary password rotation", err)
	}
	config.Execution.Profile.PolicyNamespace = "changed-after-construction"
	if _, err := repo.rotationRecordAdmission(r.Source, r.Binding); err != nil {
		t.Fatal("caller mutation retargeted the selected profile", err)
	}
}

func TestPasswordOTPRotationOtherSelectionsRemainClosed(t *testing.T) {
	pool, config, magicLink, otp := singleFactorRotationComposition(t)
	request, profile := passwordOTPRotationFixture(t, session.BrowserSession)
	config.Execution.Profile = IssueAdmissionConfig(profile)
	magicLink.GlobalAuthorityID, otp.GlobalAuthorityID = profile.GlobalAuthorityID, profile.GlobalAuthorityID
	_, _, passkeyProfile, _ := passkeyRotationFixture(t)
	passkeyProfile.GlobalAuthorityID = profile.GlobalAuthorityID
	passkey := PasskeySessionAdmission{Profile: passkeyProfile, Authority: &passkeyRotationAuthority{}}
	command, _ := request.Command()
	r, _ := command.Rotation()
	for _, selection := range []struct {
		name string
		make func() (*RotationExecutor, error)
	}{
		{"default", func() (*RotationExecutor, error) { return NewRotationExecutor(pool, config) }},
		{"TOTP", func() (*RotationExecutor, error) { return NewPasswordTOTPRotationExecutor(pool, config) }},
		{"email OTP", func() (*RotationExecutor, error) { return NewOTPRotationExecutor(pool, config, otp) }},
		{"phone OTP", func() (*RotationExecutor, error) { return NewPhoneOTPRotationExecutor(pool, config, otp) }},
		{"magic link", func() (*RotationExecutor, error) { return NewMagicLinkRotationExecutor(pool, config, magicLink) }},
		{"passkey", func() (*RotationExecutor, error) { return NewPasskeyRotationExecutor(pool, config, passkey) }},
		{"selected single factor", func() (*RotationExecutor, error) {
			return NewSelectedSingleFactorRotationExecutor(pool, config, SelectedSingleFactorRotationProfiles{MagicLink: &magicLink, OTP: &otp})
		}},
	} {
		t.Run(selection.name, func(t *testing.T) {
			executor, err := selection.make()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := executor.owned.native.rotationRecordAdmission(r.Source, r.Binding); err == nil {
				t.Fatal("unselected constructor admitted password/OTP")
			}
		})
	}
}

func TestPasswordOTPRotationRejectsForeignScopeAndOtherProfiles(t *testing.T) {
	pool, config, _, _ := singleFactorRotationComposition(t)
	request, profile := passwordOTPRotationFixture(t, session.BrowserSession)
	config.Execution.Profile = IssueAdmissionConfig(profile)
	executor, err := NewPasswordOTPRotationExecutor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	repo := executor.owned.native
	command, _ := request.Command()
	r, _ := command.Rotation()
	for name, edit := range map[string]func(*identity.CommandBinding){
		"tenant":     func(b *identity.CommandBinding) { b.TenantID = "other" },
		"user":       func(b *identity.CommandBinding) { b.UserID = "other" },
		"actor":      func(b *identity.CommandBinding) { b.ActorID = "other" },
		"actor kind": func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		"session":    func(b *identity.CommandBinding) { b.RecordID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			binding := r.Binding
			edit(&binding)
			if _, err := repo.rotationRecordAdmission(r.Source, binding); err == nil {
				t.Fatal("foreign ownership entered rotation")
			}
		})
	}
	for _, method := range []string{"totp", "recovery-code"} {
		s, _ := r.Source.Bindings()
		m, _ := r.Source.MFAAuthentication().Bindings()
		m.Method = method
		if method == "recovery-code" {
			m.RecoverySetID, m.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 2
		}
		factor, err := session.NewMFAAuthentication(m)
		if err != nil {
			t.Fatal(err)
		}
		other, err := session.NewSessionWithPasswordMFAAndCSRF(s, factor, r.Source.CSRFState())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repo.rotationRecordAdmission(other, r.Binding); err == nil {
			t.Fatal("OTP selection admitted alternate completed factor", method)
		}
	}
	_, magicMFA := mfaCompletionMappingFixture(t, true)
	passkeyMFA, _, _ := passkeyMFASessionFixture(t)
	passkey, _, _ := passkeySessionFixture(t)
	phoneRequest, _, _ := phoneOTPRotationFixture(t)
	phoneCommand, _ := phoneRequest.Command()
	phone, _ := phoneCommand.Rotation()
	for _, record := range []session.Session{magicMFA, passkeyMFA, passkey, otpRecordFixture(t, true), phone.Source, magicLinkRecordFixture(t, true), trustedDeviceRecordFixture(t, true)} {
		s, _ := record.Bindings()
		binding := r.Binding
		binding.TenantID, binding.UserID, binding.ActorID, binding.RecordID = s.TenantID, s.UserID, identity.ActorID(s.UserID), s.SessionID
		if _, err := repo.rotationRecordAdmission(record, binding); err == nil {
			t.Fatal("password/OTP selection admitted an unselected method")
		}
	}
}

func TestPasswordOTPRotationFinalCheckRequiresProtectedWork(t *testing.T) {
	pool, config, _, _ := singleFactorRotationComposition(t)
	request, profile := passwordOTPRotationFixture(t, session.BrowserSession)
	config.Execution.Profile = IssueAdmissionConfig(profile)
	executor, err := NewPasswordOTPRotationExecutor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	repo := executor.owned.native
	mapped, err := MapRotationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CheckFeatureCommit(t.Context(), kernel.Work{}, mapped); err == nil {
		t.Fatal("password/OTP final check accepted missing protected Work")
	}
	if err := repo.CheckFeatureCommit(nil, kernel.Work{}, mapped); err == nil {
		t.Fatal("nil final context admitted")
	}
	ordinary, err := MapRotationRequest(rotationMappingFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	continued, err := MapRotationRequest(rotationMappingProfileFixture(t, true, true, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []identity.Command{ordinary, continued} {
		if err := repo.CheckFeatureCommit(context.Background(), kernel.Work{}, command); err != nil {
			t.Fatal("OTP selection changed single-factor final checks", err)
		}
	}
	standard, err := NewRotationExecutor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := standard.owned.native.CheckFeatureCommit(t.Context(), kernel.Work{}, mapped); err != nil {
		t.Fatal("default final-check behavior changed", err)
	}
}

func TestPasswordOTPRotationConstructorRejectsIncompleteOrForeignPrimary(t *testing.T) {
	pool, config, _, _ := singleFactorRotationComposition(t)
	for _, mutation := range []string{"method", "kind", "owner", "zero", "reader"} {
		t.Run(mutation, func(t *testing.T) {
			bad := config
			switch mutation {
			case "method":
				bad.Execution.Profile.AuthenticationMethod = "phone-password"
			case "kind":
				bad.Execution.Profile.CredentialKind = identity.CredentialPasskey
			case "owner":
				bad.Execution.Profile.CredentialOwner = "other"
			case "zero":
				bad.Execution.Profile = IssueAdmissionConfig{}
			case "reader":
				bad.Sessions = nil
			}
			if got, err := NewPasswordOTPRotationExecutor(pool, bad); got != nil || !errors.Is(err, session.ErrInvalidInput) {
				t.Fatal("incomplete or foreign primary profile admitted", err)
			}
		})
	}
	if got, err := NewPasswordOTPRotationExecutor(nil, config); got != nil || err == nil {
		t.Fatal("missing native pool admitted")
	}
}
