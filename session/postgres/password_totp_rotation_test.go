package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func passwordTOTPRotationFixture(t *testing.T) (session.RotationRequest, IdentifierAdmissionConfig) {
	return passwordTOTPRotationRememberFixture(t, session.BrowserSession)
}

func passwordTOTPRotationRememberFixture(t *testing.T, choice session.RememberChoice) (session.RotationRequest, IdentifierAdmissionConfig) {
	t.Helper()
	base := rotationMappingCSRFFixture(t, true, true)
	command, _ := base.Command()
	r, _ := command.Rotation()
	s, _ := r.Source.Bindings()
	n, _ := r.Successor.Bindings()
	remember, _ := s.Remember.Bindings()
	remember.Choice = choice
	var err error
	s.Remember, err = session.NewRememberPolicy(remember)
	if err != nil {
		t.Fatal(err)
	}
	n.Remember = s.Remember
	_, _, profile := identifierSessionFixture(t)
	_, completed := mfaCompletionMappingProfile(t, true, true)
	m, _ := completed.MFAAuthentication().Bindings()
	m.Remember, _ = s.Remember.Bindings()
	m.VerifiedAt, m.ValidUntil = s.IssuedAt, s.IssuedAt.Add(time.Minute)
	factor, err := session.NewMFAAuthentication(m)
	if err != nil {
		t.Fatal(err)
	}
	s.Authentication.Proof.ID = authentication.ProofID(m.PrimaryCommandID)
	s.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	n.Authentication = s.Authentication
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	s.Lookup, _ = token.Digest(key, string(s.TenantID))
	factorKey, err := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Authority.Bindings()
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factorKey, Version: m.FactorAuthorityVersion}}
	s.Authority, _ = session.NewAuthoritySnapshot(a)
	a.Session.Version = n.Version
	n.Authority, _ = session.NewAuthoritySnapshot(a)
	source, err := session.NewSessionWithPasswordMFAAndCSRF(s, factor, r.Source.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	next, err := session.NewSessionWithPasswordMFAAndCSRF(n, factor, r.Successor.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	now := n.LastActivityAt
	reader, err := session.NewProfileSessionService(rotationObservation{Session: source, Current: s.Authority, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: s.Audience, Clock: sessionReadClock(func() time.Time { return now }), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}, session.AuthenticationVerified, "password-totp-rotation")
	if err != nil {
		t.Fatal(err)
	}
	credential, _ := session.NewCredential(session.CredentialCookie, token)
	// This controlled observation exercises mapping/custody only. Genuine native
	// password and TOTP issuance and current-owner comparisons need PostgreSQL.
	caller, err := reader.Get(context.Background(), session.GetRequest{TenantID: s.TenantID, Credential: credential})
	if err != nil || !caller.Authenticated {
		t.Fatal("original password/TOTP admission", err)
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

func TestPasswordTOTPRotationMappingPreservesOriginalProvenance(t *testing.T) {
	request, _ := passwordTOTPRotationFixture(t)
	command, _ := request.Command()
	want, _ := command.Rotation()
	mapped, err := MapRotationRequest(request)
	if err != nil {
		t.Fatal("native mapping dropped completed password/TOTP provenance", err)
	}
	native, until, transport, err := nativeRotationIntent(mapped)
	if err != nil || until != request.ValidUntil() || transport != session.CredentialCookie {
		t.Fatal("original deadline or cookie transport changed", err)
	}
	got, _ := native.Rotation()
	if got.Binding != want.Binding {
		t.Fatal("original tenant, user, actor or command binding changed")
	}
	for _, pair := range [][2]session.Session{{want.Source, got.Source}, {want.Successor, got.Successor}} {
		expected, _, wantErr := encodeRecord(pair[0])
		actual, _, gotErr := encodeRecord(pair[1])
		if wantErr != nil || gotErr != nil || !bytes.Equal(expected, actual) {
			t.Fatal("native intent changed authentication, factor, authority, remember, lifetime or CSRF")
		}
	}
	s, _ := got.Source.Bindings()
	n, _ := got.Successor.Bindings()
	oldMFA, _ := got.Source.MFAAuthentication().Bindings()
	nextMFA, _ := got.Successor.MFAAuthentication().Bindings()
	oldCSRF, _ := got.Source.CSRFState().Bindings()
	nextCSRF, _ := got.Successor.CSRFState().Bindings()
	oldLife, _ := got.Source.Lifetime(n.LastActivityAt)
	nextLife, _ := got.Successor.Lifetime(n.LastActivityAt)
	if oldMFA != nextMFA || s.Authentication != n.Authentication || s.IssuedAt != n.IssuedAt || oldLife.AbsoluteExpiresAt != nextLife.AbsoluteExpiresAt || oldCSRF == nextCSRF || !n.LastActivityAt.After(oldMFA.ValidUntil) {
		t.Fatal("refresh renewed historical authentication or reused predecessor state")
	}
}

func TestPasswordTOTPRotationSelectionPreservesNativePrimaryAndFactor(t *testing.T) {
	pool, config, _, _ := singleFactorRotationComposition(t)
	request, profile := passwordTOTPRotationFixture(t)
	config.Execution.Profile = IssueAdmissionConfig(profile)
	executor, err := NewPasswordTOTPRotationExecutor(pool, config)
	if err != nil || executor == nil || executor.sessions != config.Sessions {
		t.Fatal("explicit password/TOTP constructor denied", err)
	}
	command, _ := request.Command()
	r, _ := command.Rotation()
	s, _ := r.Source.Bindings()
	admission, err := executor.owned.native.rotationRecordAdmission(r.Source, r.Binding)
	if err != nil || admission.credential == nil || admission.identifier != nil || admission.passkey {
		t.Fatal("selected password/TOTP rotation denied or borrowed another owner", err)
	}
	directory, credential, policy, err := passwordMFASessionAdmissionMethod(profile, r.Source, r.Binding, s.SessionID, s.Version, "totp")
	if err != nil || admission.directory != directory || *admission.credential != credential || admission.policy != policy {
		t.Fatal("rotation changed original native password authority", err)
	}
	m, _ := r.Source.MFAAuthentication().Bindings()
	if admission.factor == nil || *admission.factor != m {
		t.Fatal("rotation omitted the exact original factor ID, enrollment or authority")
	}
	mapped, err := MapRotationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	op := session.RotateOperation()
	repo := executor.owned.native
	plan := kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: repo.Descriptor(), Operation: op}, SubjectType: "session", Lifecycle: &kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: s.Version, AfterVersion: s.Version + 1}, Audits: []kernel.AuditPlan{{EventType: "identity.session.refresh", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "standard"}}}
	if err := repo.ValidateFeatureCommand(mapped, plan); err != nil {
		t.Fatal("selected password/TOTP native plan denied", err)
	}
	ordinary, ordinaryCommand, _ := identifierSessionFixture(t)
	os, _ := ordinary.Bindings()
	ordinaryBinding := ordinaryCommand.Binding
	ordinaryBinding.RecordID = os.SessionID
	if admission, err := repo.rotationRecordAdmission(ordinary, ordinaryBinding); err != nil || admission.credential == nil || admission.factor != nil {
		t.Fatal("TOTP selection displaced ordinary verified-password rotation", err)
	}
	config.Execution.Profile.PolicyNamespace = "changed-after-construction"
	if _, err := repo.rotationRecordAdmission(r.Source, r.Binding); err != nil {
		t.Fatal("caller mutation retargeted the selected profile", err)
	}
}

func TestPasswordTOTPRotationDefaultsAndOtherSelectionsRemainClosed(t *testing.T) {
	pool, config, magicLink, otp := singleFactorRotationComposition(t)
	request, profile := passwordTOTPRotationFixture(t)
	config.Execution.Profile = IssueAdmissionConfig(profile)
	magicLink.GlobalAuthorityID, otp.GlobalAuthorityID = profile.GlobalAuthorityID, profile.GlobalAuthorityID
	_, _, passkeyProfile, _ := passkeyRotationFixture(t)
	passkeyProfile.GlobalAuthorityID = profile.GlobalAuthorityID
	passkey := PasskeySessionAdmission{Profile: passkeyProfile, Authority: &passkeyRotationAuthority{}}
	command, _ := request.Command()
	r, _ := command.Rotation()
	for _, build := range []struct {
		name string
		make func() (*RotationExecutor, error)
	}{
		{"default", func() (*RotationExecutor, error) { return NewRotationExecutor(pool, config) }},
		{"email-otp", func() (*RotationExecutor, error) { return NewOTPRotationExecutor(pool, config, otp) }},
		{"phone-otp", func() (*RotationExecutor, error) { return NewPhoneOTPRotationExecutor(pool, config, otp) }},
		{"magic-link", func() (*RotationExecutor, error) { return NewMagicLinkRotationExecutor(pool, config, magicLink) }},
		{"passkey", func() (*RotationExecutor, error) { return NewPasskeyRotationExecutor(pool, config, passkey) }},
		{"selected-single-factor", func() (*RotationExecutor, error) {
			return NewSelectedSingleFactorRotationExecutor(pool, config, SelectedSingleFactorRotationProfiles{MagicLink: &magicLink, OTP: &otp})
		}},
	} {
		t.Run(build.name, func(t *testing.T) {
			executor, err := build.make()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := executor.owned.native.rotationRecordAdmission(r.Source, r.Binding); err == nil {
				t.Fatal("unselected constructor admitted password/TOTP")
			}
		})
	}
}

func TestPasswordTOTPRotationPreservesPersistentRememberChoice(t *testing.T) {
	request, _ := passwordTOTPRotationRememberFixture(t, session.PersistentSession)
	command, _ := request.Command()
	want, _ := command.Rotation()
	mapped, err := MapRotationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	native, _, _, err := nativeRotationIntent(mapped)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := native.Rotation()
	for _, pair := range [][2]session.Session{{want.Source, got.Source}, {want.Successor, got.Successor}} {
		expected, _, wantErr := encodeRecord(pair[0])
		actual, _, gotErr := encodeRecord(pair[1])
		s, _ := pair[1].Bindings()
		remember, _ := s.Remember.Bindings()
		if wantErr != nil || gotErr != nil || !bytes.Equal(expected, actual) || remember.Choice != session.PersistentSession {
			t.Fatal("rotation changed persistent remember choice or lifetime")
		}
	}
}

func TestPasswordTOTPRotationRejectsForeignAuthorityKeys(t *testing.T) {
	request, profile := passwordTOTPRotationFixture(t)
	command, _ := request.Command()
	r, _ := command.Rotation()
	repo := &Repository{issueAdmission: (*IssueAdmissionConfig)(&profile), rotationPasswordTOTP: true}
	for _, dimension := range []string{"global", "tenant", "user", "identifier", "credential", "authorization", "family", "session", "factor"} {
		t.Run(dimension, func(t *testing.T) {
			s, _ := r.Source.Bindings()
			a, _ := s.Authority.Bindings()
			switch dimension {
			case "global":
				a.Global.ScopeKey = "foreign"
			case "tenant":
				a.Tenant.ScopeKey = "foreign"
			case "user":
				a.User.ScopeKey = "foreign"
			case "identifier":
				a.Identifier.ScopeKey = "foreign"
			case "credential":
				a.Credential.ScopeKey = "foreign"
			case "authorization":
				a.Authorization.ScopeKey = "foreign"
			case "family":
				a.SessionFamily.ScopeKey = "foreign"
			case "session":
				a.Session.ScopeKey = "foreign"
			case "factor":
				a.Factor.Binding.ScopeKey = "foreign"
			}
			s.Authority, _ = session.NewAuthoritySnapshot(a)
			foreign, err := session.NewSessionWithPasswordMFAAndCSRF(s, r.Source.MFAAuthentication(), r.Source.CSRFState())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := repo.rotationRecordAdmission(foreign, r.Binding); err == nil {
				t.Fatal("rotation ignored an original authority scope key")
			}
		})
	}
}

func TestPasswordTOTPRotationMappingRejectsChangedParentOrSuccessorMFA(t *testing.T) {
	request, _ := passwordTOTPRotationFixture(t)
	mapped, err := MapRotationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{"parent", "missing-parent", "successor-factor", "mfa-continuation"} {
		t.Run(mutation, func(t *testing.T) {
			projection, _ := mapped.Feature()
			switch mutation {
			case "parent", "missing-parent":
				for i := range projection.Fields {
					if projection.Fields[i].Name == "mfa.primary-command" {
						if mutation == "parent" {
							projection.Fields[i].Value.Text = "BwcHBwcHBwcHBwcHBwcHBw"
						} else {
							projection.Fields = append(projection.Fields[:i:i], projection.Fields[i+1:]...)
						}
						break
					}
				}
			case "successor-factor":
				projection.Fields = append(projection.Fields, identity.FeatureField{Name: "successor.mfa.factor", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "BwcHBwcHBwcHBwcHBwcHBw"}})
			case "mfa-continuation":
				projection.Fields = append(projection.Fields, identity.FeatureField{Name: "successor.continuation.command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "BwcHBwcHBwcHBwcHBwcHBw"}}, identity.FeatureField{Name: "successor.continuation.authority", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}}, identity.FeatureField{Name: "successor.continuation.credential", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 9}})
			}
			changed, err := identity.NewFeatureCommand(projection)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := nativeRotationIntent(changed); err == nil {
				t.Fatal("rotation accepted substituted or incomplete password/MFA provenance")
			}
		})
	}
}

func TestPasswordTOTPRotationRejectsForeignScopeAndAlternateMFA(t *testing.T) {
	pool, config, _, _ := singleFactorRotationComposition(t)
	request, profile := passwordTOTPRotationFixture(t)
	config.Execution.Profile = IssueAdmissionConfig(profile)
	executor, err := NewPasswordTOTPRotationExecutor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	repo := executor.owned.native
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
			b := r.Binding
			change.apply(&b)
			if _, err := repo.rotationRecordAdmission(r.Source, b); err == nil {
				t.Fatal("foreign ownership entered rotation")
			}
		})
	}
	for _, method := range []string{"otp", "recovery-code"} {
		t.Run(method, func(t *testing.T) {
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
				t.Fatal("TOTP selection admitted an alternate completed factor")
			}
		})
	}
	_, magicMFA := mfaCompletionMappingFixture(t, true)
	passkeyMFA, _, _ := passkeyMFASessionFixture(t)
	passkey, _, _ := passkeySessionFixture(t)
	phoneRequest, _, _ := phoneOTPRotationFixture(t)
	phoneCommand, _ := phoneRequest.Command()
	phone, _ := phoneCommand.Rotation()
	password, _, _ := identifierSessionFixture(t)
	selectedSpec, _ := password.Bindings()
	selectedAuthority, _ := selectedSpec.Authority.Bindings()
	selectedAuthority.ActiveOrganizationID = "org-a"
	selectedAuthority.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization-a", Version: 1}}
	selectedSpec.Authority, _ = session.NewAuthoritySnapshot(selectedAuthority)
	selectedOrganization, err := session.NewSession(selectedSpec)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range []session.Session{magicMFA, passkeyMFA, passkey, otpRecordFixture(t, true), phone.Source, magicLinkRecordFixture(t, true), trustedDeviceRecordFixture(t, true), selectedOrganization} {
		s, _ := record.Bindings()
		b := r.Binding
		b.TenantID, b.UserID, b.ActorID, b.RecordID = s.TenantID, s.UserID, identity.ActorID(s.UserID), s.SessionID
		if _, err := repo.rotationRecordAdmission(record, b); err == nil {
			t.Fatal("password/TOTP selection admitted an unselected method")
		}
	}
}

func TestPasswordTOTPRotationFinalCheckRequiresProtectedWork(t *testing.T) {
	request, profile := passwordTOTPRotationFixture(t)
	mapped, err := MapRotationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	repo := &Repository{schema: "session_store", maximumDuration: time.Second, issueAdmission: (*IssueAdmissionConfig)(&profile), rotationPasswordTOTP: true}
	if err := repo.CheckFeatureCommit(context.Background(), kernel.Work{}, mapped); err == nil {
		t.Fatal("selected password/TOTP final check accepted missing protected Work")
	}
	if err := repo.CheckFeatureCommit(nil, kernel.Work{}, mapped); err == nil {
		t.Fatal("selected password/TOTP final check accepted nil context")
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
			t.Fatal("TOTP selection changed existing single-factor final checks", err)
		}
	}
	repo.rotationPasswordTOTP = false
	if err := repo.CheckFeatureCommit(context.Background(), kernel.Work{}, mapped); err != nil {
		t.Fatal("unselected constructor's final-check behavior changed", err)
	}
}

func TestPasswordTOTPRotationConstructorRejectsIncompleteOrForeignPrimary(t *testing.T) {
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
			if got, err := NewPasswordTOTPRotationExecutor(pool, bad); got != nil || !errors.Is(err, session.ErrInvalidInput) {
				t.Fatal("incomplete or non-password profile admitted", err)
			}
		})
	}
	if got, err := NewPasswordTOTPRotationExecutor(nil, config); got != nil || err == nil {
		t.Fatal("missing native pool admitted")
	}
}
