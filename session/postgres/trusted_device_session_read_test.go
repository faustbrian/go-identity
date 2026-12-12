package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestTrustedDeviceSessionSelectionRetainsDistinctOwnersAndCacheCustody(t *testing.T) {
	_, _, password := identifierSessionFixture(t)
	one := SingleFactorSessionAdmissionConfig{Verified: &password}
	_, legacy, err := selectedSessionAdmission(SelectedSessionAdmissionConfig{SingleFactor: one})
	if err != nil {
		t.Fatal(err)
	}
	methods, deviceOnly, err := selectedSessionAdmission(SelectedSessionAdmissionConfig{TrustedDevicePassword: &password})
	if err != nil || !slices.Equal(methods, []session.AuthenticationKind{session.AuthenticationTrustedDevice}) || deviceOnly == legacy {
		t.Fatal("explicit device-only profile lost or expanded its method", err)
	}
	_, mfaOnly, err := selectedSessionAdmission(SelectedSessionAdmissionConfig{MFAPassword: &password})
	if err != nil {
		t.Fatal(err)
	}
	methods, combined, err := selectedSessionAdmission(SelectedSessionAdmissionConfig{SingleFactor: one, MFAPassword: &password, TrustedDevicePassword: &password})
	if err != nil || !slices.Equal(methods, []session.AuthenticationKind{session.AuthenticationVerified, session.AuthenticationTrustedDevice}) || combined == legacy || combined == deviceOnly || combined == mfaOnly {
		t.Fatal("combined device selection collapsed independent password/MFA cache custody", err)
	}
	for name, mutate := range map[string]func(*IdentifierAdmissionConfig){
		"deployment": func(p *IdentifierAdmissionConfig) { p.GlobalAuthorityID = "other" },
		"namespace":  func(p *IdentifierAdmissionConfig) { p.PolicyNamespace = "other" },
		"audience":   func(p *IdentifierAdmissionConfig) { p.Audience = "other" },
		"method":     func(p *IdentifierAdmissionConfig) { p.AuthenticationMethod = "oauth" },
		"kind":       func(p *IdentifierAdmissionConfig) { p.CredentialKind = identity.CredentialProvider },
		"owner":      func(p *IdentifierAdmissionConfig) { p.CredentialOwner = "identity/oauth" },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := password
			mutate(&foreign)
			if _, _, err := selectedSessionAdmission(SelectedSessionAdmissionConfig{SingleFactor: one, TrustedDevicePassword: &foreign}); err == nil {
				t.Fatal("foreign or non-password device owner admitted")
			}
		})
	}
	if service, err := NewSelectedSessionService(nil, SelectedSessionServiceConfig{Admission: SelectedSessionAdmissionConfig{TrustedDevicePassword: &password}}); service != nil || err == nil {
		t.Fatal("missing current authority owners admitted", err)
	}
}

func TestTrustedDeviceSessionSelectionSurvivesAdditiveEnterpriseProfiles(t *testing.T) {
	_, _, password := identifierSessionFixture(t)
	config := SelectedSessionAdmissionConfig{TrustedDevicePassword: &password}
	for _, method := range []string{"sso-oidc", "sso-oauth2", "sso-saml"} {
		t.Run(method, func(t *testing.T) {
			profile := password
			profile.AuthenticationMethod, profile.CredentialKind, profile.CredentialOwner = method, identity.CredentialProvider, "sso"
			methods, combined, err := selectedSSOSessionAdmission(config, profile, method)
			if err != nil || !slices.Equal(methods, []session.AuthenticationKind{session.AuthenticationTrustedDevice, session.AuthenticationVerified}) {
				t.Fatal("enterprise selector lost independently selected device sessions", err)
			}
			_, enterpriseOnly, err := selectedSSOSessionAdmission(SelectedSessionAdmissionConfig{}, profile, method)
			if err != nil || combined == enterpriseOnly {
				t.Fatal("device selection omitted from enterprise cache custody", err)
			}
			for _, change := range []func(*IdentifierAdmissionConfig){
				func(p *IdentifierAdmissionConfig) { p.GlobalAuthorityID = "other" },
				func(p *IdentifierAdmissionConfig) { p.PolicyNamespace = "other" },
				func(p *IdentifierAdmissionConfig) { p.Audience = "other" },
			} {
				foreign := password
				change(&foreign)
				if _, _, err := selectedSSOSessionAdmission(SelectedSessionAdmissionConfig{TrustedDevicePassword: &foreign}, profile, method); err == nil {
					t.Fatal("enterprise composition accepted foreign device authority")
				}
			}
		})
	}
}

type trustedDeviceFactorRead func(context.Context, identity.TenantID, identity.UserID, string) (mfapg.TOTPSessionFactorState, error)

func (f trustedDeviceFactorRead) Read(ctx context.Context, tenant identity.TenantID, user identity.UserID, factor string) (mfapg.TOTPSessionFactorState, error) {
	return f(ctx, tenant, user, factor)
}

func TestTrustedDeviceSessionFactorReadRequiresExactCurrentEnrollmentAndAuthority(t *testing.T) {
	record := trustedDeviceRecordFixture(t, true)
	s, _ := record.Bindings()
	d, _ := record.TrustedDeviceAuthentication().Bindings()
	for _, scenario := range []struct {
		name  string
		state mfapg.TOTPSessionFactorState
		err   error
		want  error
	}{
		{name: "active exact factor", state: mfapg.TOTPSessionFactorState{EnrollmentVersion: d.EnrollmentVersion, AuthorityVersion: d.FactorAuthorityVersion}},
		{name: "replaced enrollment", state: mfapg.TOTPSessionFactorState{EnrollmentVersion: d.EnrollmentVersion + 1, AuthorityVersion: d.FactorAuthorityVersion}, want: session.ErrUnauthenticated},
		{name: "changed factor generation", state: mfapg.TOTPSessionFactorState{EnrollmentVersion: d.EnrollmentVersion, AuthorityVersion: d.FactorAuthorityVersion + 1}, want: session.ErrUnauthenticated},
		{name: "inactive factor", err: identity.ForbiddenError{}, want: identity.ForbiddenError{}},
		{name: "authority outage", err: identity.UnavailableError{}, want: identity.UnavailableError{}},
		{name: "cancelled", err: context.Canceled, want: context.Canceled},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			reader := trustedDeviceFactorRead(func(_ context.Context, tenant identity.TenantID, user identity.UserID, factor string) (mfapg.TOTPSessionFactorState, error) {
				if tenant != s.TenantID || user != s.UserID || factor != d.FactorID {
					t.Fatal("factor lookup replaced original owner or enrollment identity")
				}
				return scenario.state, scenario.err
			})
			version, err := readTrustedDeviceSessionFactor(t.Context(), reader, record)
			if !errors.Is(err, scenario.want) || scenario.want == nil && version != d.FactorAuthorityVersion || scenario.want != nil && version != 0 {
				t.Fatal("factor admission did not preserve current authority or fail closed", err)
			}
		})
	}
	if _, err := readTrustedDeviceSessionFactor(t.Context(), (*mfapg.TOTPSessionFactorReader)(nil), record); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("absent factor authority accepted", err)
	}
	if lifetime, err := record.Lifetime(d.ValidUntil.Add(time.Second)); err != nil || lifetime.Fresh {
		t.Fatal("expired historical check altered ordinary lifetime or granted freshness", err)
	}
}

func TestTrustedDevicePasswordReadAdmissionRetainsOriginalCredentialAndAllScopes(t *testing.T) {
	original, command, profile := identifierSessionFixture(t)
	s, _ := original.Bindings()
	historyRecord := trustedDeviceRecordFixture(t, false)
	d, _ := historyRecord.TrustedDeviceAuthentication().Bindings()
	d.TenantID, d.UserID = s.TenantID, s.UserID
	d.CheckedAt, d.ValidUntil = s.IssuedAt, s.Authentication.Proof.ExpiresAt
	d.Remember, _ = s.Remember.Bindings()
	s.Authentication.Kind = session.AuthenticationTrustedDevice
	s.Authentication.Proof.ID = "AwMDAwMDAwMDAwMDAwMDAw"
	s.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	d.PrimaryCommandID = identity.CommandID(s.Authentication.Proof.ID)
	factorKey, err := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Authority.Bindings()
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factorKey, Version: d.FactorAuthorityVersion}}
	s.Authority, err = session.NewAuthoritySnapshot(a)
	if err != nil {
		t.Fatal(err)
	}
	device, err := session.NewTrustedDeviceAuthentication(d)
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithTrustedDevice(s, device)
	if err != nil {
		t.Fatal(err)
	}
	directory, credential, policy, err := trustedDevicePasswordSessionAdmission(profile, record, command.Binding)
	if err != nil || directory.GlobalVersion != a.Global.Version || directory.TenantVersion != a.Tenant.Version || credential.Credential.ID != identity.CredentialID(s.Authentication.CredentialID) || credential.Credential.Version != s.Authentication.CredentialVersion || credential.CredentialAuthorityVersion != a.Credential.Version || credential.UserAuthorityVersion != a.User.Version || credential.IdentifierAuthorityVersion != a.Identifier.Version || policy.Version != a.Authorization.Version {
		t.Fatal("trusted-device admission lost original current-authority requirements", err)
	}
	for _, binding := range []*session.AuthorityBinding{&a.Global, &a.Tenant, &a.User, &a.Identifier, &a.Credential, &a.Session, &a.SessionFamily, &a.Authorization, &a.Factor.Binding} {
		originalKey := binding.ScopeKey
		binding.ScopeKey = "foreign"
		s.Authority, err = session.NewAuthoritySnapshot(a)
		if err != nil {
			t.Fatal(err)
		}
		changed, err := session.NewSessionWithTrustedDevice(s, device)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := trustedDevicePasswordSessionAdmission(profile, changed, command.Binding); err == nil {
			t.Fatal("foreign authority scope admitted")
		}
		binding.ScopeKey = originalKey
	}
}
