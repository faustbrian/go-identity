package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestAuditExportCSRFSelectsOnlyOriginalNamedEligibleKeyWithoutIO(t *testing.T) {
	request, _, token, key := revokeCSRFRequestFixture(t, true)
	original := request.Caller()
	other, err := session.NewCSRFKey(key.Version()+1, []byte("other-independent-audit-test-material"))
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := session.NewCSRFKey(key.Version(), []byte("wrong-independent-audit-test-material"))
	if err != nil {
		t.Fatal(err)
	}
	executor := &CookieRevokeOneExecutor{base: &RevokeOneExecutor{}, keys: []session.CSRFKey{other, key}}
	if err := executor.CheckAuditExportCSRF(original, token); err != nil {
		t.Fatal("original named retained key denied", err)
	}
	if err := executor.CheckAuditExportCSRF(original, token); err != nil {
		t.Fatal("pure verification consumed token custody", err)
	}
	for _, candidate := range []struct {
		name string
		keys []session.CSRFKey
	}{
		{"missing key", nil},
		{"retired original key", []session.CSRFKey{other}},
		{"substituted material", []session.CSRFKey{wrong, key}},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			executor.keys = candidate.keys
			if err := executor.CheckAuditExportCSRF(original, token); !errors.Is(err, session.ErrCSRFDenied) {
				t.Fatal("unselected or substituted key admitted", err)
			}
		})
	}
	executor.keys = []session.CSRFKey{key}
	for _, candidate := range []struct {
		name   string
		record session.Session
		token  session.CSRFToken
	}{
		{"absent session", session.Session{}, token},
		{"absent token", original, session.CSRFToken{}},
		{"substituted state digest", withCSRFState(t, original, 9), token},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			if err := executor.CheckAuditExportCSRF(candidate.record, candidate.token); !errors.Is(err, session.ErrCSRFDenied) {
				t.Fatal("invalid original custody admitted", err)
			}
		})
	}
	if _, err := token.Reveal(); err != nil {
		t.Fatal("pure verification consumed reveal permission", err)
	}
}

func TestAuditExportSessionRejectsZeroWorkAndUnregisteredOwnersBeforeIO(t *testing.T) {
	request, _, token, key := revokeCSRFRequestFixture(t, true)
	executor := &CookieRevokeOneExecutor{base: &RevokeOneExecutor{owned: &IssueExecutor{native: &Repository{}}}, keys: []session.CSRFKey{key}}
	observed := session.GetResult{Authenticated: true, Session: request.Caller()}
	for _, owner := range []kernel.FeatureExecutionContributor{nil, &Repository{}} {
		err := executor.RequireAuditExportSession(context.Background(), kernel.Work{}, owner, observed, token)
		if _, denied := errors.AsType[identity.ForbiddenError](err); !denied {
			t.Fatal("zero Work or unrelated owner passed original-invocation gate", err)
		}
	}
	var zero *CookieRevokeOneExecutor
	if err := zero.CheckAuditExportCSRF(request.Caller(), token); err == nil {
		t.Fatal("zero owner verified original session")
	}
	if err := zero.RequireAuditExportSession(context.Background(), kernel.Work{}, &Repository{}, observed, token); err == nil {
		t.Fatal("zero owner acquired protected session authority")
	}
	if err := executor.RequireAuditExportSession(nil, kernel.Work{}, &Repository{}, observed, token); err == nil {
		t.Fatal("nil context acquired protected session authority")
	}
}

func TestAuditExportSessionRetainsEachExplicitEnterpriseProfileWithoutRevokeCustody(t *testing.T) {
	for _, method := range []string{"sso-oidc", "sso-oauth2", "sso-saml"} {
		t.Run(method, func(t *testing.T) {
			original, command, profile := identifierSessionFixture(t)
			spec, err := original.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			vector, err := spec.Authority.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			factor, err := mfapg.FactorAuthorityKey(spec.TenantID, spec.UserID)
			if err != nil {
				t.Fatal(err)
			}
			vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factor, Version: 2}}
			vector.ActiveOrganizationID = "organization-a"
			vector.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization:selected", Version: 3}}
			spec.Authority, err = session.NewAuthoritySnapshot(vector)
			if err != nil {
				t.Fatal(err)
			}
			spec.Authentication.Proof.Method, spec.Authentication.Proof.Purpose = method, "session-issue"
			record, err := session.NewSession(spec)
			if err != nil {
				t.Fatal(err)
			}
			record, _, _ = csrfAdmissionFixture(t, record)
			profile.AuthenticationMethod, profile.CredentialKind, profile.CredentialOwner = method, identity.CredentialProvider, "sso"
			native := &Repository{}
			switch method {
			case "sso-oidc":
				native.revokeSSOOIDC = &SSOOIDCSessionAdmission{Profile: profile, Authority: organizationReadAuthority{}}
			case "sso-oauth2":
				native.revokeSSOOAuth2 = &SSOOAuth2SessionAdmission{Profile: profile, Authority: organizationReadAuthority{}}
			case "sso-saml":
				native.revokeSSOSAML = &SSOSAMLSessionAdmission{Profile: profile, Authority: organizationReadAuthority{}}
			}
			binding := command.Binding
			binding.OperationID = kernel.AuditExportRegistration().Operation.OperationID
			admission, err := native.revokeRecordAdmission(record, binding)
			if err != nil || admission.ssoMethod != method || !admission.organization || admission.credential == nil {
				t.Fatal("explicit enterprise profile could not retain original authority without revoke custody", err)
			}
			binding.OperationID = "identity.unrelated"
			if _, err := native.revokeRecordAdmission(record, binding); err == nil {
				t.Fatal("audit export selection widened an unrelated operation")
			}
			if _, err := (&Repository{}).revokeRecordAdmission(record, command.Binding); err == nil {
				t.Fatal("unconfigured enterprise profile supplied authority")
			}
		})
	}
}
