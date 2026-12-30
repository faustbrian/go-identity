package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// deviceMFASource builds a completed password/MFA source session for method.
func deviceMFASource(t *testing.T, method string) (session.Session, session.Session, identity.CommandBinding, IdentifierAdmissionConfig) {
	t.Helper()
	original, command, profile := identifierSessionFixture(t)
	s, _ := original.Bindings()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	s.Authentication.Proof.ID = "AAAAAAAAAAAAAAAAAAAAAQ"
	s.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	key, err := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Authority.Bindings()
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: key, Version: 7}}
	s.Authority, _ = session.NewAuthoritySnapshot(a)
	remember, _ := s.Remember.Bindings()
	spec := session.MFAAuthenticationSpec{CommandID: id, PrimaryCommandID: "AAAAAAAAAAAAAAAAAAAAAQ", ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: method, FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: remember, VerifiedAt: s.IssuedAt, ValidUntil: s.Authentication.Proof.ExpiresAt}
	if method == "recovery-code" {
		spec.RecoverySetID, spec.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 2
	}
	factor, err := session.NewMFAAuthentication(spec)
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFA(s, factor)
	if err != nil {
		t.Fatal(err)
	}
	return original, record, command.Binding, profile
}

// A device grant or issuance from a password/MFA source keeps the client's
// command and gains the source's factor generation, but only for a factor
// the issuer admits; the single-factor derivations never admit MFA.
func TestOriginalMFADeviceAdmissionAdmitsOnlyIssuerFactors(t *testing.T) {
	for _, derive := range []struct {
		name   string
		mfa    func(IdentifierAdmissionConfig, session.Session, identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error)
		single func(IdentifierAdmissionConfig, session.Session, identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error)
		op     string
	}{
		{"grant", OriginalMFADeviceGrantAdmission, OriginalDeviceGrantAdmission, "identity.oauth-server.device-token"},
		{"issuance", OriginalMFADeviceIssuanceAdmission, OriginalDeviceIssuanceAdmission, "identity.oauth-server.device-authorize"},
	} {
		t.Run(derive.name, func(t *testing.T) {
			for _, method := range []string{"totp", "otp", "security-key"} {
				single, record, human, profile := deviceMFASource(t, method)
				b := deviceGrantBinding(t, human.TenantID)
				b.OperationID, b.SchemaID = derive.op, derive.op+".native-device-v1"
				d, c, a, err := derive.mfa(profile, record, b)
				wantD, wantC, wantA, wantErr := OriginalMFAPasswordSessionAdmission(profile, record, human)
				if err != nil || wantErr != nil || d != wantD || c != wantC || a != wantA {
					t.Fatal("MFA device source lost the original human expectations", method, err)
				}
				if b.UserID != "" || b.ActorKind != authorization.SubjectServiceAccount || b.ActorID != "screen-client" || b.AnonymousFlowID != "approved-device" {
					t.Fatal("MFA device source relabeled the client command")
				}
				if _, _, _, err := derive.single(profile, record, b); err == nil {
					t.Fatal("single-factor device derivation admitted an MFA source", method)
				}
				if _, _, _, err := derive.mfa(profile, single, b); err == nil {
					t.Fatal("MFA device derivation upgraded a single-factor source", method)
				}
				foreignProfile := profile
				foreignProfile.Audience = "other"
				if _, _, _, err := derive.mfa(foreignProfile, record, b); !isForbidden(err) {
					t.Fatal("foreign profile reinterpreted the MFA device source", method, err)
				}
				for _, change := range []func(*identity.CommandBinding){
					func(b *identity.CommandBinding) { b.TenantID = "foreign" },
					func(b *identity.CommandBinding) { b.UserID = human.UserID },
					func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectUser },
					func(b *identity.CommandBinding) { b.AnonymousFlowID = "other" },
					func(b *identity.CommandBinding) { b.OperationID = "identity.oauth-server.device-approve" },
					func(b *identity.CommandBinding) { b.SchemaID += ".other" },
				} {
					foreign := b
					change(&foreign)
					if d, c, a, err := derive.mfa(profile, record, foreign); !isForbidden(err) || d != (kernel.DirectoryAuthorityAdmission{}) || c.Credential.ID != "" || a.Version != 0 {
						t.Fatal("foreign MFA device command acquired owner expectations", method, err)
					}
				}
			}
			_, recovery, human, profile := deviceMFASource(t, "recovery-code")
			b := deviceGrantBinding(t, human.TenantID)
			b.OperationID, b.SchemaID = derive.op, derive.op+".native-device-v1"
			if d, c, a, err := derive.mfa(profile, recovery, b); !isForbidden(err) || d != (kernel.DirectoryAuthorityAdmission{}) || c.Credential.ID != "" || a.Version != 0 {
				t.Fatal("recovery-code source admitted to a device grant", err)
			}
		})
	}
}

func isForbidden(err error) bool {
	_, ok := err.(identity.ForbiddenError)
	return ok
}
