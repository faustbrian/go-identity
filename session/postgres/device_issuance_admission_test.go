package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func deviceIssuanceBinding(t *testing.T, tenant identity.TenantID) identity.CommandBinding {
	t.Helper()
	binding := deviceGrantBinding(t, tenant)
	binding.OperationID = "identity.oauth-server.device-authorize"
	binding.SchemaID = "identity.oauth-server.device-authorize.native-device-v1"
	return binding
}

func TestOriginalDeviceIssuanceAdmissionPreservesOriginalPasswordOwnerExpectations(t *testing.T) {
	original, human, profile := identifierSessionFixture(t)
	binding := deviceIssuanceBinding(t, human.Binding.TenantID)
	frozen := binding
	directory, credential, policy, err := OriginalDeviceIssuanceAdmission(profile, original, binding)
	wantDirectory, wantCredential, wantPolicy, wantErr := OriginalSessionAdmission(profile, original, human.Binding)
	if err != nil || wantErr != nil || directory != wantDirectory || credential != wantCredential || policy != wantPolicy {
		t.Fatal("issuance lost the original password session's owner expectations", err, wantErr)
	}
	if credential.Credential.UserID != human.Binding.UserID || credential.Credential.ID != "password-a" || credential.Credential.Version != 9 || credential.UserAuthorityVersion != 5 || credential.IdentifierAuthorityVersion != 6 || credential.CredentialAuthorityVersion != 7 || policy.Version != 8 {
		t.Fatal("issuance substituted credential or authority epochs")
	}
	if binding != frozen || binding.UserID != "" || binding.ActorKind != authorization.SubjectServiceAccount || binding.ActorID != "screen-client" || binding.AnonymousFlowID != binding.RecordID {
		t.Fatal("source mapping relabeled the original client or anonymous issuance")
	}
	if _, _, _, err := OriginalDeviceGrantAdmission(profile, original, binding); err == nil {
		t.Fatal("device-token admission accepted an issuance command")
	}
}

func TestOriginalDeviceIssuanceAdmissionRejectsForeignCommandAndProfile(t *testing.T) {
	original, human, profile := identifierSessionFixture(t)
	binding := deviceIssuanceBinding(t, human.Binding.TenantID)
	for name, change := range map[string]func(*identity.CommandBinding){
		"foreign tenant":  func(b *identity.CommandBinding) { b.TenantID = "other" },
		"effective user":  func(b *identity.CommandBinding) { b.UserID = human.Binding.UserID },
		"human actor":     func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectUser },
		"missing client":  func(b *identity.CommandBinding) { b.ActorID = "" },
		"foreign flow":    func(b *identity.CommandBinding) { b.AnonymousFlowID = "other" },
		"foreign record":  func(b *identity.CommandBinding) { b.RecordID = "other" },
		"ordinary token":  func(b *identity.CommandBinding) { b.OperationID = "identity.oauth-server.token" },
		"foreign schema":  func(b *identity.CommandBinding) { b.SchemaID += ".other" },
		"foreign version": func(b *identity.CommandBinding) { b.SchemaVersion++ },
		"device approval": func(b *identity.CommandBinding) {
			b.OperationID = "identity.oauth-server.device-approve"
			b.SchemaID = "identity.oauth-server.device-approve.native-device-v1"
		},
		"device token": func(b *identity.CommandBinding) {
			b.OperationID = "identity.oauth-server.device-token"
			b.SchemaID = "identity.oauth-server.device-token.native-device-v1"
		},
	} {
		t.Run(name, func(t *testing.T) {
			other := binding
			change(&other)
			d, c, a, err := OriginalDeviceIssuanceAdmission(profile, original, other)
			if _, denied := errors.AsType[identity.ForbiddenError](err); !denied || d != (kernel.DirectoryAuthorityAdmission{}) || c != (kernel.CredentialAdmission{}) || a != (kernel.UserAuthorizationAdmission{}) {
				t.Fatal("foreign command acquired original issuance expectations", err)
			}
		})
	}
	for name, change := range map[string]func(*IdentifierAdmissionConfig){
		"audience": func(p *IdentifierAdmissionConfig) { p.Audience = "other" },
		"method":   func(p *IdentifierAdmissionConfig) { p.AuthenticationMethod = "passkey" },
		"kind":     func(p *IdentifierAdmissionConfig) { p.CredentialKind = identity.CredentialPasskey },
		"owner":    func(p *IdentifierAdmissionConfig) { p.CredentialOwner = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			other := profile
			change(&other)
			d, c, a, err := OriginalDeviceIssuanceAdmission(other, original, binding)
			if _, denied := errors.AsType[identity.ForbiddenError](err); !denied || d != (kernel.DirectoryAuthorityAdmission{}) || c != (kernel.CredentialAdmission{}) || a != (kernel.UserAuthorizationAdmission{}) {
				t.Fatal("unsupported profile reinterpreted the original source", err)
			}
		})
	}
}

func TestOriginalDeviceIssuanceAdmissionRequiresCompleteOriginalSource(t *testing.T) {
	original, human, profile := identifierSessionFixture(t)
	binding := deviceIssuanceBinding(t, human.Binding.TenantID)
	if _, _, _, err := OriginalDeviceIssuanceAdmission(profile, session.Session{}, binding); err == nil {
		t.Fatal("empty source manufactured issuance admission")
	}
	spec, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*session.SessionSpec){
		"different subject with original authority": func(s *session.SessionSpec) {
			s.UserID, s.Authentication.Proof.Subject = "other", "other"
		},
		"anonymous source": func(s *session.SessionSpec) {
			s.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationAnonymous, AnonymousAt: s.IssuedAt}
		},
		"unsupported factor": func(s *session.SessionSpec) {
			a, err := s.Authority.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 1}}
			s.Authority, err = session.NewAuthoritySnapshot(a)
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			other := spec
			change(&other)
			record, err := session.NewSession(other)
			if err != nil {
				t.Fatal("invalid structural source fixture", err)
			}
			d, c, a, err := OriginalDeviceIssuanceAdmission(profile, record, binding)
			if _, denied := errors.AsType[identity.ForbiddenError](err); !denied || d != (kernel.DirectoryAuthorityAdmission{}) || c != (kernel.CredentialAdmission{}) || a != (kernel.UserAuthorizationAdmission{}) {
				t.Fatal("foreign or unsupported source acquired issuance expectations", err)
			}
		})
	}
}

func TestOriginalDeviceIssuanceAdmissionRetainsContinuationAndOriginalTimes(t *testing.T) {
	original, human, profile := identifierSessionFixture(t)
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	continued, err := session.ContinuePasswordSession(original, session.CredentialContinuationSpec{CommandID: commandID, BeforeAuthorityVersion: 7, BeforeCredentialVersion: 9})
	if err != nil {
		t.Fatal(err)
	}
	before, err := continued.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	_, credential, _, err := OriginalDeviceIssuanceAdmission(profile, continued, deviceIssuanceBinding(t, human.Binding.TenantID))
	if err != nil || credential.Credential.Version != 10 || credential.CredentialAuthorityVersion != 8 || credential.UserAuthorityVersion != 5 || credential.IdentifierAuthorityVersion != 6 {
		t.Fatal("issuance erased original credential continuation", err)
	}
	after, err := continued.Bindings()
	if err != nil || !before.Authentication.Proof.IssuedAt.Equal(after.Authentication.Proof.IssuedAt) || !before.Authentication.Proof.ExpiresAt.Equal(after.Authentication.Proof.ExpiresAt) || !before.IssuedAt.Equal(after.IssuedAt) || !before.LastActivityAt.Equal(after.LastActivityAt) || before.Remember != after.Remember {
		t.Fatal("pure issuance mapping renewed original session or authentication times", err)
	}
}
