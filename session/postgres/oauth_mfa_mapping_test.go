package postgres

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// These trusted-storage projections authenticate neither the OAuth signin nor
// the factor. The native completion must prove both before persisting.
func oauthMFAProjectionFixture(t *testing.T, csrf bool, method string) (identity.FeatureCommandSpec, session.Session) {
	t.Helper()
	base := method
	if method == "security-key" {
		base = "totp"
	}
	command, password := mfaCompletionMappingMethod(t, csrf, true, base)
	spec, err := password.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factor := password.MFAAuthentication()
	if method == "security-key" {
		m, _ := factor.Bindings()
		m.Method = method
		if factor, err = session.NewMFAAuthentication(m); err != nil {
			t.Fatal(err)
		}
		op := securityKeyCompletionSessionOperation()
		command.Binding.OperationID, command.Binding.SchemaID, command.Operation = op.OperationID, op.SchemaID, op
	}
	spec.Authentication.CredentialID = "oauth-credential"
	spec.Authentication.Proof.Method = "oauth"
	spec.Authentication.Proof.Purpose = session.OAuthMFAPrimaryPurpose
	var record session.Session
	if csrf {
		record, err = session.NewSessionWithOAuthMFAAndCSRF(spec, factor, password.CSRFState())
	} else {
		record, err = session.NewSessionWithOAuthMFA(spec, factor)
	}
	if err != nil {
		t.Fatal(err)
	}
	return command, record
}

func TestOAuthMFAProjectionPreservesOriginalCustody(t *testing.T) {
	type projection struct {
		fields  func(session.Session) ([]identity.FeatureField, error)
		restore func(identity.Command) (session.Session, error)
	}
	methods := map[string]projection{
		"totp":          {MFATOTPCompletionSessionFields, MFATOTPCompletionSession},
		"otp":           {MFAOTPCompletionSessionFields, MFAOTPCompletionSession},
		"recovery-code": {MFARecoveryCompletionSessionFields, MFARecoveryCompletionSession},
		"security-key":  {MFASecurityKeyCompletionSessionFields, MFASecurityKeyCompletionSession},
	}
	for method, p := range methods {
		for _, csrf := range []bool{false, true} {
			command, original := oauthMFAProjectionFixture(t, csrf, method)
			encoded, _, err := encodeRecord(original)
			if err != nil {
				t.Fatal(method, err)
			}
			restored, err := decodeRecord(encoded)
			if err != nil {
				t.Fatal("completed OAuth MFA stored record denied", method, err)
			}
			got, _, err := encodeRecord(restored)
			if err != nil || !bytes.Equal(encoded, got) {
				t.Fatal("stored projection lost the OAuth primary, factor or synchronizer", method, err)
			}
			command.Fields, err = p.fields(original)
			if err != nil {
				t.Fatal("OAuth MFA command projection denied", method, err)
			}
			frozen, err := identity.NewFeatureCommand(command)
			if err != nil {
				t.Fatal(err)
			}
			restored, err = p.restore(frozen)
			if err != nil {
				t.Fatal("completed OAuth MFA command denied", method, err)
			}
			got, _, err = encodeRecord(restored)
			if err != nil || !bytes.Equal(encoded, got) {
				t.Fatal("command projection lost the OAuth primary, factor or synchronizer", method, err)
			}
			for other, q := range methods {
				if other != method {
					if _, err := q.fields(original); err == nil {
						t.Fatal("OAuth MFA projection relabeled as", other)
					}
				}
			}
		}
	}
}

func TestOAuthMFAProjectionRefusesForeignPrimaries(t *testing.T) {
	_, original := oauthMFAProjectionFixture(t, false, "totp")
	spec, _ := original.Bindings()
	factor := original.MFAAuthentication()
	// An ordinary OAuth signin purpose is a final session, never an MFA primary.
	ordinary := spec
	ordinary.Authentication.Proof.Purpose = "session-issue"
	if record, err := session.NewSessionWithOAuthMFA(ordinary, factor); err == nil {
		if _, err := MFATOTPCompletionSessionFields(record); err == nil {
			t.Fatal("ordinary OAuth signin mapped as an MFA primary")
		}
	}
	// A passkey epoch does not belong to an OAuth primary.
	a, _ := spec.Authority.Bindings()
	a.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "passkey", Version: 1}}
	withPasskey := spec
	withPasskey.Authority, _ = session.NewAuthoritySnapshot(a)
	if record, err := session.NewSessionWithOAuthMFA(withPasskey, factor); err == nil {
		if _, err := MFATOTPCompletionSessionFields(record); err == nil {
			t.Fatal("OAuth MFA primary mapped with a passkey epoch")
		}
	}
}
