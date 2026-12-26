package reference

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/mfa"
)

// NewServerWithPasswordTrustedDeviceSignin opts the existing email/password
// signin route into the selected native remembered-device owner. The graph
// must already select browser password signin, TOTP continuations and native
// device completion. It does not expose a route, issue a new device on its own,
// or promote a remembered device to fresh MFA. At most one optional signin
// localization catalog may be supplied. Other selected controls are retained.
func NewServerWithPasswordTrustedDeviceSignin(c ReferenceConfig, d ReferenceDependencies, f FeatureSet, localized ...passwordhttp.SigninLocalizationConfig) (*Server, error) {
	selection := passwordLocalizationSelection{trustedDeviceSignin: true}
	if len(localized) > 1 {
		return nil, identity.InvalidInputError{Field: passwordSigninLocalizationField}
	}
	if len(localized) == 1 {
		selection.signin = &localized[0]
	}
	return newServer(c, d, f, selection)
}

func (s *Server) selectPasswordTrustedDeviceSignin(f FeatureSet, signing *passwordhttp.SigninConfig) error {
	invalid := identity.InvalidInputError{Field: "reference_http_password_trusted_device_signin"}
	if signing == nil || !signing.MFAContinuation {
		return invalid
	}
	owner, err := f.PasswordTrustedDeviceUse()
	if err != nil {
		return invalid
	}
	service, err := withReferenceTrustedDeviceSignin(signing, owner)
	if err != nil {
		return invalid
	}
	signing.Service = service
	return nil
}

// withReferenceTrustedDeviceSignin wraps a password-first sign-in route's
// service so a remembered device completes its original continuation through
// the native device-use owner.
func withReferenceTrustedDeviceSignin(signing *passwordhttp.SigninConfig, owner MFATrustedDeviceUseService) (passwordhttp.SigninService, error) {
	actor, revision := signing.ActorID, signing.PolicyRevision
	return passwordhttp.WithTrustedDeviceSignin(signing.Service, func(ctx context.Context, r passwordhttp.TrustedDeviceSigninRequest) (passwordhttp.TrustedDeviceSigninResult, error) {
		caller := authorization.DecisionContext{
			CorrelationID: string(r.CommandID), PolicyRevision: revision,
			Request: authorization.Request{
				Tenant: authorization.TenantID(r.TenantID), Action: "identity.mfa.trusted-device-use",
				Subject:  authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(actor)},
				Resource: authorization.Resource{Type: "identity.mfa-continuation", ID: authorization.ResourceID(r.ContinuationID)},
			},
		}
		out, err := owner.TrustedDeviceUse(ctx, MFATrustedDeviceUseRequest{
			TenantID: r.TenantID, CommandID: r.CommandID, ContinuationID: mfa.ContinuationID(r.ContinuationID),
			PreAuthID: r.PreAuthID, Proof: r.Proof, Cookie: r.Cookie, Caller: caller,
			Origin: r.Origin, Callback: r.CallbackURL, Network: r.Network, DeviceToken: r.DeviceToken,
		})
		if out.Outcome != out.Session.CommitOutcome {
			return passwordhttp.TrustedDeviceSigninResult{}, identity.UnavailableError{}
		}
		result := passwordhttp.TrustedDeviceSigninResult{Session: out.Session, CSRFToken: out.CSRFToken}
		if err != nil || out.TrustedDevice == (mfa.TrustedDeviceCredential{}) {
			return result, err
		}
		result.Successor, result.SuccessorExpiresAt, err = out.TrustedDevice.Bindings()
		return result, err
	})
}
