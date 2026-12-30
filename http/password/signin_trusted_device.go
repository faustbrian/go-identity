package passwordhttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

// TrustedDeviceSigninRequest borrows an original password continuation from
// this request. It contains neither a password nor a tenant/user selection
// from the client. The callback must not retain or consume its borrowed proof
// or token outside their native owning workflow.
type TrustedDeviceSigninRequest struct {
	TenantID                                    identity.TenantID
	CommandID, PrimaryCommandID, ContinuationID identity.CommandID
	PreAuthID                                   identity.PreAuthTransactionID
	Proof                                       capability.Proof
	Cookie                                      bearerauth.BearerCredential
	Origin, CallbackURL, Network                string
	DeviceToken                                 session.Token
}

func (TrustedDeviceSigninRequest) Format(w fmt.State, _ rune) {
	io.WriteString(w, "passwordhttp.TrustedDeviceSigninRequest(redacted)")
}
func (TrustedDeviceSigninRequest) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (TrustedDeviceSigninRequest) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (TrustedDeviceSigninRequest) LogValue() slog.Value {
	return slog.StringValue("passwordhttp.TrustedDeviceSigninRequest(redacted)")
}

// TrustedDeviceSigninResult carries only original native session delivery and,
// when the native owner rotates the device, its single successor. Unknown,
// replayed or failed completions may not deliver any of these credentials.
type TrustedDeviceSigninResult struct {
	Session            session.IssueResult
	CSRFToken          session.CSRFToken
	Successor          session.Token
	SuccessorExpiresAt time.Time
}

func (TrustedDeviceSigninResult) Format(w fmt.State, _ rune) {
	io.WriteString(w, "passwordhttp.TrustedDeviceSigninResult(redacted)")
}
func (TrustedDeviceSigninResult) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (TrustedDeviceSigninResult) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (TrustedDeviceSigninResult) LogValue() slog.Value {
	return slog.StringValue("passwordhttp.TrustedDeviceSigninResult(redacted)")
}

// TrustedDeviceSigninOwner completes the original password challenge using
// current native authority and the borrowed device within the request deadline.
// It must distinguish failure from commitment and is safe for concurrent calls.
type TrustedDeviceSigninOwner func(context.Context, TrustedDeviceSigninRequest) (TrustedDeviceSigninResult, error)

type trustedDeviceSigninSelection struct {
	SigninService
	complete TrustedDeviceSigninOwner
}

func (s trustedDeviceSigninSelection) trustedDeviceSigninOwner() TrustedDeviceSigninOwner {
	return s.complete
}

type trustedDeviceCaptchaSigninSelection struct {
	trustedDeviceSigninSelection
	captchaSigninService
}

const trustedDeviceSigninCookie = "__Host-identity_trusted_device"

func selectedTrustedDeviceSignin(service SigninService) TrustedDeviceSigninOwner {
	if s, ok := service.(interface {
		trustedDeviceSigninOwner() TrustedDeviceSigninOwner
	}); ok {
		return s.trustedDeviceSigninOwner()
	}
	return nil
}

func readTrustedDeviceSigninCookie(decoder *identityhttp.RequestDecoder, r *http.Request) (session.Token, error) {
	credential, present, err := decoder.CookieBearer(r, trustedDeviceSigninCookie, identityhttp.HeaderOptional)
	if err != nil {
		return session.Token{}, identityhttp.ErrInvalidInput
	}
	if !present {
		return session.Token{}, nil
	}
	if len(credential.Token()) != 43 {
		return session.Token{}, identityhttp.ErrInvalidInput
	}
	token, err := session.ParseToken(credential.Token())
	if err != nil {
		return session.Token{}, identityhttp.ErrInvalidInput
	}
	return token, nil
}

func completeTrustedDeviceSignin(ctx context.Context, c SigninConfig, csrfCookie *session.CSRFCookiePolicy, complete TrustedDeviceSigninOwner, s SigninState, primary identity.CommandID, challenge password.MFAChallengeResult, now time.Time) error {
	// This attempt reports the device command, not the password command's
	// distinct recovery contract. The original password ID only binds custody.
	s.attempt.out.CommandID, s.attempt.out.SessionID, s.attempt.out.Recovery = "", "", nil
	s.attempt.out.CommitOutcome = "none"
	command, err := identity.NewCommandID()
	if err != nil || command == primary || command == challenge.ID {
		return identityhttp.ErrUnavailable
	}
	// From here the owner may commit the minted command, so every answer
	// names it as "unknown" until the owner reports an outcome for it.
	s.attempt.out.CommandID, s.attempt.out.CommitOutcome = command, "unknown"
	r := s.request
	out, err := complete(ctx, TrustedDeviceSigninRequest{
		TenantID: r.TenantID, CommandID: command, PrimaryCommandID: primary, ContinuationID: challenge.ID,
		PreAuthID: r.PreAuthID, Proof: challenge.Proof, Cookie: r.Cookie, Origin: r.Origin,
		CallbackURL: r.CallbackURL, Network: r.Network, DeviceToken: s.trustedDevice,
	})
	issuance := out.Session
	if issuance.CommandID == command && issuance.CommitOutcome != 0 {
		s.attempt.out.CommitOutcome = signinOutcome(issuance.CommitOutcome)
	}
	if ctx.Err() != nil || err != nil || issuance.CommandID != command || issuance.CommitOutcome != identity.CommitOutcomeCommitted || issuance.Replayed {
		// Do not return the password continuation on any attempted device
		// completion: the native commit may have consumed it.
		var forbidden identity.ForbiddenError
		if ctx.Err() == nil && errors.As(err, &forbidden) && (issuance.CommitOutcome == 0 || issuance.CommitOutcome == identity.CommitOutcomeNotCommitted) {
			return failure{status: http.StatusForbidden, code: "denied"}
		}
		return identityhttp.ErrUnavailable
	}
	at := c.Now()
	if at.Before(now) || !at.Before(challenge.ExpiresAt) {
		return identityhttp.ErrUnavailable
	}
	return prepareTrustedDeviceSigninDelivery(ctx, c, csrfCookie, s, primary, challenge, out, at)
}

func prepareTrustedDeviceSigninDelivery(ctx context.Context, c SigninConfig, csrfCookie *session.CSRFCookiePolicy, s SigninState, primary identity.CommandID, challenge password.MFAChallengeResult, out TrustedDeviceSigninResult, now time.Time) error {
	issuance := out.Session
	spec, err := issuance.Session.Bindings()
	if err != nil {
		return identityhttp.ErrUnavailable
	}
	provenance, err := issuance.Session.TrustedDeviceAuthentication().Bindings()
	if err != nil || provenance.CommandID != issuance.CommandID || provenance.PrimaryCommandID != primary || provenance.ContinuationID != challenge.ID {
		return identityhttp.ErrUnavailable
	}
	_, factorErr := issuance.Session.MFAAuthentication().Bindings()
	proof := spec.Authentication.Proof
	if factorErr == nil || spec.Authentication.Kind != session.AuthenticationTrustedDevice || proof.Method != "password" || proof.Assurance != auth.AssuranceSingleFactor ||
		issuance.DeliveryValidUntil.IsZero() || !issuance.DeliveryValidUntil.Equal(provenance.ValidUntil) || !now.Before(issuance.DeliveryValidUntil) {
		return identityhttp.ErrUnavailable
	}
	cookie, csrf, err := signinDeliveryForProof(c, s.request, issuance, out.CSRFToken, auth.ProofID(primary), session.PasswordMFAPrimaryPurpose, now)
	if err != nil {
		return err
	}
	a := s.attempt
	if csrfCookie != nil {
		attributes, err := csrfCookie.Attributes(spec.Remember, now, spec.IssuedAt.Add(spec.Remember.AbsoluteTTL()))
		if err != nil {
			return identityhttp.ErrUnavailable
		}
		attributes.Value = csrf
		a.csrfCookie = attributes.String()
	}
	if c.LastLoginMethod != nil {
		if hint, err := c.LastLoginMethod.Issue(ctx, now, s.facts.TenantID(), s.facts.Origin(), "password"); err == nil {
			a.lastLoginMethod = hint.String()
		}
	}
	if (out.Successor != (session.Token{})) != !out.SuccessorExpiresAt.IsZero() {
		return identityhttp.ErrUnavailable
	}
	a.commitTrustedDevice = func() (wireCookie string, deliver bool) {
		defer func() {
			if recover() != nil {
				wireCookie, deliver = "", false
			}
		}()
		at := c.Now()
		if at.Before(now) || !at.Before(issuance.DeliveryValidUntil) || !at.Before(challenge.ExpiresAt) || !at.Before(s.device.ExpiresAt()) {
			return "", false
		}
		if out.Successor == (session.Token{}) {
			return "", true
		}
		attributes, err := session.TrustedDeviceCookieAttributes(at, out.SuccessorExpiresAt)
		if err != nil {
			return "", false
		}
		wire, err := out.Successor.Reveal()
		if err != nil || len(wire) != 43 {
			return "", false
		}
		attributes.Value = wire
		return attributes.String(), true
	}
	a.cookie, a.csrf = cookie, csrf
	a.out.CommitOutcome = "committed"
	a.out.SessionID, a.out.SignedIn = spec.SessionID, true
	return nil
}

// WithTrustedDeviceSignin explicitly selects device completion on an email
// password handler configured for TOTP continuations. It does not expose a
// route, enable CAPTCHA, or change ordinary password or CAPTCHA ownership.
func WithTrustedDeviceSignin(service SigninService, complete TrustedDeviceSigninOwner) (SigninService, error) {
	if nilOwner(service) || complete == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	if _, selected := service.(interface {
		trustedDeviceSigninOwner() TrustedDeviceSigninOwner
	}); selected {
		return nil, identityhttp.ErrInvalidInput
	}
	selection := trustedDeviceSigninSelection{SigninService: service, complete: complete}
	if captcha, ok := service.(captchaSigninService); ok {
		return trustedDeviceCaptchaSigninSelection{trustedDeviceSigninSelection: selection, captchaSigninService: captcha}, nil
	}
	return selection, nil
}
