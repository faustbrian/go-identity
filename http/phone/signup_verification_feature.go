package phonehttp

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/session"
)

// SignupVerificationConfig selects native public SMS signup. Native owners
// authenticate the original flow and retain command custody.
type SignupVerificationConfig struct {
	Network                   identityhttp.NetworkConfig
	Origin                    identityhttp.Origin
	FlowCookie, SessionCookie session.CookiePolicy
	Device                    session.BrowserDeviceConfig
	SignupSend                otp.Service
	SignupVerify              phone.SignupVerifier
	NumberPolicy              *phone.NumberPolicy
	DeliveryRate              *identityhttp.AuthRateLimiter
	VerificationRate          *identityhttp.ChallengeVerificationRateLimiter
	ActorID                   identity.ActorID
	PolicyRevision            authorization.Revision
	Audience                  string
	Now                       func() time.Time
	MaximumDuration           time.Duration
}

// Format redacts configured owners and credential policy.
func (SignupVerificationConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "phonehttp.SignupVerificationConfig(redacted)")
}

// MarshalJSON denies implicit runtime configuration export.
func (SignupVerificationConfig) MarshalJSON() ([]byte, error) {
	return nil, phone.ErrVerificationDisclosure
}

// MarshalText denies implicit runtime configuration export.
func (SignupVerificationConfig) MarshalText() ([]byte, error) {
	return nil, phone.ErrVerificationDisclosure
}

// NewSignupVerificationFeature mounts canonical Send, Verify and code-free
// recovery. Recovery selects public signup with method "phone-signup"; omission
// retains optional enrollment's original session and stored synchronizer.
// Use NewVerificationFeature alone to select only incumbent enrollment.
func NewSignupVerificationFeature(c SignupVerificationConfig, enrollment *VerificationConfig) (identityhttp.Feature, error) {
	if enrollment != nil && !samePhoneBrowserSelection(c, *enrollment) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	decode := signupVerifyDecodeConfig{Network: c.Network, Origin: c.Origin, FlowCookie: c.FlowCookie, Device: c.Device, Now: c.Now}
	send, err := newSignupSendHandler(signupSendHandlerConfig{
		signupVerifyDecodeConfig: decode, Service: c.SignupSend, NumberPolicy: c.NumberPolicy,
		DeliveryRate: c.DeliveryRate, ActorID: c.ActorID, PolicyRevision: c.PolicyRevision, MaximumDuration: c.MaximumDuration,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	verify, err := newSignupVerifyHandler(signupVerifyHandlerConfig{
		signupVerifyDecodeConfig: decode, Service: c.SignupVerify, VerificationRate: c.VerificationRate,
		ActorID: c.ActorID, PolicyRevision: c.PolicyRevision, Audience: c.Audience, SessionCookie: c.SessionCookie, MaximumDuration: c.MaximumDuration,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	recovery, err := newSignupRecoveryHandler(c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	cookie, err := c.SessionCookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return signupVerificationOperations(send, verify, recovery, c, cookie.Name, enrollment)
}

func samePhoneBrowserSelection(signup SignupVerificationConfig, enrollment VerificationConfig) bool {
	a, b := signup.Network, enrollment.Network
	return a.Limits == b.Limits && a.MaximumForwardedHops == b.MaximumForwardedHops &&
		slices.Equal(a.TrustedProxyCIDRs, b.TrustedProxyCIDRs) && slices.Equal(a.TenantHosts, b.TenantHosts) && slices.Equal(a.PublicHosts, b.PublicHosts) &&
		signup.Origin == enrollment.Origin && signup.SessionCookie == enrollment.Cookie &&
		signup.DeliveryRate == enrollment.DeliveryRate && signup.VerificationRate == enrollment.VerificationRate && signup.PolicyRevision == enrollment.PolicyRevision
}

func signupVerificationOperations(send, verify, recovery http.Handler, config SignupVerificationConfig, cookie string, enrollment *VerificationConfig) (identityhttp.Feature, error) {
	ops := make([]identityhttp.OperationDescriptor, 0, 3)
	for mode, id := range []string{"identity.phone.send-verification", "identity.phone.verify", "identity.phone.verify.recover"} {
		var incumbent http.Handler
		if enrollment != nil {
			var err error
			incumbent, err = newHandler(*enrollment, mode, nil)
			if err != nil {
				return identityhttp.Feature{}, err
			}
		}
		var handler http.Handler
		var wire *identityhttp.WireOperation
		csrf := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFVariantOriginSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
		if mode == 2 {
			var err error
			handler, err = newSignupRecoveryDispatch(config, recovery, incumbent)
			if err != nil {
				return identityhttp.Feature{}, err
			}
			wire = signupRecoveryWire(enrollment, id)
		} else {
			signup := verify
			if mode == 0 {
				signup = send
			}
			handler = &signupVerificationDispatch{signup: signup, enrollment: incumbent, sessionCookie: cookie, send: mode == 0}
			wire = signupVerificationWire(enrollment, mode, id)
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "identity/phone", OperationID: id, Handler: handler, CSRF: csrf, MaximumSerializedBytes: 16384,
		})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		if mode != 0 {
			wire.SecuritySchemes = nil
		}
		op.Wire = wire
		ops = append(ops, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/phone", Operations: ops})
}

type signupVerificationDispatch struct {
	signup, enrollment http.Handler
	sessionCookie      string
	send               bool
}

func (d *signupVerificationDispatch) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	copy := *d
	var err error
	copy.signup, err = identityhttp.WithOperationMiddleware(d.signup, m)
	if err != nil {
		return nil, err
	}
	if d.enrollment != nil {
		copy.enrollment, err = identityhttp.WithOperationMiddleware(d.enrollment, m)
		if err != nil {
			return nil, err
		}
	}
	return &copy, nil
}

func (d *signupVerificationDispatch) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || hasPhoneEnrollmentMarker(r, d.sessionCookie) {
		if r != nil && d.enrollment != nil {
			d.enrollment.ServeHTTP(w, r)
			return
		}
		headers := w.Header()
		headers.Set("Content-Type", "application/json")
		headers.Set("Cache-Control", "no-store")
		headers.Set("X-Content-Type-Options", "nosniff")
		headers.Del("Set-Cookie")
		headers.Del("X-CSRF-Token")
		if d.send {
			writeSignupSendResponse(w, &signupSendResponse{CommitOutcome: "none"}, http.StatusBadRequest, "invalid_request")
		} else {
			writeSignupVerifyResponse(w, &signupVerifyAttempt{out: signupVerifyResponse{CommitOutcome: "none"}}, http.StatusBadRequest, "invalid_request")
		}
		return
	}
	d.signup.ServeHTTP(w, r)
}

// Check raw names so an invalid session value cannot disappear in net/http's
// parsed-cookie list and switch branches. Presence never grants authority.
func hasPhoneEnrollmentMarker(r *http.Request, cookieName string) bool {
	for name, values := range r.Header {
		if strings.EqualFold(name, "X-CSRF-Token") {
			return true
		}
		if strings.EqualFold(name, "Cookie") {
			for _, line := range values {
				for part := range strings.SplitSeq(line, ";") {
					name, _, _ := strings.Cut(part, "=")
					if strings.TrimSpace(name) == cookieName {
						return true
					}
				}
			}
		}
	}
	return false
}
