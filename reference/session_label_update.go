package reference

import (
	"context"
	"fmt"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// HTTPSessionLabelUpdateConfiguration explicitly selects the trusted request
// key namespace and the synchronizer key for new protected label versions.
// The issue key must be retained by the existing signout owner; the same
// migration history remains selected when this route is disabled.
type HTTPSessionLabelUpdateConfiguration struct {
	RequestKeys kernel.RequestKeyConfig
	IssueKey    session.CSRFKey
}

// Format withholds key and request-policy configuration.
func (HTTPSessionLabelUpdateConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.HTTPSessionLabelUpdateConfiguration(redacted)")
}

// MarshalJSON and MarshalText reject implicit key configuration export.
func (HTTPSessionLabelUpdateConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (HTTPSessionLabelUpdateConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type sessionLabelUpdateState struct {
	command *sessionpg.CookieLabelCommand
	now     func() time.Time
}

func composeSessionLabelUpdate(c StoreConfiguration, d ReferenceDependencies, reader *session.SessionService) (*sessionLabelUpdateState, error) {
	h := c.HTTPSession
	if h == nil || h.LabelUpdate == nil {
		return nil, nil
	}
	if c.Session == nil || !c.Session.DeviceHistory || h.Transport != session.CredentialCookie || h.AccountSessions ||
		c.PasswordSignin == nil || c.PasswordSignin.Native.Transport != password.CookieSignin {
		return nil, identity.InvalidInputError{Field: "reference_session_label_update"}
	}
	e := c.Session.Native.Execution
	command, err := sessionpg.NewCookieLabelCommand(d.PostgreSQL, sessionpg.CookieLabelCommandConfig{
		Execution:   sessionpg.UpdateExecutorConfig{Execution: e, Sessions: reader},
		RequestKeys: h.LabelUpdate.RequestKeys, IssueKey: h.LabelUpdate.IssueKey, RetainedKeys: c.Session.CSRFKeys,
	})
	if err != nil {
		return nil, err
	}
	return &sessionLabelUpdateState{command: command, now: e.Clock.Now}, nil
}

func (s *sessionLabelUpdateState) UpdateCookieLabel(ctx context.Context, req sessionhttp.CookieLabelUpdateRequest, admit func(context.Context, identity.UserID) error) (session.CookieUpdateResult, error) {
	return s.command.UpdateCookieLabel(ctx, sessionpg.CookieLabelCommandRequest{
		Source: session.GetRequest{TenantID: req.TenantID, Credential: req.Credential}, Proof: req.Proof,
		RequestKey: req.IdempotencyKey, SessionID: req.SessionID, ExpectedVersion: req.ExpectedVersion, DeviceLabel: req.DeviceLabel,
	}, admit)
}

func (s *sessionLabelUpdateState) operation(network identityhttp.NetworkConfig, cookie session.CookiePolicy, origins []identityhttp.Origin, rate *identityhttp.SafeRateLimiter, duration time.Duration) (identityhttp.OperationDescriptor, error) {
	attributes, err := cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	return sessionhttp.NewCookieLabelUpdateOperation(sessionhttp.CookieLabelUpdateConfig{
		Network: network, OriginalCookieName: attributes.Name, TrustedOrigins: origins,
		Native: s, Rate: rate, Now: s.now, MaximumDuration: duration,
	})
}
