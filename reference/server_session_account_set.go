package reference

import (
	"context"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

const accountSelectionHTTPField = "reference_http_session_account_selection"

type accountSelectionHTTPState struct {
	origin   identityhttp.Origin
	audience string
	key      session.DigestKey
	rate     *identityhttp.KeyedSecretRateLimiter
	now      func() time.Time
	duration time.Duration
}

func composeAccountSelectionHTTP(c StoreConfiguration, httpConfig HTTPSessionConfiguration, owner *sessionState, rates *httpRateState) (*accountSelectionHTTPState, error) {
	if !httpConfig.AccountSelection {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: accountSelectionHTTPField}
	if httpConfig.Transport != session.CredentialCookie || owner.accountSets == nil || c.Session.AccountSets == nil ||
		c.HTTPPreAuth == nil || c.HTTPPreAuth.AccountSetBootstrapKey == nil || c.HTTPPasswordSignin == nil {
		return nil, invalid
	}
	origin := c.Session.AccountSets.Origin
	if !slices.Contains(httpConfig.TrustedOrigins, origin) {
		return nil, invalid
	}
	now := c.Session.Native.Execution.Clock.Now
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: rates.backend, Namespace: c.HTTPRate.Namespace,
		Key: c.HTTPRate.IdentifierKey, Now: now, MaximumDuration: c.HTTPRate.MaximumDuration})
	if err != nil {
		return nil, invalid
	}
	return &accountSelectionHTTPState{origin: origin, audience: owner.readerAudience, key: *c.HTTPPreAuth.AccountSetBootstrapKey,
		rate: rate, now: now, duration: owner.config.MaximumDuration}, nil
}

func (s *accountSelectionHTTPState) operation(network identityhttp.NetworkConfig, native *sessionpg.AccountSetExecutor) (identityhttp.OperationDescriptor, error) {
	if native == nil {
		return identityhttp.OperationDescriptor{}, identity.InvalidInputError{Field: accountSelectionHTTPField}
	}
	selected := s.readSelection(native)
	op, err := sessionhttp.NewAccountSetSelectionOperation(sessionhttp.AccountSetSelectionConfig{Network: network, Origin: s.origin, Audience: s.audience,
		BootstrapKey: s.key, Rate: s.rate, Now: s.now, MaximumDuration: s.duration,
		ReadContainer: selected.ReadContainer,
		SelectActive: func(ctx context.Context, in sessionhttp.AccountSetSelectionInput) (sessionhttp.AccountSetSelectionResult, error) {
			out, err := native.SelectActive(ctx, sessionpg.SelectAccountSetRequest{
				Browser:                  sessionpg.AccountSetBrowser{Scope: in.Scope, Credential: in.Credential, Network: in.Network},
				Current:                  sessionpg.AccountSetMemberRequest{Session: in.Current, CSRF: in.CurrentCSRF},
				Target:                   sessionpg.AccountSetMemberRequest{Session: in.Target, CSRF: in.TargetCSRF},
				ExpectedCurrentSessionID: in.ExpectedCurrentSessionID, Selection: in.Selection,
			})
			return sessionhttp.AccountSetSelectionResult{Receipt: out.Receipt, Replayed: out.Replayed, Set: out.Set, Session: out.Session, ExpiresAt: out.ExpiresAt}, err
		}})
	if err != nil {
		return identityhttp.OperationDescriptor{}, identity.InvalidInputError{Field: accountSelectionHTTPField}
	}
	return op, nil
}

func (s *accountSelectionHTTPState) enrollment(network identityhttp.NetworkConfig, native *sessionpg.AccountSetExecutor, ordinary session.CookiePolicy) (identityhttp.OperationDescriptor, error) {
	if native == nil {
		return identityhttp.OperationDescriptor{}, identity.InvalidInputError{Field: accountSelectionHTTPField}
	}
	selected := s.readSelection(native)
	op, err := sessionhttp.NewAccountSetEnrollmentOperation(sessionhttp.AccountSetEnrollmentConfig{Network: network, Origin: s.origin, Audience: s.audience,
		BootstrapKey: s.key, SessionCookie: ordinary, Rate: s.rate, Now: s.now, MaximumDuration: s.duration,
		ReadContainer: selected.ReadContainer,
		Enroll: func(ctx context.Context, in sessionhttp.AccountSetEnrollmentInput) (sessionhttp.AccountSetEnrollmentResult, error) {
			out, err := native.Enroll(ctx, sessionpg.EnrollAccountSetRequest{
				Browser:                  sessionpg.AccountSetBrowser{Scope: in.Scope, Credential: in.Credential, Network: in.Network},
				Current:                  sessionpg.AccountSetMemberRequest{Session: in.Current, CSRF: in.CurrentCSRF},
				Joining:                  sessionpg.AccountSetMemberRequest{Session: in.Joining, CSRF: in.JoiningCSRF},
				ExpectedJoiningSessionID: in.ExpectedJoiningSessionID,
				ExpectedCurrentSessionID: in.ExpectedCurrentSessionID,
				ExpectedSetVersion:       in.ExpectedSetVersion,
				IdempotencyKey:           in.IdempotencyKey,
			})
			return sessionhttp.AccountSetEnrollmentResult{Receipt: out.Receipt, Replayed: out.Replayed, Set: out.Set, Session: out.Session, ExpiresAt: out.ExpiresAt}, err
		}})
	if err != nil {
		return identityhttp.OperationDescriptor{}, identity.InvalidInputError{Field: accountSelectionHTTPField}
	}
	return op, nil
}

func (s *accountSelectionHTTPState) rebind(network identityhttp.NetworkConfig, native *sessionpg.AccountSetExecutor, ordinary session.CookiePolicy) (identityhttp.OperationDescriptor, error) {
	if native == nil {
		return identityhttp.OperationDescriptor{}, identity.InvalidInputError{Field: accountSelectionHTTPField}
	}
	op, err := sessionhttp.NewAccountSetRebindOperation(sessionhttp.AccountSetRebindConfig{Network: network, Origin: s.origin, Audience: s.audience,
		BootstrapKey: s.key, SessionCookie: ordinary, Rate: s.rate, Now: s.now, MaximumDuration: s.duration,
		ReadMember: func(ctx context.Context, in sessionhttp.AccountSetRebindInput) (sessionhttp.AccountSetRebindResult, error) {
			out, err := native.ReadMemberCustody(ctx,
				sessionpg.AccountSetBrowser{Scope: in.Scope, Credential: in.Credential, Network: in.Network}, in.SessionID,
				sessionpg.AccountSetMemberRequest{Session: in.Original, CSRF: in.CSRF})
			return sessionhttp.AccountSetRebindResult{Set: out.Set, Session: out.Session, Slot: out.Slot,
				ExpiresAt: out.ExpiresAt, AdmissionExpiresAt: out.AdmissionExpiresAt}, err
		}})
	if err != nil {
		return identityhttp.OperationDescriptor{}, identity.InvalidInputError{Field: accountSelectionHTTPField}
	}
	return op, nil
}

func (s *accountSelectionHTTPState) readSelection(native *sessionpg.AccountSetExecutor) sessionhttp.GetAccountSetSelection {
	return sessionhttp.GetAccountSetSelection{Origin: s.origin, Audience: s.audience, BootstrapKey: s.key,
		ReadContainer: func(ctx context.Context, scope session.SessionSetScope, credential session.SessionSetCredential) (session.SessionSet, time.Time, error) {
			return native.ReadContainer(ctx, sessionpg.AccountSetBrowser{Scope: scope, Credential: credential})
		}}
}
