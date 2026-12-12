package reference

import (
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

const sessionRefreshMigrationVersion = 1418

type sessionRefreshState struct {
	executor   *sessionpg.RotationExecutor
	rotation   session.RotationConfig
	csrfKey    session.CSRFKey
	csrfKeys   []session.CSRFKey
	csrfCookie session.CSRFCookiePolicy
}

func composeSessionRefresh(c StoreConfiguration, d ReferenceDependencies, reader *session.SessionService, magicProfile *sessionpg.MagicLinkAdmissionConfig) (*sessionRefreshState, error) {
	if c.HTTPSession == nil || c.HTTPSession.Refresh == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_session_refresh"}
	if c.HTTPSession.Transport != session.CredentialCookie || c.Session == nil || c.Session.Cache != nil ||
		c.PasswordSignin == nil || len(c.Session.CSRFKeys) == 0 {
		return nil, invalid
	}
	selected, n := *c.HTTPSession.Refresh, c.Session.Native
	if !sessionKeysMatch(*c.Session, selected.LookupKey, selected.CSRFKey) ||
		c.PasswordSignin.Native.Issuance.Cookie != n.Cookie ||
		c.PasswordSignin.Native.Session.Schema != n.Execution.Repository.Schema {
		return nil, invalid
	}
	sessionCookie, sessionErr := n.Cookie.DeletionAttributes()
	csrfCookie, csrfErr := selected.CSRFCookie.DeletionAttributes()
	if sessionErr != nil || csrfErr != nil || sessionCookie.Name == csrfCookie.Name {
		return nil, invalid
	}
	config := sessionpg.RotationExecutorConfig{Execution: n.Execution, Sessions: reader}
	var executor *sessionpg.RotationExecutor
	var err error
	if c.HTTPMagicLinkSessionRefresh {
		// The reader's profile must come from the actual magic-link consumer,
		// not another producer of similarly shaped email-possession evidence.
		magic := c.MagicLink
		if magicProfile == nil || magic == nil || magic.Consume == nil ||
			magic.Request.Session != n.Execution.Repository ||
			!sessionIssuanceMatches(*c.Session, magic.Consume.Issuer, magic.Consume.CSRF) {
			return nil, invalid
		}
		executor, err = sessionpg.NewMagicLinkRotationExecutor(d.PostgreSQL, config, *magicProfile)
	} else {
		executor, err = sessionpg.NewRotationExecutor(d.PostgreSQL, config)
	}
	if err != nil {
		return nil, invalid
	}
	return &sessionRefreshState{
		executor: executor, rotation: session.RotationConfig{PolicyID: n.Execution.PolicyID, PolicyVersion: n.Execution.PolicyVersion,
			MaximumDuration: n.MaximumDuration, LookupKey: selected.LookupKey, TokenSize: 32, Cookie: n.Cookie},
		csrfKey: selected.CSRFKey, csrfKeys: slices.Clone(c.Session.CSRFKeys), csrfCookie: selected.CSRFCookie,
	}, nil
}
