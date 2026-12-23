package reference

import (
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// HTTPAccountListConfiguration selects only GET /v1/account/list. It shares
// the original ordinary HTTPS session and its safe quota. Query and Redact
// configure the native identity account policy; no additional schema,
// provider connection, or credential transport is enabled.
type HTTPAccountListConfiguration struct {
	Query  identity.UserQueryConfig
	Redact identity.RedactFunc
}

// Format omits the native policy and callback.
func (HTTPAccountListConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPAccountListConfiguration(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (HTTPAccountListConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText refuses implicit runtime configuration export.
func (HTTPAccountListConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type accountListHTTPState struct{ config oauthhttp.AccountListConfig }

func validateAccountListHTTPSelection(c StoreConfiguration) error {
	h := c.HTTPAccountList
	if h == nil {
		return nil
	}
	if c.ProviderDiscovery != nil || c.OAuthWorkload != nil || (c.Passkey != nil && c.Passkey.Standalone != nil) ||
		c.OTP == nil || c.Session == nil || c.HTTPSession == nil || c.HTTPSession.Transport != session.CredentialCookie || c.HTTPSession.AccountSessions ||
		h.Query.PolicyVersion != c.OTP.RequestKeys.Policy.PolicyVersion || h.Query.MaximumDuration < time.Millisecond || h.Query.MaximumDuration > 30*time.Second {
		return identity.InvalidInputError{Field: "reference_http_account_list"}
	}
	return nil
}

func composeAccountListHTTP(c StoreConfiguration, d ReferenceDependencies, native *sessionState, httpSession *sessionHTTPState) (*accountListHTTPState, error) {
	h := c.HTTPAccountList
	if h == nil {
		return nil, nil
	}
	if native == nil || !native.reader.Configured() || httpSession == nil || !httpSession.rate.Configured() {
		return nil, identity.InvalidInputError{Field: "reference_http_account_list"}
	}
	directory, err := kernel.NewRepository(d.PostgreSQL, kernel.Config{MaximumDuration: h.Query.MaximumDuration})
	if err != nil {
		return nil, err
	}
	owner, err := identity.NewAccountService(directory, c.OTP.RequestKeys.Policy.Authorization, h.Redact, h.Query)
	if err != nil {
		return nil, err
	}
	return &accountListHTTPState{config: oauthhttp.AccountListConfig{
		Sessions: native.reader, Accounts: owner, Rate: httpSession.rate, Cookie: native.config.Cookie,
		PolicyRevision: authorization.Revision(h.Query.PolicyVersion), MaximumDuration: h.Query.MaximumDuration,
		Now: c.Session.Native.Execution.Clock.Now,
	}}, nil
}

func (s *Server) linkedAccountListFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	if s.state.features.httpAccountList == nil {
		return nil, nil
	}
	config := s.state.features.httpAccountList.config
	config.Network = network
	feature, err := oauthhttp.NewAccountListFeature(config)
	if err != nil {
		return nil, err
	}
	ops := feature.Operations()
	for i := range ops {
		ops[i].Handler = s.guardSessionLifetime(ops[i].Handler)
	}
	feature, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: feature.ID(), Operations: ops})
	return &feature, err
}

func (s *Server) coreAccountHTTPFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	accounts, err := s.linkedAccountListFeature(network)
	if err != nil {
		return nil, err
	}
	status, err := s.userStatusFeature(network)
	if err != nil {
		return nil, err
	}
	core, err := combineCoreAccountHTTPFeatures(accounts, status)
	if err != nil {
		return nil, err
	}
	unlink, err := s.accountUnlinkFeature(network)
	if err != nil {
		return nil, err
	}
	core, err = combineCoreAccountHTTPFeatures(core, unlink)
	if err != nil {
		return nil, err
	}
	anonymization, err := s.userAnonymizationHTTPFeature(network)
	if err != nil {
		return nil, err
	}
	core, err = combineCoreAccountHTTPFeatures(core, anonymization)
	if err != nil {
		return nil, err
	}
	profileUpdate, err := s.profileUpdateHTTPFeature(network)
	if err != nil {
		return nil, err
	}
	core, err = combineCoreAccountHTTPFeatures(core, profileUpdate)
	if err != nil {
		return nil, err
	}
	deletion, err := s.adminUserDeleteFeature(network)
	if err != nil {
		return nil, err
	}
	core, err = combineCoreAccountHTTPFeatures(core, deletion)
	if err != nil {
		return nil, err
	}
	self, err := s.selfDeletionFeature(network)
	if err != nil {
		return nil, err
	}
	return combineCoreAccountHTTPFeatures(core, self)
}

func combineCoreAccountHTTPFeatures(accounts, status *identityhttp.Feature) (*identityhttp.Feature, error) {
	if accounts == nil {
		return status, nil
	}
	if status == nil {
		return accounts, nil
	}
	// Both sets own identity operations. Separate features with the same ID
	// would make an otherwise valid Reference graph fail to start.
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{
		ID: "identity", Operations: append(accounts.Operations(), status.Operations()...),
	})
	return &feature, err
}
