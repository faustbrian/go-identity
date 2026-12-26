package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-clock"
	identityhttp "github.com/faustbrian/go-identity/http"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	oauth "github.com/faustbrian/go-oauth-server"
	primitive "github.com/faustbrian/go-password/v2"
)

type registrationKey [32]byte

func (key *registrationKey) UnmarshalJSON(raw []byte) error {
	// Fixed-array decoding pads or truncates; validate the original sequence
	// before copying it. Pointer elements distinguish null from numeric zero.
	var sequence []*uint8
	if json.Unmarshal(raw, &sequence) != nil || len(sequence) != len(key) {
		return errCredentials
	}
	var decoded registrationKey
	for index, value := range sequence {
		if value == nil {
			return errCredentials
		}
		decoded[index] = *value
	}
	*key = decoded
	return nil
}

// Original issuer custody is supplied by the operator. This command never
// creates, replaces or persists these credentials, including during init.
type registrationInputs struct {
	Owner                  string   `json:"owner"`
	Environment            string   `json:"environment"`
	Resource               string   `json:"resource"`
	Redirects              []string `json:"redirects"`
	Scopes                 []string `json:"scopes"`
	AllowedScopes          []string `json:"allowedScopes"`
	PolicyVersion          uint64   `json:"policyVersion"`
	ConfiguredClientID     string   `json:"configuredClientID"`
	ConfiguredClientSecret string   `json:"configuredClientSecret"`
	InitialAccessToken     string   `json:"initialAccessToken"`
	SigningKeyID           string   `json:"signingKeyID"`
	SigningKeyPEM          string   `json:"signingKeyPEM"`
	// AccessFormat selects the issuer's access tokens: "jwt" (the default when
	// empty) issues RFC 9068 ES256 JWT access with a jwks_uri, "opaque" keeps
	// opaque tokens. Any other value is refused.
	AccessFormat string                     `json:"accessFormat,omitempty"`
	Keys         map[string]registrationKey `json:"keys"`
	ExpiresAt    time.Time                  `json:"expiresAt"`
}

func (registrationInputs) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "local OAuth inputs(redacted)")
}

func loadRegistrationInputs(path string) (registrationInputs, error) {
	var out registrationInputs
	raw, err := readPrivateFile(path, 32768)
	if err != nil {
		return out, errCredentials
	}
	defer clear(raw)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var extra any
	if decoder.Decode(&out) != nil || decoder.Decode(&extra) != io.EOF {
		return registrationInputs{}, errCredentials
	}
	identifiedPolicy := out.Owner != "" && len(out.Owner) <= 128 && out.Environment != "" && len(out.Environment) <= 128 && out.PolicyVersion != 0
	if !identifiedPolicy {
		return registrationInputs{}, errCredentials
	}
	boundedAllowlists := len(out.Redirects) > 0 && len(out.Redirects) <= 8 && len(out.Scopes) > 0 && len(out.Scopes) <= 16 && len(out.AllowedScopes) > 0 && len(out.AllowedScopes) <= 16
	if !boundedAllowlists || len(out.Keys) != 4 {
		return registrationInputs{}, errCredentials
	}
	if _, err := oauth.ParseToken(out.InitialAccessToken); err != nil {
		return registrationInputs{}, errCredentials
	}
	if _, err := oauth.ParseToken(out.ConfiguredClientSecret); err != nil || out.InitialAccessToken == out.ConfiguredClientSecret {
		return registrationInputs{}, errCredentials
	}
	seen := make(map[registrationKey]bool)
	for _, name := range []string{"token", "intent", "request", "subject"} {
		value := out.Keys[name]
		if value == ([32]byte{}) || seen[value] {
			return registrationInputs{}, errCredentials
		}
		seen[value] = true
	}
	return out, nil
}

// baselineSigning is the original issuer key provisioning must make the
// durable active signing key when the issuer uses JWT access. It holds the
// key only under JWT access, and it never formats the key.
type baselineSigning struct {
	kid string
	key *ecdsa.PrivateKey
	jwt bool
}

// Format redacts the private key from every fmt verb.
func (s baselineSigning) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "baselineSigning{kid:%q jwt:%t key:[redacted]}", s.kid, s.jwt)
}

func configureBaselineRegistration(ctx context.Context, c *reference.StoreConfiguration, o options, secrets credentials, input registrationInputs) (reference.OAuthDynamicRegistrationConfiguration, baselineSigning, error) {
	invalid := func() (reference.OAuthDynamicRegistrationConfiguration, baselineSigning, error) {
		return reference.OAuthDynamicRegistrationConfiguration{}, baselineSigning{}, errCredentials
	}
	for _, value := range input.Keys {
		for _, baseline := range secrets.Keys {
			if value == baseline {
				return invalid()
			}
		}
	}
	issuer, err := oauth.NewIssuer(o.origin)
	if err != nil {
		return invalid()
	}
	accessFormat, jwksURI, ok := baselineAccessFormat(input.AccessFormat, o.origin)
	if !ok {
		return invalid()
	}
	owner, err := oauth.NewPlatformOwner(input.Owner)
	if err != nil {
		return invalid()
	}
	scopes, err := oauth.NewScopeCatalog(input.Scopes)
	if err != nil {
		return invalid()
	}
	openid, err := oauth.NewOIDCScopeCatalog([]string{"openid"})
	if err != nil {
		return invalid()
	}
	material := input.Keys["token"]
	tokenKey, err := oauth.NewTokenDigestKey(1, material[:])
	if err != nil {
		return invalid()
	}
	requestKeys, err := kernel.NewRequestKeyConfig(input.Owner, input.Keys["request"], c.OTP.RequestKeys.Policy)
	if err != nil {
		return invalid()
	}
	secret, err := primitive.NewSecret([]byte(input.ConfiguredClientSecret))
	if err != nil {
		return invalid()
	}
	verifier, err := oauth.NewClientSecretVerifier(input.ConfiguredClientID, 1, secret)
	secret.Destroy()
	if err != nil {
		return invalid()
	}
	block, rest := pem.Decode([]byte(input.SigningKeyPEM))
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || block.Type != "EC PRIVATE KEY" {
		return invalid()
	}
	private, err := x509.ParseECPrivateKey(block.Bytes)
	clear(block.Bytes)
	if err != nil || private.Curve != elliptic.P256() {
		return invalid()
	}
	signing, err := oauth.NewSigningAuthority(clock.System{}, time.Minute)
	if err != nil {
		return invalid()
	}
	if err := signing.AddKey(input.SigningKeyID, private); err != nil {
		return invalid()
	}
	// Restore only process-local custody. Native durable signing reservation
	// remains authoritative; serving never installs or activates native keys.
	if _, err := signing.PublicKeys(ctx); err != nil {
		return invalid()
	}
	if err := signing.Activate(input.SigningKeyID); err != nil {
		return invalid()
	}
	counters := c.PasswordSignup.Counters
	counters.EnforceLockouts = true
	counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: counters.CommandCounters.Policy}
	c.OAuthPublicOIDC = &reference.OAuthPublicOIDCConfiguration{
		Protocol: oauth.Config{AccessFormat: accessFormat, Issuer: issuer, Environment: input.Environment, Resource: input.Resource, Scopes: scopes, OIDCScopes: openid,
			Clients: []oauth.Client{{ID: input.ConfiguredClientID, Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Redirects: input.Redirects, Scopes: input.Scopes, Resource: input.Resource}}, ClientSecrets: []oauth.ClientSecretVerifier{verifier},
			ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, TenantID: baselineTenant, Redirects: input.Redirects, Scopes: scopes, PublicClients: true, PublicOIDC: true,
				DynamicRegistration: &oauth.DynamicRegistrationPolicy{Audience: o.origin + "/oauth2/register", Version: input.PolicyVersion, AllowedScopes: input.AllowedScopes}},
			Discovery: oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: o.origin + "/oauth2/authorize", TokenEndpoint: o.origin + "/oauth2/token", RevocationEndpoint: o.origin + "/oauth2/revoke", JWKSURI: jwksURI},
			Clock:     clock.System{}, MaximumDuration: c.OTP.Timeout, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour},
		Schema: "oauth_store", TokenKeys: []oauth.TokenDigestKey{tokenKey}, ActiveTokenKeyVersion: 1, IntentKey: input.Keys["intent"], ActiveEnvelopeKeyID: "delivery-envelope",
		Coordinator: c.PasswordSignup.Native.Coordinator, RequestKeys: requestKeys, PolicyID: input.Owner, Counters: counters, SigningAuthority: signing, SubjectKey: input.Keys["subject"],
	}
	c.HTTPOAuthPublicOIDC = &reference.HTTPOAuthPublicOIDCConfiguration{Namespace: "local-oauth", EmergencyMaximumKeys: 128, Degraded: func(ctx context.Context, _ identityhttp.SafeRateEvent) error { return ctx.Err() }}
	return reference.OAuthDynamicRegistrationConfiguration{Enabled: true, InitialAccessToken: input.InitialAccessToken},
		newBaselineSigning(input.SigningKeyID, private, accessFormat), nil
}

// newBaselineSigning keeps the original key for provisioning only when the
// issuer uses JWT access; opaque access provisions no signing key.
func newBaselineSigning(kid string, key *ecdsa.PrivateKey, format oauth.AccessFormat) baselineSigning {
	if format != oauth.AccessFormatJWT {
		return baselineSigning{}
	}
	return baselineSigning{kid: kid, key: key, jwt: true}
}

// baselineAccessFormat selects the baseline issuer's access tokens. JWT
// access is the default, advertised through the canonical jwks_uri; opaque
// stays selectable and advertises none. Any other selection is refused.
func baselineAccessFormat(selected, origin string) (oauth.AccessFormat, string, bool) {
	switch selected {
	case "", "jwt":
		return oauth.AccessFormatJWT, origin + "/.well-known/jwks.json", true
	case "opaque":
		return oauth.AccessFormatOpaque, "", true
	default:
		return 0, "", false
	}
}
