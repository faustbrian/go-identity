package oauth

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// OIDCAuthorizationOptions carries trusted configuration for static OIDC
// authorization, never caller-selected query parameters. The native owner must
// bind these options to the original provider configuration and transaction;
// this value does not establish that authority. It contains no scope override.
//
// Empty fields are omitted. Prompt accepts the case-sensitive OIDC Core values
// none, login, consent and select_account, separated by single ASCII spaces.
// Duplicates and combinations containing none are invalid. LoginHint is an
// exact UTF-8 identifier hint, not necessarily an email address, with a local
// 1024-byte limit and no Unicode controls; it is not trimmed or normalized.
// The provider decides whether to use the hint. Never log or serialize it.
type OIDCAuthorizationOptions struct {
	Prompt    string
	LoginHint string
}

// Validate checks the same closed prompt and bounded login-hint policy used by
// OIDCAuthorizationWithOptions without rendering a URL or requiring a provider
// profile. Zero options are valid. Invalid options return a redacted InvalidInput
// *Error. Validation performs no I/O, retains no input and does not normalize or
// establish trusted configuration, provider or transaction authority.
func (options OIDCAuthorizationOptions) Validate() error {
	if !validOIDCAuthorizationOptions(options) {
		return failure(InvalidInput, nil)
	}
	return nil
}

// Format redacts configured hints.
func (OIDCAuthorizationOptions) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.OIDCAuthorizationOptions(redacted)"))
}

// MarshalJSON refuses accidental serialization of a configured login identifier.
func (OIDCAuthorizationOptions) MarshalJSON() ([]byte, error) {
	return nil, failure(InvalidInput, nil)
}

// MarshalText refuses accidental serialization of a configured login identifier.
func (OIDCAuthorizationOptions) MarshalText() ([]byte, error) {
	return nil, failure(InvalidInput, nil)
}

// OIDCAuthorizationWithOptions adds only trusted configured prompt and login_hint
// to OIDCAuthorization's fixed request. Zero options preserve its exact URL bytes.
// All static profile, original state/nonce/S256, context and error contracts are
// unchanged. This function performs no I/O and retains no inputs. Inputs must
// not be mutated during the call. Options never select scopes, response mode,
// credentials, routing, native SSO policy or authentication freshness proof.
func OIDCAuthorizationWithOptions(ctx context.Context, profile ProviderProfile, a AuthorizationParameters, options OIDCAuthorizationOptions) (AuthorizationRequest, error) {
	if err := options.Validate(); err != nil {
		return AuthorizationRequest{}, failure(InvalidInput, ctx)
	}
	request, err := OIDCAuthorization(ctx, profile, a)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	query := url.Values{}
	if options.Prompt != "" {
		query.Set("prompt", options.Prompt)
	}
	if options.LoginHint != "" {
		query.Set("login_hint", options.LoginHint)
	}
	if len(query) != 0 {
		// OIDCAuthorization owns the fixed query and rejects endpoint queries,
		// so these closed option names cannot duplicate or replace request facts.
		request.url += "&" + query.Encode()
	}
	return request, nil
}

func validOIDCAuthorizationOptions(options OIDCAuthorizationOptions) bool {
	// This local budget bounds the optional identifier before UTF-8 scanning
	// or URL encoding; OIDC Core does not define a login_hint length limit.
	if len(options.LoginHint) > 1024 || !utf8.ValidString(options.LoginHint) {
		return false
	}
	for _, r := range options.LoginHint {
		if unicode.IsControl(r) {
			return false
		}
	}
	if options.Prompt == "" {
		return true
	}
	// OIDC Core 3.1.2.1 defines these four values and forbids none alongside
	// another value: https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
	// The longest admitted list contains all three non-none values once.
	if len(options.Prompt) > len("login consent select_account") {
		return false
	}
	seen := make(map[string]bool, 4)
	for _, prompt := range strings.Split(options.Prompt, " ") {
		switch prompt {
		case "none", "login", "consent", "select_account":
		default:
			return false
		}
		if seen[prompt] {
			return false
		}
		seen[prompt] = true
	}
	return !seen["none"] || len(seen) == 1
}
