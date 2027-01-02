package oauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	authentication "github.com/faustbrian/go-authentication"
	authoidc "github.com/faustbrian/go-authentication/oidc"
	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
)

// VerifyFormPostIDToken proves the front-channel ID token of a form_post
// success before its code is exchanged, as OpenID Connect Core section
// 3.3.2.12 requires for a token delivered beside a code. It makes no network
// call and grants nothing alone: the native owner must have reserved the
// one-use transaction holding nonce, must exchange the code only after this
// succeeds, and must require the exchanged identity to carry the same subject.
//
// The token's issuer, signature by the configured KeySet with the pinned
// algorithms, exp, iat and nbf are checked by the provider's strict validator
// with its bounded clock skew. Its aud must be exactly the configured client
// ID, a single value; azp, when present, must equal it too. nonce must equal
// the transaction nonce, and a token issued more than the clock skew before
// issuedAfter, the transaction start, is refused. c_hash is required and must
// be the base64url left half of the SHA-256 of the callback's code, so the
// token is bound to the code it travelled with.
//
// The callback must have been parsed under this provider's exact profile, and
// the token's header alg must be one of the pinned ES256 and RS256, whose
// SHA-256 c_hash is checked. A profile with ResponseIssuerUnadvertised may
// deliver a success without the iss parameter; the token's signed iss is
// then the issuer proof, and it is always required to equal Issuer.
//
// An unproven token is InvalidProof. A closed provider, an unready one or a
// key-set outage is Unavailable and must keep the transaction retryable.
func (p *OIDCProvider) VerifyFormPostIDToken(ctx context.Context, callback Callback, nonce string, issuedAfter time.Time) (ProviderIdentity, error) {
	if ctx == nil || p == nil {
		return ProviderIdentity{}, failure(InvalidInput, nil)
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed || !p.ready() {
		return ProviderIdentity{}, failure(Unavailable, nil)
	}
	input, ok := callback.Input()
	// The callback must have been parsed under exactly this provider's
	// profile, so a token is never checked against another configuration.
	if p.config.ResponseMode != "form_post" || p.googleAccounts || !callback.FormPost() || !ok || !canonical32(nonce) || issuedAfter.IsZero() || !reflect.DeepEqual(callback.Profile(), p.Profile()) {
		return ProviderIdentity{}, failure(InvalidInput, nil)
	}
	if err := ctx.Err(); err != nil {
		return ProviderIdentity{}, failure(Unknown, ctx)
	}
	var codeHash [sha256.Size / 2]byte
	cancellationCheckpoint(ctx, checkpointFormPostCodeBorrow)
	if err := input.Use(ctx, func(_ context.Context, code, _ []byte) error {
		sum := sha256.Sum256(code)
		copy(codeHash[:], sum[:len(codeHash)])
		clear(sum[:])
		return nil
	}); err != nil {
		if ctx.Err() != nil {
			return ProviderIdentity{}, failure(Unknown, ctx)
		}
		return ProviderIdentity{}, failure(InvalidInput, nil)
	}
	var token []byte
	defer func() { clear(token) }()
	cancellationCheckpoint(ctx, checkpointFormPostTokenBorrow)
	if err := callback.UseFormPostIDToken(ctx, func(_ context.Context, value []byte) error {
		token = bytes.Clone(value)
		return nil
	}); err != nil || len(token) == 0 || len(token) > p.config.MaxTokenBytes {
		if ctx.Err() != nil {
			return ProviderIdentity{}, failure(Unknown, ctx)
		}
		return ProviderIdentity{}, failure(InvalidInput, nil)
	}
	// c_hash uses the hash of the token's own signing algorithm. Only the
	// pinned SHA-256 algorithms are admitted; any other is refused here
	// rather than hashed with an assumed function.
	if alg, ok := formPostTokenAlgorithm(token); !ok || alg != "ES256" && alg != "RS256" || !slices.Contains(p.config.Algorithms, alg) {
		return ProviderIdentity{}, failure(InvalidProof, nil)
	}
	nonceCheck := func(_ context.Context, actual string) error {
		if subtle.ConstantTimeCompare([]byte(actual), []byte(nonce)) != 1 {
			return failure(InvalidProof, nil)
		}
		return nil
	}
	keys := &reportingKeySet{set: p.config.KeySet}
	validator, err := authoidc.NewWithKeySet(validatorConfig(p.config, authoidc.NonceValidatorFunc(nonceCheck)), keys)
	if err != nil {
		return ProviderIdentity{}, failure(Unavailable, nil)
	}
	principal, err := validator.ValidateBearer(ctx, string(token))
	if err != nil {
		if ctx.Err() != nil {
			return ProviderIdentity{}, failure(Unknown, ctx)
		}
		var authFailure *authentication.Failure
		if keys.unavailable.Load() || errors.As(err, &authFailure) && authFailure.Kind() == authentication.FailureUnavailable {
			return ProviderIdentity{}, failure(Unavailable, nil)
		}
		return ProviderIdentity{}, failure(InvalidProof, nil)
	}
	metadata, ok := validatedMetadata(token)
	if !ok || !singleAudience(token) || !formPostCodeHash(metadata.CodeHash, codeHash) || !formPostAuthorizedParty(token, p.config.ClientID) {
		return ProviderIdentity{}, failure(InvalidProof, nil)
	}
	verified, ok := p.projectValidatedIdentity(token, principal, metadata)
	if !ok || verified.Subject() == "" || verified.IDTokenIssuedAt().Before(issuedAfter.Add(-p.config.ClockSkew)) {
		return ProviderIdentity{}, failure(InvalidProof, nil)
	}
	verified.exchangeClientID, verified.exchangeProviderVersion = p.config.ClientID, p.config.Version
	return verified, nil
}

// formPostCodeHash requires c_hash to be exactly the canonical encoding of
// the code's SHA-256 left half.
func formPostCodeHash(raw json.RawMessage, want [sha256.Size / 2]byte) bool {
	var claimed string
	if len(raw) == 0 || json.Unmarshal(raw, &claimed) != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(claimed), []byte(base64.RawURLEncoding.EncodeToString(want[:]))) == 1
}

// formPostAuthorizedParty accepts an absent azp or one equal to clientID.
func formPostAuthorizedParty(token []byte, clientID string) bool {
	parts := bytes.Split(token, []byte("."))
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(string(parts[1]))
	defer clear(payload)
	if err != nil {
		return false
	}
	var claims struct {
		AuthorizedParty *string `json:"azp"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return false
	}
	return claims.AuthorizedParty == nil || *claims.AuthorizedParty == clientID
}

// FormPostCallbackRequest carries a form_post provider callback and the
// original browser's one-transaction correlation. Correlation is the
// SigninStartResult.FormPostCorrelation of the same transaction, which the
// cross-site POST delivers only in the path-scoped SameSite=None frontchannel
// cookie the form_post signin-start issued. It is never the multi-use flow
// bearer: the native owner refuses any other value, a pre-correlation flow
// bearer included. There is no Device: the POST carries no device cookie, so
// the native owner uses the device bound at signin-start. Origin is the
// trusted application origin and Network the canonical client IP. Destroy
// Callback after the bounded native call.
type FormPostCallbackRequest struct {
	Callback        Callback
	TenantID        identity.TenantID
	Correlation     auth.BearerCredential
	Origin, Network string
}

// Validate requires a parsed form_post success or denial, a canonical
// 32-byte correlation and bounded browser attribution, without IO.
func (r FormPostCallbackRequest) Validate() error {
	_, success := r.Callback.Input()
	if !r.Callback.FormPost() || !r.Callback.validProfile() || success == r.Callback.Denied() || r.Callback.Token() || !validFormPostCorrelation(r.Correlation) {
		return failure(InvalidInput, nil)
	}
	return validateRPBrowser(r.TenantID, r.Correlation, r.Origin, r.Network)
}

// validFormPostCorrelation accepts exactly the canonical unpadded base64url
// encoding of 32 bytes.
func validFormPostCorrelation(c auth.BearerCredential) bool {
	wire := c.Token()
	if len(wire) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(wire)
	defer clear(raw)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == wire
}

// Format redacts the callback and browser custody.
func (FormPostCallbackRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.FormPostCallbackRequest(redacted)"))
}

// MarshalJSON rejects export of callback and browser custody.
func (FormPostCallbackRequest) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText rejects text export of callback and browser custody.
func (FormPostCallbackRequest) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// FormPostSignin supplies native form_post signin completion: rate
// attribution from the original transaction, then completion through the
// same reservation, account, MFA, policy and session path as the query
// callback, with the front-channel ID token proved before exchange.
type FormPostSignin interface {
	FormPostCallbackRateSource(context.Context, FormPostCallbackRequest) (CallbackRateContext, error)
	FormPostCallback(context.Context, FormPostCallbackRequest) (SigninCallbackResult, error)
}

// FormPostLinkCompleteRequest completes an explicit account link whose
// form_post provider answered with a cross-site POST. That POST carries no
// signed-in session, so the form-post transport only verifies its one-use
// frontchannel correlation and seals the provider response
// (FormPostLink.SealFormPostLinkResult); a 303 then brings the same browser,
// with its Lax session cookie, to the ordinary callback, which presents the
// sealed Result together with the Session here. Nothing in Result is usable
// without the session that owns its link transaction.
type FormPostLinkCompleteRequest struct {
	Result          EncryptedIdentityResult
	TenantID        identity.TenantID
	Provider        ProviderID
	Session         auth.BearerCredential
	Origin, Network string
}

// MaxFormPostLinkResultBytes bounds a sealed form_post link result's text
// form. The result travels from the form-post callback to the ordinary
// callback in one cookie; with its cookie name this fits the 3800 bytes a
// browser cookie and the transport's decoder carry. SealFormPostLinkResult
// refuses a form whose result would exceed it before recording the receipt,
// so an oversized form never spends its transaction.
const MaxFormPostLinkResultBytes = 3755

// Validate requires a bounded sealed result, the provider and a canonical
// session bearer with bounded browser attribution, without IO.
func (r FormPostLinkCompleteRequest) Validate() error {
	if len(r.Result) == 0 || len(r.Result) > MaxFormPostLinkResultBytes || r.Provider == "" {
		return failure(InvalidInput, nil)
	}
	return validateRPBrowser(r.TenantID, r.Session, r.Origin, r.Network)
}

// Format refuses implicit disclosure of the sealed provider response and
// browser attribution.
func (FormPostLinkCompleteRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.FormPostLinkCompleteRequest(redacted)"))
}

// MarshalJSON refuses accidental persistence or export of the sealed result.
func (FormPostLinkCompleteRequest) MarshalJSON() ([]byte, error) {
	return nil, failure(InvalidInput, nil)
}

// MarshalText refuses accidental textual export of the sealed result.
func (FormPostLinkCompleteRequest) MarshalText() ([]byte, error) {
	return nil, failure(InvalidInput, nil)
}

// FormPostLink links an account through a form_post provider in two steps.
// SealFormPostLinkResult runs at the form-post callback: it authenticates
// the link transaction by its state and the correlation bound to it, then
// durably records the transaction's single form_post receipt by
// compare-and-set, so the correlation is one-use and a second callback for
// the transaction is refused; it writes no identity, session, account or
// link state, exchanges nothing, and seals the exact raw form body with the
// transaction, the link purpose and a short expiry. A result longer than
// MaxFormPostLinkResultBytes is refused before the receipt is recorded. A
// signin transaction is refused. CompleteFormPostLink runs
// at the ordinary callback with the signed-in session and completes the link
// through the same path as a query callback: the session must own the
// transaction, the commit fences it, and the sealed result is spent with the
// transaction. FormPostLinkTransaction reports without effect whether a
// form_post callback's state names a link transaction, so a transport can
// route one form_post route to signin or link.
type FormPostLink interface {
	FormPostLinkTransaction(context.Context, FormPostCallbackRequest) (bool, error)
	// FormPostLinkCallbackRateSource authenticates the link transaction's
	// state and correlation, without effect, and returns its provider and
	// transaction so the transport can charge the unauthenticated cross-site
	// POST to the provider and transaction budgets before sealing.
	FormPostLinkCallbackRateSource(context.Context, FormPostCallbackRequest) (CallbackRateContext, error)
	SealFormPostLinkResult(ctx context.Context, r FormPostCallbackRequest, raw string) (EncryptedIdentityResult, error)
	CompleteFormPostLink(context.Context, FormPostLinkCompleteRequest) (CallbackResult, error)
}

// formPostTokenAlgorithm reads the unverified header alg; the validator then
// verifies the signature with the pinned algorithms.
func formPostTokenAlgorithm(token []byte) (string, bool) {
	header, _, ok := bytes.Cut(token, []byte("."))
	if !ok {
		return "", false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(header))
	defer clear(raw)
	if err != nil {
		return "", false
	}
	var fields struct {
		Algorithm string `json:"alg"`
	}
	if json.Unmarshal(raw, &fields) != nil {
		return "", false
	}
	return fields.Algorithm, true
}
