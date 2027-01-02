package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// formPostLinkCorrelationDomain separates the form_post link correlation from
// the signin one and every other IntentKey derivation, so a signin
// correlation never proves a link transaction or the reverse.
const formPostLinkCorrelationDomain = "golib.identity.oauth.form-post-link-correlation.v1\x00"

// formPostLinkCorrelation derives the secret that binds a form_post link
// callback to the browser of one link transaction: the tenant, the
// transaction ID and its state digest. It is delivered only in the
// path-scoped frontchannel cookie; one use follows from the transaction's
// state reservation.
func (s *LinkService) formPostLinkCorrelation(tenant identity.TenantID, transaction string, stateDigest [32]byte) auth.BearerCredential {
	key := s.config().IntentKey
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte(formPostLinkCorrelationDomain))
	for _, value := range [][]byte{[]byte(tenant), []byte(transaction), stateDigest[:]} {
		_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(value))))
		_, _ = mac.Write(value)
	}
	sum := mac.Sum(nil)
	defer clear(sum)
	return auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(sum))
}

// formPostLinkResultProfile names the sealed form_post link handoff.
const formPostLinkResultProfile = "identity-oauth-form-post-link-result-v1"

// formPostLinkResultLifetime bounds how long a sealed form_post link result
// stays usable between the provider's POST and the ordinary callback.
const formPostLinkResultLifetime = 60 * time.Second

// formPostLinkResultWireLimit bounds the sealed envelope, whose plaintext
// carries the raw form body. The transport carries the result in one
// cookie: browsers cap a cookie near 4096 bytes with its attributes, and the
// transport's cookie decoder accepts at most 3800 bytes of name and value.
// This wire size encodes to at most 3755 base64url characters. A form too
// large for it is refused before the receipt is recorded, so the
// transaction is not spent.
const formPostLinkResultWireLimit = 2816

type formPostLinkResult struct {
	Schema      uint8
	Purpose     string
	Transaction string
	ExpiresAt   time.Time
	Raw         string
}

func formPostLinkResultAAD(tenant identity.TenantID, provider string) (envelope.Context, error) {
	return envelope.NewContext(map[string]string{"profile": formPostLinkResultProfile, "tenant": string(tenant), "provider": provider, "purpose": "link"})
}

// formPostLinkRow resolves the live form_post link transaction the callback's
// state names, with its state digest, expiry and receipt. A signin or query
// transaction never matches, so a wrong purpose is refused.
func (s *LinkService) formPostLinkRow(ctx context.Context, tenant identity.TenantID, callback oauth.Callback) (transaction string, digest [32]byte, expires time.Time, received bool, now time.Time, err error) {
	c := s.config()
	profile := callback.Profile()
	current, ok := s.profiles[profile.ID]
	if !ok || current.ResponseMode != "form_post" || !reflect.DeepEqual(profile, current) {
		return "", digest, expires, false, now, identity.ForbiddenError{}
	}
	var decoded []byte
	if err := useRPCallbackState(ctx, callback, func(_ context.Context, state []byte) error {
		var err error
		decoded, err = base64.RawURLEncoding.Strict().DecodeString(string(state))
		if err != nil || len(decoded) != 32 {
			return identity.ForbiddenError{}
		}
		return nil
	}); err != nil {
		clear(decoded)
		return "", digest, expires, false, now, contextOr(ctx, identity.ForbiddenError{})
	}
	defer clear(decoded)
	keyVersions := slices.Sorted(maps.Keys(c.StateKeys))
	versions := make([]int64, len(keyVersions))
	digests := make([][]byte, len(keyVersions))
	for index, version := range keyVersions {
		versions[index] = int64(version)
		d := rpStateDigest(c.StateKeys[version], version, tenant, profile.ID, decoded)
		digests[index] = d[:]
	}
	rows, err := s.pool.Raw().Query(ctx, `SELECT t.transaction_id,t.state_digest,t.expires_at,t.form_post_received_at IS NOT NULL,clock_timestamp()
 FROM `+rpQuotedSchema(c.Schema)+`.transactions t JOIN unnest($3::bigint[],$4::bytea[]) AS selected(key_version,digest)
 ON t.state_key_version=selected.key_version AND t.state_digest=selected.digest
 WHERE t.tenant_id=$1 AND t.provider_id=$2 AND t.configuration_version=$5::numeric AND t.issuer=$6 AND t.client_id=$7
 AND t.redirect_uri=$8 AND t.response_mode='form_post' AND t.operation='identity.account.link-start'
 AND t.user_id IS NOT NULL AND t.preauth_id IS NULL AND t.version=1 AND t.secrets_erased_at IS NULL LIMIT 2`, string(tenant), profile.ID, versions, digests, profile.Version, profile.Issuer, profile.ClientID, profile.RedirectURI)
	if err != nil {
		return "", digest, expires, false, now, contextOr(ctx, identity.UnavailableError{})
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return "", digest, expires, false, now, contextOr(ctx, identity.UnavailableError{})
		}
		return "", digest, expires, false, now, identity.ForbiddenError{}
	}
	var stored []byte
	if rows.Scan(&transaction, &stored, &expires, &received, &now) != nil || rows.Next() || rows.Err() != nil || len(stored) != 32 {
		return "", digest, expires, false, now, identity.ForbiddenError{}
	}
	copy(digest[:], stored)
	now, expires = now.UTC(), expires.UTC()
	if !now.Before(expires) {
		return "", digest, expires, false, now, identity.ForbiddenError{}
	}
	return transaction, digest, expires, received, now, nil
}

// FormPostLinkTransaction reports whether a form_post callback's state names
// a live form_post link transaction, without effect.
func (s *LinkService) FormPostLinkTransaction(ctx context.Context, r oauth.FormPostCallbackRequest) (bool, error) {
	if ctx == nil || s == nil || s.config == nil || s.pool == nil || r.Validate() != nil {
		return false, identity.InvalidInputError{Field: "oauth_form_post_link"}
	}
	ctx, stop := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer stop()
	_, _, _, _, _, err := s.formPostLinkRow(ctx, r.TenantID, r.Callback)
	var forbidden identity.ForbiddenError
	if errors.As(err, &forbidden) {
		return false, nil
	}
	return err == nil, err
}

// SealFormPostLinkResult runs at the form_post callback of a link. It proves
// the browser by the transaction's one-use correlation, records the single
// server-side receipt by compare-and-set (a second POST for the transaction
// is refused), and seals the exact raw form body with the transaction, the
// link purpose and an expiry of at most a minute. Nothing is exchanged or
// linked; only CompleteFormPostLink, with the owning session, can use the
// result.
func (s *LinkService) SealFormPostLinkResult(ctx context.Context, r oauth.FormPostCallbackRequest, raw string) (oauth.EncryptedIdentityResult, error) {
	if ctx == nil || s == nil || s.config == nil || s.pool == nil || r.Validate() != nil || len(raw) == 0 || len(raw) > 4<<10 || r.Origin != s.config().Origin {
		return "", identity.InvalidInputError{Field: "oauth_form_post_link"}
	}
	ctx, stop := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer stop()
	transaction, digest, expires, received, now, err := s.formPostLinkRow(ctx, r.TenantID, r.Callback)
	if err != nil {
		return "", err
	}
	want := []byte(s.formPostLinkCorrelation(r.TenantID, transaction, digest).Token())
	got := []byte(r.Correlation.Token())
	defer clear(want)
	defer clear(got)
	if received || subtle.ConstantTimeCompare(want, got) != 1 {
		return "", identity.ForbiddenError{}
	}
	until := now.Add(formPostLinkResultLifetime)
	if expires.Before(until) {
		until = expires
	}
	plain, err := json.Marshal(formPostLinkResult{Schema: 1, Purpose: "link", Transaction: transaction, ExpiresAt: until.Truncate(time.Second), Raw: raw})
	if err != nil {
		return "", identity.UnavailableError{}
	}
	defer clear(plain)
	aad, err := formPostLinkResultAAD(r.TenantID, r.Callback.Profile().ID)
	if err != nil {
		return "", identity.UnavailableError{}
	}
	wire, err := s.sealRP(ctx, aad, plain)
	if err != nil {
		return "", contextOr(ctx, identity.UnavailableError{})
	}
	defer clear(wire)
	if len(wire) == 0 || len(wire) > formPostLinkResultWireLimit {
		return "", identity.UnavailableError{}
	}
	// The receipt is recorded only once the result is sealed, so a seal
	// failure never burns the transaction's one callback.
	n, err := s.pool.Raw().Exec(ctx, `UPDATE `+rpQuotedSchema(s.config().Schema)+`.transactions SET form_post_received_at=clock_timestamp() WHERE tenant_id=$1 AND transaction_id=$2 AND operation='identity.account.link-start' AND response_mode='form_post' AND version=1 AND secrets_erased_at IS NULL AND form_post_received_at IS NULL AND expires_at>clock_timestamp()`, string(r.TenantID), transaction)
	if err != nil {
		return "", contextOr(ctx, identity.UnavailableError{})
	}
	if n.RowsAffected() != 1 {
		return "", identity.ForbiddenError{}
	}
	return oauth.EncryptedIdentityResult(base64.RawURLEncoding.EncodeToString(wire)), nil
}

// CompleteFormPostLink runs at the ordinary callback with the signed-in
// session. It opens the sealed result under this tenant and provider,
// refuses an expired one, reparses the raw form with the configured profile
// and requires its state to name the same received link transaction; the
// link then completes through the unchanged explicit-link path, where the
// session must own the transaction and the commit fences it, and the one-use
// state reservation spends the result with the transaction.
func (s *LinkService) CompleteFormPostLink(ctx context.Context, r oauth.FormPostLinkCompleteRequest) (oauth.CallbackResult, error) {
	if ctx == nil || s == nil || s.config == nil || s.pool == nil || r.Validate() != nil || r.Origin != s.config().Origin {
		return oauth.CallbackResult{}, identity.InvalidInputError{Field: "oauth_form_post_link"}
	}
	profile, ok := s.profiles[string(r.Provider)]
	if !ok || profile.ResponseMode != "form_post" {
		return oauth.CallbackResult{}, identity.ForbiddenError{}
	}
	wire, err := base64.RawURLEncoding.Strict().DecodeString(string(r.Result))
	if err != nil {
		return oauth.CallbackResult{}, identity.ForbiddenError{}
	}
	defer clear(wire)
	aad, err := formPostLinkResultAAD(r.TenantID, profile.ID)
	if err != nil {
		return oauth.CallbackResult{}, identity.ForbiddenError{}
	}
	plain, err := s.openRP(ctx, aad, wire, formPostLinkResultWireLimit)
	if err != nil {
		return oauth.CallbackResult{}, contextOr(ctx, identity.ForbiddenError{})
	}
	defer clear(plain)
	var sealed formPostLinkResult
	if json.Unmarshal(plain, &sealed) != nil || sealed.Schema != 1 || sealed.Purpose != "link" || sealed.Transaction == "" || sealed.Raw == "" {
		return oauth.CallbackResult{}, identity.ForbiddenError{}
	}
	callback, err := oauth.ParseFormPostCallback(ctx, sealed.Raw, profile)
	if err != nil {
		return oauth.CallbackResult{}, identity.ForbiddenError{}
	}
	defer callback.Destroy()
	// The unchanged link path resolves the received transaction, live or
	// already linked, so a retry after a committed link replays its journal
	// outcome; it must be the sealed transaction and inside the sealed expiry.
	return s.linkSealed(ctx, oauth.CallbackRequest{Callback: callback, TenantID: r.TenantID, Session: r.Session, Origin: r.Origin, Network: r.Network}, sealed.Transaction, sealed.ExpiresAt)
}

// FormPostLinkCallbackRateSource authenticates a form_post link callback's
// state and correlation without effect and names its provider and
// transaction for the transport's budgets.
func (s *LinkService) FormPostLinkCallbackRateSource(ctx context.Context, r oauth.FormPostCallbackRequest) (oauth.CallbackRateContext, error) {
	if ctx == nil || s == nil || s.config == nil || s.pool == nil || r.Validate() != nil || r.Origin != s.config().Origin {
		return oauth.CallbackRateContext{}, identity.InvalidInputError{Field: "oauth_form_post_link"}
	}
	ctx, stop := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer stop()
	transaction, digest, _, received, _, err := s.formPostLinkRow(ctx, r.TenantID, r.Callback)
	if err != nil {
		return oauth.CallbackRateContext{}, err
	}
	want := []byte(s.formPostLinkCorrelation(r.TenantID, transaction, digest).Token())
	got := []byte(r.Correlation.Token())
	defer clear(want)
	defer clear(got)
	if received || subtle.ConstantTimeCompare(want, got) != 1 {
		return oauth.CallbackRateContext{}, identity.ForbiddenError{}
	}
	return oauth.CallbackRateContext{ProviderID: r.Callback.Profile().ID, TransactionID: transaction, Lifetime: s.config().StateLifetime}, nil
}

var _ oauth.FormPostLink = (*LinkService)(nil)
